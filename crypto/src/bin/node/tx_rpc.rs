use super::{ChainStore, Mempool};
use dero_crypto::rpc_addr::compressed_to_address_for_network;
use dero_crypto::transaction::Transaction;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

#[cfg(test)]
#[path = "tx_rpc_tests.rs"]
mod tests;

type Hash = [u8; 32];
type RpcError = (i64, &'static str);
const INCONSISTENT: RpcError = (
    -32000,
    "transaction body or index disagrees with canonical block data",
);

fn known_ring(st: &ChainStore, tx: &Transaction, simulator: bool) -> Option<Vec<Vec<String>>> {
    if tx
        .payloads
        .iter()
        .any(|p| p.scid != super::asset_rings::NATIVE)
    {
        let mut tx = tx.clone();
        super::asset_rings::expand(st, &mut tx).ok()?;
        return tx
            .payloads
            .iter()
            .map(|p| {
                p.statement
                    .publickeylist
                    .iter()
                    .map(|pk| {
                        let key = dero_crypto::curve::encode_compressed(pk);
                        compressed_to_address_for_network(&key, !simulator).ok()
                    })
                    .collect()
            })
            .collect();
    }
    tx.payloads
        .iter()
        .map(|payload| {
            let statement = &payload.statement;
            let width = usize::from(statement.bpp());
            if width == 0 || width > 32 {
                return None;
            }
            let tree = st
                .balance_at_roothash(&statement.roothash)
                .or_else(|| (st.roothash() == statement.roothash).then_some(&st.balance))?;
            let pointers = if statement.pointers.is_empty() {
                statement
                    .publickeylist
                    .iter()
                    .flat_map(|key| {
                        let compressed = dero_crypto::curve::encode_compressed(key);
                        dero_crypto::graviton::sum(&compressed)[..width].to_vec()
                    })
                    .collect::<Vec<_>>()
            } else {
                statement.pointers.clone()
            };
            if pointers.is_empty() || pointers.len() != statement.c.len().checked_mul(width)? {
                return None;
            }
            pointers
                .chunks_exact(width)
                .map(|ptr| {
                    let (k, _) = tree.get_key_value_from_hash(ptr)?;
                    if !dero_crypto::graviton::sum(&k).starts_with(ptr) {
                        return None;
                    }
                    compressed_to_address_for_network(&k, !simulator).ok()
                })
                .collect()
        })
        .collect()
}

fn verified_row(
    st: &ChainStore,
    tx: &Transaction,
    raw: &[u8],
    id: &Hash,
    simulator: bool,
) -> Result<Value, RpcError> {
    let width = tx.payloads.first().map_or(3, |p| p.statement.bpp());
    // DERO txids commit to the core statement. Also compare the entire wire
    // blob, including any proof, before returning the cached body and ring.
    if tx.version != 1
        || width == 0
        || width > 32
        || tx.get_hash(width) != *id
        || tx.serialize(width) != raw
    {
        return Err(INCONSISTENT);
    }
    let blob = hex::encode(raw);
    Ok(
        json!({"tx_hash":hex::encode(id),"blob":blob,"as_hex":blob,"signer":"",
              "in_pool":false,"ignored":false,"invalid_block":[],"valid_block":"",
              "block_height":-1,"ring":known_ring(st,tx,simulator)}),
    )
}

pub(super) fn get(
    st: &ChainStore,
    pool: &Mempool,
    params: &Value,
    simulator: bool,
) -> Result<Value, RpcError> {
    let invalid = (
        -32602,
        "expected txs_hashes to be an array of 64-character hexadecimal transaction IDs",
    );
    let requested: Vec<Hash> = params
        .get("txs_hashes")
        .and_then(Value::as_array)
        .ok_or(invalid)?
        .iter()
        .map(|value| {
            let mut hash = [0; 32];
            hex::decode_to_slice(value.as_str().ok_or(invalid)?, &mut hash).map_err(|_| invalid)?;
            Ok(hash)
        })
        .collect::<Result<_, RpcError>>()?;
    let wanted: HashSet<_> = requested.iter().copied().collect();
    let mut rows = HashMap::new();
    // A stale index is never evidence of membership in the current chain.
    for (topo, cached) in st.txids.iter().enumerate() {
        if cached.iter().any(|id| wanted.contains(id))
            && st.blocks.get(topo).map(|(b, _)| &b.tx_hashes) != Some(cached)
        {
            return Err(INCONSISTENT);
        }
    }
    for (topo, (block, bodies)) in st.blocks.iter().enumerate() {
        for (slot, id) in block
            .tx_hashes
            .iter()
            .enumerate()
            .filter(|(_, id)| wanted.contains(*id))
        {
            if rows.contains_key(id) {
                return Err((-32000, "transaction has ambiguous canonical membership"));
            }
            if st
                .txids
                .get(topo)
                .is_some_and(|cached| !cached.is_empty() && *cached != block.tx_hashes)
            {
                return Err(INCONSISTENT);
            }
            let raw = st
                .raw_txs
                .get(topo)
                .and_then(|block| block.get(slot))
                .ok_or(INCONSISTENT)?;
            let tx = bodies.get(slot).ok_or(INCONSISTENT)?;
            let mut row = verified_row(st, tx, raw, id, simulator)?;
            if let Some(reference) = tx
                .payloads
                .first()
                .and_then(|p| st.balance_at_roothash(&p.statement.roothash))
            {
                if let Ok(key) = dero_crypto::chain::native_sc_signer(tx, reference) {
                    if key != [0; 33] {
                        row["signer"] = json!(compressed_to_address_for_network(&key, !simulator)
                            .map_err(|_| INCONSISTENT)?);
                    }
                }
            }
            row["block_height"] = json!(topo);
            row["valid_block"] = json!(hex::encode(block.get_hash()));
            rows.insert(*id, row);
        }
    }
    for id in &wanted {
        if rows.contains_key(id) {
            continue;
        }
        match (pool.txs.get(id), pool.raw.get(id)) {
            (Some(tx), Some(raw)) => {
                let mut row = verified_row(st, tx, raw, id, simulator)?;
                row["in_pool"] = json!(true);
                rows.insert(*id, row);
            }
            (None, None) => (),
            _ => return Err(INCONSISTENT),
        }
    }
    let missing = json!({"tx_hash":"","block_height":0,"in_pool":false,"ignored":false,
                        "valid_block":"","invalid_block":[],"as_hex":"","signer":""});
    let txs: Vec<_> = requested
        .iter()
        .map(|id| rows.get(id).unwrap_or(&missing))
        .collect();
    let hex: Vec<_> = txs.iter().map(|row| &row["as_hex"]).collect();
    Ok(json!({"txs":txs,"txs_as_hex":hex,"status":"OK"}))
}
