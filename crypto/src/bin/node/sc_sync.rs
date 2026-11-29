// SPDX-License-Identifier: BSD-3-Clause
use super::{chain, ChainStore};
use dero_crypto::{block::Block, graviton::tree_keys, transaction::Transaction};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

type Hash = [u8; 32];
pub(super) const REFERENCE_STATE_UNAVAILABLE: &str =
    "transaction reference balance snapshot unavailable";
type Rpc<'a> = dyn FnMut(&str, Value) -> Result<Value, String> + 'a;

struct PeerBlock {
    block: Block,
    state_root: Option<Hash>,
}

fn hash(value: &Value) -> Result<Hash, String> {
    hex::decode(value.as_str().ok_or("expected hex hash")?)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "invalid hash length".into())
}

/// The pinned Go v4 validator hashes the ordered serialized non-miner bodies,
/// including their proofs. Transaction IDs alone cover only the core statements.
pub(super) fn verify_body_commitment(block: &Block, bodies: &[Vec<u8>]) -> Result<(), String> {
    if block.major_version < 4 {
        return Ok(());
    }
    if bodies.len() != block.tx_hashes.len() {
        return Err("incomplete transaction bodies for v4 commitment".into());
    }
    if body_commitment(bodies) != block.proof {
        return Err("block transaction-body commitment mismatch".into());
    }
    Ok(())
}

pub(super) fn body_commitment(bodies: &[Vec<u8>]) -> Hash {
    use dero_crypto::balance_serdes::uvarint_encode;
    use sha2::{Digest, Sha256};

    let mut digest = Sha256::new();
    digest.update(b"DERO/HF4/TX-BODIES\0");
    digest.update(uvarint_encode(bodies.len() as u64));
    for body in bodies {
        digest.update(uvarint_encode(body.len() as u64));
        digest.update(body);
    }
    digest.finalize().into()
}

fn fetch_block(rpc: &mut Rpc, height: u64) -> Result<PeerBlock, String> {
    let reply = rpc("DERO.GetBlock", json!({"height":height}))?;
    if reply.get("status").is_some_and(|s| s != "OK") {
        return Err("peer did not return a canonical block".into());
    }
    let raw = hex::decode(reply["blob"].as_str().ok_or("missing block blob")?)
        .map_err(|e| e.to_string())?;
    let block = Block::deserialize(&raw)?;
    if block.height != height || block.serialize(false) != raw {
        return Err(format!(
            "unsupported block encoding or non-linear chain at topoheight {height}"
        ));
    }
    let id = block.get_hash();
    if let Some(header) = reply.get("block_header") {
        if hash(&header["hash"])? != id
            || header["topoheight"].as_u64() != Some(height)
            || header["orphan_status"].as_bool() != Some(false)
        {
            return Err(format!(
                "block header conflicts with canonical slot {height}"
            ));
        }
    }
    let info: Value = serde_json::from_str(reply["json"].as_str().ok_or("missing block JSON")?)
        .map_err(|e| e.to_string())?;
    if info.get("blid").is_some_and(|v| hash(v) != Ok(id))
        || info["height"].as_u64() != Some(height)
    {
        return Err(format!(
            "block metadata conflicts with blob at topoheight {height}"
        ));
    }
    let declared: Vec<Hash> = match &info["tx_hashes"] {
        Value::Null if block.tx_hashes.is_empty() => Vec::new(),
        Value::Array(rows) => rows.iter().map(hash).collect::<Result<_, _>>()?,
        _ => return Err("invalid block transaction list".into()),
    };
    if declared != block.tx_hashes
        || declared.iter().collect::<HashSet<_>>().len() != declared.len()
    {
        return Err("block transaction list conflicts with blob or contains duplicates".into());
    }
    let state_root = info.get("roothash").map(hash).transpose()?;
    Ok(PeerBlock { block, state_root })
}

fn load_tx(
    rpc: &mut Rpc,
    id: Hash,
    block: Hash,
    height: u64,
    allow_lax: bool,
) -> Result<(Transaction, Vec<u8>), String> {
    let reply = rpc(
        "DERO.GetTransaction",
        json!({"txs_hashes":[hex::encode(id)]}),
    )?;
    if reply.get("status").is_some_and(|s| s != "OK") {
        return Err("peer did not return a confirmed transaction".into());
    }
    let rows = reply["txs"]
        .as_array()
        .filter(|rows| rows.len() == 1)
        .ok_or("missing unique transaction row")?;
    let row = rows[0].as_object().ok_or("invalid transaction row")?;
    if row
        .get("block_height")
        .is_some_and(|v| v.as_u64() != Some(height))
    {
        return Err("transaction block height mismatch".into());
    }
    if ["in_pool", "ignored"]
        .iter()
        .any(|name| row.get(*name).is_some_and(|v| v.as_bool() != Some(false)))
    {
        return Err("transaction is unconfirmed or ignored".into());
    }
    if let Some(invalid) = row.get("invalid_block").filter(|v| !v.is_null()) {
        for entry in invalid.as_array().ok_or("invalid_block must be an array")? {
            if hash(entry)? == block {
                return Err("peer marks this transaction invalid in its block".into());
            }
        }
    }
    for (name, expected) in [("tx_hash", id), ("valid_block", block)] {
        if let Some(v) = row.get(name) {
            if name == "tx_hash" && v.as_str() == Some("") {
                continue;
            } // native daemon leaves it empty
            if hash(v)? != expected {
                return Err(format!("transaction {name} mismatch"));
            }
        }
    }
    // Native derod returns txs_as_hex alongside txs. Older simulator RPCs put the blob on the row.
    let top = match reply.get("txs_as_hex") {
        Some(Value::Array(items)) if items.len() == 1 => {
            Some(items[0].as_str().ok_or("invalid txs_as_hex")?)
        }
        None => None,
        _ => return Err("invalid txs_as_hex cardinality".into()),
    };
    let row_blob = row.get("blob").and_then(Value::as_str);
    if let (Some(a), Some(b)) = (top, row_blob) {
        if !a.eq_ignore_ascii_case(b) {
            return Err("conflicting transaction blobs".into());
        }
    }
    let raw = hex::decode(top.or(row_blob).ok_or("missing transaction body")?)
        .map_err(|e| e.to_string())?;
    let tx = Transaction::deserialize(&raw, 3).or_else(|err| {
        if allow_lax {
            Transaction::deserialize_skip_proofs(&raw)
        } else {
            Err(err)
        }
    })?;
    let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(3);
    let core = tx.serialize_core_statement(bpp);
    if !raw.starts_with(&core) || dero_crypto::keccak::keccak256(&core) != id {
        return Err(format!(
            "body does not match block transaction {}",
            hex::encode(id)
        ));
    }
    Ok((tx, raw))
}

fn rpc_method_not_found(error: &str) -> bool {
    error
        .strip_prefix("rpc error: ")
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .is_some_and(|rpc_error| rpc_error["code"].as_i64() == Some(-32601))
}

fn load_genesis_rows(
    tree: &mut dero_crypto::graviton::Tree,
    entries: &Value,
) -> Result<(), String> {
    for entry in entries.as_array().ok_or("missing genesis snapshot rows")? {
        let key = hex::decode(entry["key"].as_str().ok_or("missing genesis key")?)
            .map_err(|e| e.to_string())?;
        let value = hex::decode(entry["value"].as_str().ok_or("missing genesis value")?)
            .map_err(|e| e.to_string())?;
        if tree.get(&key).is_some() {
            return Err("duplicate genesis snapshot key".into());
        }
        tree.put(&key, &value);
    }
    Ok(())
}

fn seed(
    rpc: &mut Rpc,
    store: &mut ChainStore,
    genesis: PeerBlock,
    simulator: bool,
    peer_height: u64,
) -> Result<(), String> {
    if !genesis.block.tips.is_empty() || !genesis.block.tx_hashes.is_empty() {
        return Err("unsupported nonempty genesis references".into());
    }
    verify_body_commitment(&genesis.block, &[])?;
    let stock = simulator && super::simulator_genesis::matches_stock_genesis(&genesis.block);
    let stock_root = match rpc("DERO.DumpBalances", json!({"height":0})) {
        Ok(dump) => {
            if dump.get("status").is_some_and(|status| status != "OK") {
                return Err("peer did not provide a usable genesis snapshot".into());
            }
            load_genesis_rows(&mut store.balance, &dump["entries"])?;
            if stock {
                load_genesis_rows(&mut store.sc_meta, &dump["meta_entries"])?;
                for (field, actual) in [
                    ("root", store.balance.hash()),
                    ("meta_root", store.sc_meta.hash()),
                ] {
                    if dump
                        .get(field)
                        .is_some_and(|value| hash(value) != Ok(actual))
                    {
                        return Err("stock simulator genesis dump root mismatch".into());
                    }
                }
            } else if dump
                .get("meta_entries")
                .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
            {
                return Err("genesis includes contract metadata without contract data".into());
            }
            stock.then(|| store.roothash())
        }
        Err(error) if rpc_method_not_found(&error) => {
            chain::add_complete_block(
                &mut store.balance,
                &mut store.sc_meta,
                &genesis.block,
                &[],
                0,
                true,
                store.k0_floor,
                store.hf4_activation_height,
                &store.sc_data_trees,
            )?;
            if stock {
                let root = super::simulator_genesis::native_state_root(&genesis.block, rpc)?;
                if !super::simulator_genesis::is_known_state_root(&root) {
                    return Err("unsupported stock simulator genesis state root".into());
                }
                super::simulator_genesis::add_premine(&mut store.balance)?;
                Some(root)
            } else {
                None
            }
        }
        Err(error) => return Err(error),
    };
    if let Some(root) = stock_root {
        super::simulator_genesis::complete(store, root, peer_height, rpc)?;
    }
    let root = store.roothash();
    if genesis.state_root.is_some_and(|r| r != root) {
        return Err("genesis state root mismatch".into());
    }
    let rows = |tree: &dero_crypto::graviton::Tree| {
        tree_keys(tree)
            .into_iter()
            .filter_map(|k| tree.get(&k).map(|v| (k, v)))
            .collect()
    };
    store.genesis_snapshot = Some((rows(&store.balance), rows(&store.sc_meta)));
    store.blocks.push((genesis.block, vec![]));
    store.txids.push(vec![]);
    store.raw_txs.push(vec![]);
    store.roothashes.push(root);
    store.snapshot();
    Ok(())
}

fn advance(
    rpc: &mut Rpc,
    store: &mut ChainStore,
    target: u64,
    simulator: bool,
) -> Result<u64, String> {
    let mut count = 0;
    let stock = simulator
        && store
            .blocks
            .first()
            .is_some_and(|(b, _)| super::simulator_genesis::matches_stock_genesis(b));
    for height in store.height + 1..=target {
        let PeerBlock { block, state_root } = fetch_block(rpc, height)?;
        let parent = store
            .blocks
            .last()
            .ok_or("missing previous block")?
            .0
            .get_hash();
        if !block.tips.contains(&parent)
            || block.tips.iter().any(|tip| {
                *tip != parent && !store.blocks.iter().any(|(b, _)| b.get_hash() == *tip)
            })
        {
            return Err(format!(
                "canonical branch changed or parent missing at height {height}"
            ));
        }
        let block_hash = block.get_hash();
        let allow_lax = simulator && state_root.is_some();
        let (txs, raws): (Vec<_>, Vec<_>) = block
            .tx_hashes
            .iter()
            .map(|id| load_tx(rpc, *id, block_hash, height, allow_lax))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .unzip();
        let root = match state_root {
            None if stock => Some(super::simulator_genesis::native_state_root(&block, rpc)?),
            other => other,
        };
        let migration = if stock
            && store.roothashes.first() == Some(&super::simulator_genesis::DELAYED_STATE_ROOT)
            && store.sc_meta.get(&migration_id()).is_none()
        {
            super::simulator_genesis::observed_migration(height, rpc)?
        } else {
            None
        };
        apply_complete(store, block, txs, raws, root, migration)?;
        count += 1;
    }
    Ok(count)
}

fn migration_id() -> Hash {
    let mut id = [0; 32];
    id[31] = 2;
    id
}

pub(super) fn apply_complete(
    store: &mut ChainStore,
    block: Block,
    mut txs: Vec<Transaction>,
    raws: Vec<Vec<u8>>,
    state_root: Option<Hash>,
    migration: Option<(dero_crypto::graviton::Tree, Vec<u8>)>,
) -> Result<(), String> {
    verify_body_commitment(&block, &raws)?;
    store.bind_reference_rings(&mut txs)?;
    let height = block.height;
    let (mut balance, mut meta) = (store.balance.clone(), store.sc_meta.clone());
    let mut prior = std::borrow::Cow::Borrowed(&store.sc_data_trees);
    if let Some((tree, flags_and_root)) = migration {
        meta.put(&migration_id(), &flags_and_root);
        prior.to_mut().insert(migration_id(), tree);
    }
    let (_, b, m, data) = chain::add_complete_block(
        &mut balance,
        &mut meta,
        &block,
        &txs,
        height,
        false,
        store.k0_floor,
        store.hf4_activation_height,
        prior.as_ref(),
    )?;
    let root = std::array::from_fn(|i| b[i] ^ m[i]);
    if state_root.is_some_and(|expected| expected != root) {
        return Err(format!("state root mismatch at {height}"));
    }
    store.balance = balance;
    store.sc_meta = meta;
    store.token_trees = data.clone();
    store.sc_data_trees = data;
    store.txids.push(block.tx_hashes.clone());
    store.raw_txs.push(raws);
    store.blocks.push((block, txs));
    store.roothashes.push(root);
    store.height = height;
    store.snapshot();
    Ok(())
}

// The bodyless P2P protocol extends a locally known chain only. HTTP owns fork replay.
pub(super) fn p2p_extensions(store: &ChainStore, response: &Value) -> Result<Vec<Hash>, String> {
    let check = || -> Result<Vec<Hash>, String> {
        let genesis = store
            .blocks
            .first()
            .ok_or("genesis unavailable")?
            .0
            .get_hash();
        let start = response
            .get("STH")
            .unwrap_or(&response["SH"])
            .as_u64()
            .ok_or("missing start slot")?;
        let start = usize::try_from(start).map_err(|_| "invalid start slot")?;
        let entries = response["BLIST"]
            .as_array()
            .ok_or("missing P2P block list")?;
        let mut hashes = entries.iter().map(hash).collect::<Result<Vec<_>, _>>()?;
        if hashes.last() == Some(&genesis) && (hashes.len() > 1 || start > 0) {
            hashes.pop(); // Rust peers append a genesis locator after the consecutive slots.
        }
        if start > store.blocks.len() {
            return Err("advertised chain has a gap".into());
        }
        let mut next = Vec::new();
        for (offset, id) in hashes.into_iter().enumerate() {
            let slot = start.checked_add(offset).ok_or("invalid slot")?;
            if let Some((block, _)) = store.blocks.get(slot) {
                if id != block.get_hash() {
                    return Err("advertised chain diverges from local history".into());
                }
            } else {
                next.push(id);
            }
        }
        Ok(next)
    };
    check().map_err(|e| format!("{e}; use HTTP sync for full replay"))
}

pub(super) fn apply_p2p_empty(
    store: &mut ChainStore,
    requested: Hash,
    response: &Value,
) -> Result<(), String> {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if !store.contract_views.is_complete() {
            return Err("previous contract state is incomplete".into());
        }
        let entries = response["CBLOCKS"]
            .as_array()
            .filter(|v| v.len() == 1)
            .ok_or("expected one requested block")?;
        let entry = &entries[0];
        let blob = if entry.is_object() {
            if entry
                .get("TXS")
                .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
            {
                return Err("block includes transaction bodies".into());
            }
            entry["BLOCK"].as_str()
        } else {
            entry.as_str()
        }
        .ok_or("unsupported P2P block record")?;
        let raw = hex::decode(blob).map_err(|e| e.to_string())?;
        let block = Block::deserialize(&raw)?;
        if block.serialize(false) != raw || block.get_hash() != requested {
            return Err("P2P body does not match requested hash".into());
        }
        let parent = store
            .blocks
            .last()
            .ok_or("genesis unavailable")?
            .0
            .get_hash();
        if block.height != store.blocks.len() as u64
            || store.height.checked_add(1) != Some(block.height)
            || block.tips.as_slice() != [parent]
        {
            return Err("P2P block does not extend the canonical tip".into());
        }
        let miner_key = dero_crypto::curve::decode_compressed(&block.miner_tx.miner_address)
            .map_err(|_| "invalid miner address")?;
        if dero_crypto::curve::encode_compressed(&miner_key).as_slice()
            != block.miner_tx.miner_address
        {
            return Err("noncanonical miner address".into());
        }
        if block.miner_tx.tx_type != dero_crypto::transaction::TX_COINBASE {
            return Err("P2P extension has no coinbase".into());
        }
        if !block.tx_hashes.is_empty() {
            return Err("transaction-bearing block requires transaction bodies".into());
        }
        if store.roothashes.first() == Some(&super::simulator_genesis::DELAYED_STATE_ROOT)
            && store.sc_meta.get(&migration_id()).is_none()
        {
            return Err("use HTTP sync to verify simulator contract activation".into());
        }
        apply_complete(store, block, vec![], vec![], None, None)
    }))
    .map_err(|_| "unsupported P2P block or transition".to_string())
    .and_then(|r| r);
    result.map_err(|e| format!("{e}; use HTTP sync for full bodies and replay"))
}

pub(super) fn sync(
    store: &mut ChainStore,
    simulator: bool,
    limit: u64,
    rpc: &mut Rpc,
) -> Result<u64, String> {
    // A few native parsers/transition paths panic on unsupported data. Keep peer
    // failures from unwinding through the node's lock. Each block is staged first.
    catch_unwind(AssertUnwindSafe(|| {
        sync_inner(store, simulator, limit, rpc)
    }))
    .map_err(|_| "unsupported peer block or transaction".to_owned())?
}

fn sync_inner(
    store: &mut ChainStore,
    simulator: bool,
    limit: u64,
    rpc: &mut Rpc,
) -> Result<u64, String> {
    let info = rpc("DERO.GetInfo", json!({}))?;
    let peer_height = info
        .get("topoheight")
        .unwrap_or(&info["height"])
        .as_u64()
        .ok_or("missing peer topoheight")?;
    // Older simulator checkpoints could retain the same block IDs while
    // omitting the stock genesis accounts. Rebuild in a separate store.
    let stock_genesis = simulator
        && store
            .blocks
            .first()
            .is_some_and(|(block, _)| super::simulator_genesis::matches_stock_genesis(block));
    let repair_genesis = stock_genesis
        && !store
            .roothashes
            .first()
            .is_some_and(super::simulator_genesis::is_known_state_root);
    if stock_genesis && !repair_genesis {
        // This simulator uses the same genesis header for different initial
        // contract sets. Agree on its state before extending a saved chain.
        let remote = fetch_block(rpc, 0)?;
        if remote.block.get_hash() != store.blocks[0].0.get_hash() {
            return Err("peer genesis differs from configured chain".into());
        }
        let root = match remote.state_root {
            Some(root) => root,
            None => super::simulator_genesis::native_state_root(&remote.block, rpc)?,
        };
        if store.roothashes.first() != Some(&root) {
            return Err("peer simulator genesis state differs from checkpoint".into());
        }
    }
    if peer_height < store.height {
        if repair_genesis {
            return Err(
                "peer is behind the saved checkpoint and cannot rebuild simulator state".into(),
            );
        }
        return Ok(0);
    }
    let target = if limit == 0 {
        peer_height
    } else {
        store.height.saturating_add(limit).min(peer_height)
    };
    if let Some((tip, _)) = store.blocks.last() {
        if !repair_genesis
            && fetch_block(rpc, store.height)?.block.get_hash() == tip.get_hash()
            && store.contract_views.is_complete()
        {
            match advance(rpc, store, target, simulator) {
                // A checkpoint written by a previous release may have kept
                // only the tip. Reconstruct its missing history in a new store.
                Err(err) if err == REFERENCE_STATE_UNAVAILABLE => (),
                outcome => return outcome,
            }
        }
    }
    let genesis = fetch_block(rpc, 0)?;
    if store
        .blocks
        .first()
        .is_some_and(|(b, _)| b.get_hash() != genesis.block.get_hash())
    {
        return Err("peer genesis differs from configured chain".into());
    }
    let mut next = ChainStore::new(simulator);
    next.k0_floor = store.k0_floor;
    next.hf4_activation_height = store.hf4_activation_height;
    seed(rpc, &mut next, genesis, simulator, peer_height)?;
    let applied = advance(rpc, &mut next, target, simulator)?;
    if fetch_block(rpc, target)?.block.get_hash() != next.blocks.last().unwrap().0.get_hash() {
        return Err("peer branch changed while rebuilding state".into());
    }
    *store = next;
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dero_crypto::transaction::{TX_COINBASE, TX_PREMINE, TX_REGISTRATION};

    fn transaction(kind: u64, serial: u8) -> Transaction {
        Transaction {
            version: 1,
            source_network: 0,
            dest_network: 0,
            tx_type: kind,
            value: 0,
            miner_address: hex::decode(
                "1f9bcc1208dee302769931ad378a4c0c4b2c21b0cfb3e752607e12d2b6fa642500",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            c: [serial; 32],
            s: [serial; 32],
            height: 0,
            blid: [0; 32],
            scdata: Default::default(),
            payloads: vec![],
        }
    }

    fn branch(stamp: u64, ids: Vec<Hash>) -> Vec<Block> {
        let genesis = Block {
            major_version: 1,
            minor_version: 0,
            timestamp: 0,
            height: 0,
            miner_tx: transaction(TX_PREMINE, 0),
            proof: [0; 32],
            tips: vec![],
            mini_blocks: vec![],
            tx_hashes: vec![],
        };
        let block = Block {
            timestamp: stamp,
            height: 1,
            miner_tx: transaction(TX_COINBASE, 0),
            tips: vec![genesis.get_hash()],
            tx_hashes: ids,
            ..genesis.clone()
        };
        vec![genesis, block]
    }

    fn block_reply(block: &Block) -> Value {
        json!({"blob":hex::encode(block.serialize(false)),
               "block_header":{"hash":hex::encode(block.get_hash()),"topoheight":block.height,"orphan_status":false},
               "json":json!({"height":block.height, "tx_hashes":block.tx_hashes.iter().map(hex::encode).collect::<Vec<_>>()}).to_string()})
    }

    fn native_tx(tx: &Transaction, block: &Block) -> Value {
        json!({"status":"OK", "txs_as_hex":[hex::encode(tx.serialize(3))],
               "txs":[{"tx_hash":"", "valid_block":hex::encode(block.get_hash()),"in_pool":false,"ignored":false}]})
    }

    fn response(
        blocks: &[Block],
        method: &str,
        params: Value,
        tx: &Value,
    ) -> Result<Value, String> {
        match method {
            "DERO.GetInfo" => Ok(json!({"topoheight":blocks.len()-1})),
            "DERO.GetBlock" => Ok(block_reply(
                &blocks[params["height"].as_u64().unwrap() as usize],
            )),
            "DERO.DumpBalances" => Err(format!(
                "rpc error: {}",
                json!({"code":-32601,"message":"method not found"})
            )),
            "DERO.GetTransaction" => Ok(tx.clone()),
            _ => panic!("unexpected RPC {method}"),
        }
    }

    #[test]
    fn genesis_fallback_requires_method_not_found() {
        let blocks = branch(1, vec![]);
        let run = |reply: Result<Value, String>| {
            let mut store = ChainStore::new(true);
            seed(
                &mut |_, _| reply.clone(),
                &mut store,
                PeerBlock {
                    block: blocks[0].clone(),
                    state_root: None,
                },
                true,
                1,
            )
        };
        assert!(run(Err(format!(
            "rpc error: {}",
            json!({"code":-32601,"message":"Method not found"})
        )))
        .is_ok());
        for reply in [
            Err("connection reset".into()),
            Err(format!(
                "rpc error: {}",
                json!({"code":-32000,"message":"historical balance snapshot unavailable"})
            )),
            Err("method not found".into()),
            Ok(json!({"status":"BUSY","entries":[]})),
            Ok(json!({"entries":[{"key":"bad"}]})),
        ] {
            assert!(run(reply).is_err());
        }
    }

    #[test]
    fn pinned_go_body_commitment_vectors() {
        // Last vector uses the pinned Go blockchain/regpool public registration
        // fixture. Native Deserialize, IsRegistrationValid, and Serialize all passed.
        let registration = hex::decode(concat!(
            "010000010ccf5f06ed0d8b66da41b3054438996fb57801e57b0809fec9816432715a1ae900",
            "04e22ceb7a312c7a5d1e19dd5eb6bec3ba182a77fdbd0004ac7ea2bece9cc8a001",
            "41663a9d5680f724ee9bfe4cf27e3a88e74986923e05f533d46643b052f397"
        ))
        .unwrap();
        let tx = Transaction::deserialize(&registration, 3).unwrap();
        assert_eq!(
            hex::encode(tx.get_hash(3)),
            "d6aa5645f604c960d3aa31fe6610817a078ee074b169941de15092a004788718"
        );
        assert_eq!(tx.serialize(3), registration);
        let mut block = branch(1, vec![]).pop().unwrap();
        block.major_version = 4;
        for (bodies, digest) in [
            (
                vec![],
                "82d2c12431b98d47f03b2663cccc764b1e05fad384a0c713e222db15a618cf7b",
            ),
            (
                vec![vec![1, 2], vec![3]],
                "1f892fcf24b36f7d2e76efc337b67d3adcfd31a9bb646da068509a722c4469e3",
            ),
            (
                vec![registration],
                "00fb5c9901b69cff7fb7b03b7bfada7a92db58f854c41dd06489b598c52809cf",
            ),
        ] {
            block.tx_hashes = vec![[0; 32]; bodies.len()];
            block.proof = hex::decode(digest).unwrap().try_into().unwrap();
            verify_body_commitment(&block, &bodies).unwrap();
            if bodies.len() == 2 {
                let mut swapped = bodies.clone();
                swapped.reverse();
                assert!(verify_body_commitment(&block, &swapped).is_err());
            }
            if !bodies.is_empty() {
                let mut changed = bodies.clone();
                changed[0].push(0);
                assert!(verify_body_commitment(&block, &changed).is_err());
            }
            block.proof[0] ^= 1;
            assert!(verify_body_commitment(&block, &bodies).is_err());
        }
        block.major_version = 3;
        verify_body_commitment(&block, &[]).unwrap();
    }

    #[test]
    fn v4_empty_body_commitment_checked_before_publishing_http_or_p2p_block() {
        let mut blocks = branch(9, vec![]);
        blocks[1].major_version = 4;
        let mut store = ChainStore::new(true);
        sync(&mut store, true, 0, &mut |m, p| {
            response(&blocks[..1], m, p, &Value::Null)
        })
        .unwrap();
        let root = store.roothash();
        let error = sync(&mut store, true, 0, &mut |m, p| {
            response(&blocks, m, p, &Value::Null)
        })
        .unwrap_err();
        assert!(error.contains("transaction-body commitment mismatch"));
        let object = |b: &Block| json!({"CBLOCKS":[hex::encode(b.serialize(false))]});
        assert!(apply_p2p_empty(&mut store, blocks[1].get_hash(), &object(&blocks[1])).is_err());
        assert_eq!((store.height, store.roothash()), (0, root));
        blocks[1].proof =
            hex::decode("82d2c12431b98d47f03b2663cccc764b1e05fad384a0c713e222db15a618cf7b")
                .unwrap()
                .try_into()
                .unwrap();
        apply_p2p_empty(&mut store, blocks[1].get_hash(), &object(&blocks[1])).unwrap();
        assert_eq!(store.height, 1);
    }

    #[test]
    fn native_and_legacy_bodies_bind_to_the_header_id() {
        let tx = transaction(TX_REGISTRATION, 1);
        let other = transaction(TX_REGISTRATION, 2);
        let id = tx.get_hash(3);
        let blocks = branch(1, vec![id]);
        let good = native_tx(&tx, &blocks[1]);
        let block_id = blocks[1].get_hash();
        for reply in [
            good.clone(),
            json!({"txs":[{"blob":hex::encode(tx.serialize(3))}]}),
        ] {
            let (seen, bytes) =
                load_tx(&mut |_, _| Ok(reply.clone()), id, block_id, 1, false).unwrap();
            assert_eq!(bytes, tx.serialize(3));
            assert_eq!(seen.get_hash(3), id);
        }
        for bad in [
            native_tx(&other, &blocks[1]),
            json!({"status":"BUSY","txs":[{}],"txs_as_hex":good["txs_as_hex"]}),
            json!({"txs":[{"block_height":2}],"txs_as_hex":good["txs_as_hex"]}),
            json!({"txs":[{"invalid_block":[hex::encode(block_id)]}],"txs_as_hex":good["txs_as_hex"]}),
            json!({"txs":[{}]}),
            json!({"txs":[{},{}],"txs_as_hex":[hex::encode(tx.serialize(3))]}),
            json!({"txs":[{"in_pool":true}],"txs_as_hex":good["txs_as_hex"]}),
            json!({"txs":[{"valid_block":hex::encode([3u8;32])}],"txs_as_hex":good["txs_as_hex"]}),
            json!({"txs":[{"blob":hex::encode(other.serialize(3))}],"txs_as_hex":good["txs_as_hex"]}),
        ] {
            assert!(load_tx(&mut |_, _| Ok(bad.clone()), id, block_id, 1, true).is_err());
        }
    }

    #[test]
    fn equal_height_fork_requires_complete_replay_before_replacement() {
        let tx = transaction(TX_REGISTRATION, 9);
        let first = branch(1, vec![]);
        let second = branch(2, vec![tx.get_hash(3)]);
        let mut store = ChainStore::new(true);
        sync(&mut store, true, 0, &mut |m, p| {
            response(&first, m, p, &Value::Null)
        })
        .unwrap();
        let old_tip = store.blocks[1].0.get_hash();
        let old_root = store.roothash();

        assert!(sync(&mut store, true, 0, &mut |m, p| response(
            &second,
            m,
            p,
            &json!({"txs":[{}]})
        ))
        .is_err());
        assert_eq!(store.blocks[1].0.get_hash(), old_tip);
        assert_eq!(store.roothash(), old_root);
        assert!(store.contract_views.get(1, old_tip, &[0; 32]).is_ok());

        let good = native_tx(&tx, &second[1]);
        let mut reads = 0;
        let res = sync(&mut store, true, 0, &mut |m, p| {
            if m == "DERO.GetBlock" && p["height"] == 1 {
                reads += 1;
                if reads == 3 {
                    return Ok(block_reply(&first[1]));
                }
            }
            response(&second, m, p, &good)
        });
        assert!(res.is_err());
        assert_eq!(store.blocks[1].0.get_hash(), old_tip);
        assert_eq!(
            sync(&mut store, true, 0, &mut |m, p| response(
                &second, m, p, &good
            ))
            .unwrap(),
            1
        );
        let new_tip = second[1].get_hash();
        assert_eq!(store.blocks[1].0.get_hash(), new_tip);
        assert_eq!(store.txids[1], vec![tx.get_hash(3)]);
        assert_eq!(store.raw_txs[1], vec![tx.serialize(3)]);
        assert!(store.contract_views.get(1, old_tip, &[0; 32]).is_err());
        assert_eq!(
            sync(&mut store, true, 0, &mut |m, p| response(
                &second, m, p, &good
            ))
            .unwrap(),
            0
        );
    }

    #[test]
    fn p2p_extends_only_connected_requested_empty_blocks() {
        let blocks = branch(4, vec![]);
        let mut store = ChainStore::new(true);
        sync(&mut store, true, 0, &mut |m, p| {
            response(&blocks[..1], m, p, &Value::Null)
        })
        .unwrap();
        let genesis = blocks[0].get_hash();
        let next = blocks[1].get_hash();
        let list =
            json!({"SH":0,"BLIST":[hex::encode(genesis),hex::encode(next),hex::encode(genesis)]});
        assert_eq!(p2p_extensions(&store, &list).unwrap(), vec![next]);
        for bad in [
            json!({"SH":2,"BLIST":[hex::encode(next)]}),
            json!({"SH":0,"BLIST":[hex::encode(next)]}),
            json!({"SH":1,"BLIST":["bad"]}),
        ] {
            assert!(p2p_extensions(&store, &bad).unwrap_err().contains("HTTP"));
        }
        let raw = |b: &Block| hex::encode(b.serialize(false));
        let root = store.roothash();
        let mut fork = blocks[1].clone();
        fork.tips = vec![[8; 32]];
        let transaction_block = &branch(5, vec![[9; 32]])[1];
        let mut wrong_height = blocks[1].clone();
        wrong_height.height = 3;
        let mut bad_miner = blocks[1].clone();
        bad_miner.miner_tx.miner_address = [0; 33];
        for (id, reply) in [
            (next, json!({"CBLOCKS":[]})),
            (next, json!({"CBLOCKS":[raw(&blocks[1]), raw(&blocks[1])]})),
            ([7; 32], json!({"CBLOCKS":[raw(&blocks[1])]})),
            (
                next,
                json!({"CBLOCKS":[{"BLOCK":raw(&blocks[1]),"TXS":["01"]}]}),
            ),
            (fork.get_hash(), json!({"CBLOCKS":[raw(&fork)]})),
            (
                transaction_block.get_hash(),
                json!({"CBLOCKS":[raw(transaction_block)]}),
            ),
            (
                wrong_height.get_hash(),
                json!({"CBLOCKS":[raw(&wrong_height)]}),
            ),
            (bad_miner.get_hash(), json!({"CBLOCKS":[raw(&bad_miner)]})),
        ] {
            assert!(apply_p2p_empty(&mut store, id, &reply)
                .unwrap_err()
                .contains("HTTP"));
            assert_eq!(
                (store.height, store.blocks.len(), store.roothashes.len()),
                (0, 1, 1)
            );
            assert_eq!(store.roothash(), root);
        }
        let id = [4; 32];
        let mut contract = dero_crypto::graviton::Tree::new("example");
        contract.put(b"k", b"v");
        store.sc_data_trees.insert(id, contract);
        apply_p2p_empty(
            &mut store,
            next,
            &json!({"CBLOCKS":[{"BLOCK":raw(&blocks[1])}]}),
        )
        .unwrap();
        assert_eq!(store.height, 1);
        assert_eq!(store.roothashes[1], store.roothash());
        assert_eq!(store.txids.len(), 2);
        assert!(store.raw_txs[1].is_empty());
        assert_eq!(store.token_trees[&id].get(b"k"), Some(b"v".to_vec()));
        assert!(store.contract_views.get(1, next, &id).unwrap().is_some());
    }

    #[test]
    fn p2p_wire_requests_the_announced_extension() {
        use dero_crypto::p2p::{cbor, decode_map, read_frame, write_frame};
        let blocks = branch(8, vec![]);
        let mut store = ChainStore::new(true);
        sync(&mut store, true, 0, &mut |m, p| {
            response(&blocks[..1], m, p, &Value::Null)
        })
        .unwrap();
        let genesis = blocks[0].get_hash();
        let expected = blocks[1].get_hash();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for (seq, method) in [
                (0, "Peer.Handshake"),
                (1, "Peer.Chain"),
                (2, "Peer.GetObject"),
            ] {
                let header = decode_map(&read_frame(&mut stream).unwrap());
                let request = decode_map(&read_frame(&mut stream).unwrap());
                assert_eq!(header["M"], method);
                assert_eq!(header["S"], seq);
                let body = match method {
                    "Peer.Chain" => {
                        assert_eq!(request["BLIST"], json!([hex::encode(genesis)]));
                        assert_eq!(request["TOPO"], json!([0]));
                        let mut list = cbor::array(2);
                        list.extend(cbor::bytes(&genesis));
                        list.extend(cbor::bytes(&expected));
                        let mut body = cbor::map(2);
                        body.extend(cbor::kv("STH", &cbor::uint(0)));
                        body.extend(cbor::kv("BLIST", &list));
                        body
                    }
                    "Peer.GetObject" => {
                        assert_eq!(request["BLIST"], json!([hex::encode(expected)]));
                        let mut rows = cbor::array(1);
                        rows.extend(cbor::bytes(&blocks[1].serialize(false)));
                        let mut body = cbor::map(1);
                        body.extend(cbor::kv("CBLOCKS", &rows));
                        body
                    }
                    _ => cbor::map(0),
                };
                write_frame(&mut stream, &cbor::header("", seq, "")).unwrap();
                write_frame(&mut stream, &body).unwrap();
            }
        });
        assert_eq!(
            super::super::p2p_sync_from(&mut store, &addr, true, 0).unwrap(),
            1
        );
        peer.join().unwrap();
        assert_eq!(store.blocks.last().unwrap().0.get_hash(), expected);
    }

    #[test]
    fn transactions_stay_in_serialized_header_order() {
        let a = transaction(TX_REGISTRATION, 13);
        let b = transaction(TX_REGISTRATION, 16);
        let ids = vec![b.get_hash(3), a.get_hash(3)];
        let blocks = branch(1, ids.clone());
        let mut store = ChainStore::new(true);
        let mut requested = Vec::new();
        sync(&mut store, true, 0, &mut |method, params| {
            if method == "DERO.GetTransaction" {
                let id = hash(&params["txs_hashes"][0])?;
                requested.push(id);
                return Ok(native_tx(if id == ids[0] { &b } else { &a }, &blocks[1]));
            }
            response(&blocks, method, params, &Value::Null)
        })
        .unwrap();
        assert_eq!(requested, ids);
        assert_eq!(store.txids[1], ids);
        assert_eq!(store.raw_txs[1], vec![b.serialize(3), a.serialize(3)]);

        let mut mismatched = block_reply(&blocks[1]);
        mismatched["json"] = json!({"height":1, "tx_hashes":[]}).to_string().into();
        assert!(fetch_block(&mut |_, _| Ok(mismatched.clone()), 1).is_err());
    }

    #[test]
    fn bad_header_or_root_cannot_advance_a_complete_tip() {
        let blocks = branch(1, vec![]);
        let mut store = ChainStore::new(true);
        sync(&mut store, true, 0, &mut |m, p| {
            response(&blocks[..1], m, p, &Value::Null)
        })
        .unwrap();
        let root = store.roothash();
        for bad_header in [true, false] {
            let result = sync(&mut store, true, 0, &mut |m, p| {
                if m == "DERO.GetBlock" && p["height"] == 1 {
                    let mut reply = block_reply(&blocks[1]);
                    if bad_header {
                        reply["block_header"]["hash"] = json!(hex::encode([9u8; 32]));
                    } else {
                        reply["json"] = json!(
                            json!({"height":1,"tx_hashes":[],"roothash":hex::encode([0u8;32])})
                                .to_string()
                        );
                    }
                    return Ok(reply);
                }
                response(&blocks, m, p, &Value::Null)
            });
            assert!(result.is_err());
            assert_eq!(store.blocks.len(), 1);
            assert_eq!(store.height, 0);
            assert_eq!(store.roothash(), root);
        }
    }
}
