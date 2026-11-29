// SPDX-License-Identifier: BSD-3-Clause
use super::{balance_dump, ChainStore};
use dero_crypto::graviton::{tree_keys, Tree};
use dero_crypto::rpc_addr::{address_to_compressed, compressed_to_address_for_network};
use dero_crypto::transaction::TX_REGISTRATION;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

fn asset_id(params: &Value) -> Result<[u8; 32], String> {
    let mut asset = [0; 32];
    if let Some(scid) = params.get("scid") {
        hex::decode_to_slice(scid.as_str().ok_or("invalid scid")?, &mut asset)
            .map_err(|_| "invalid scid")?;
    }
    Ok(asset)
}

fn asset_tree<'a>(
    store: &'a ChainStore,
    topo: usize,
    asset: &[u8; 32],
) -> Result<Option<Cow<'a, Tree>>, String> {
    let block = &store.blocks.get(topo).ok_or("unknown topoheight")?.0;
    if *asset == [0; 32] {
        return balance_dump::account_tree_at(store, block.height).map(Some);
    }
    Ok(store
        .contract_views
        .get(topo as u64, block.get_hash(), asset)?
        .map(Cow::Borrowed))
}

pub(super) fn random_addresses(
    store: &ChainStore,
    params: &Value,
    mainnet: bool,
) -> Result<Vec<String>, String> {
    let asset = asset_id(params)?;
    let Some(tip) = store.blocks.len().checked_sub(1) else {
        return Ok(vec![]);
    };
    let Some(current) = asset_tree(store, tip, &asset)? else {
        return Ok(vec![]);
    };
    // Match the native wallet's five-block stability check on mature chains.
    let previous = if tip > 100 {
        let Some(tree) = asset_tree(store, tip - 5, &asset)? else {
            return Ok(vec![]);
        };
        Some(tree)
    } else {
        None
    };
    let mut salt = [0; 32];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    let mut keys = tree_keys(&current);
    keys.sort_by_cached_key(|key| {
        Sha256::new()
            .chain_update(salt)
            .chain_update(key)
            .finalize()
    });
    Ok(keys
        .into_iter()
        .filter_map(|key| {
            if previous
                .as_ref()
                .is_some_and(|old| old.get(&key) != current.get(&key))
            {
                return None;
            }
            let public: [u8; 33] = key.try_into().ok()?;
            let point = dero_crypto::curve::decode_compressed(&public).ok()?;
            if dero_crypto::curve::encode_compressed(&point) != public {
                return None;
            }
            compressed_to_address_for_network(&public, mainnet).ok()
        })
        .take(32)
        .collect())
}

fn registration(store: &ChainStore, key: &[u8]) -> Option<u64> {
    if store
        .genesis_snapshot
        .as_ref()
        .is_some_and(|(rows, _)| rows.iter().any(|(k, _)| k == key))
    {
        return Some(0);
    }
    store.blocks.iter().find_map(|(block, txs)| {
        (block.miner_tx.miner_address.as_slice() == key
            || txs
                .iter()
                .any(|tx| tx.tx_type == TX_REGISTRATION && tx.miner_address.as_slice() == key))
        .then_some(block.height)
    })
}

pub(super) fn get(store: &ChainStore, params: &Value) -> Result<Value, String> {
    if !store.contract_views.is_complete() {
        return Err("balance state unavailable".into());
    }
    let key = address_to_compressed(params["address"].as_str().ok_or("expected address")?)?;
    let asset = asset_id(params)?;
    let tip = store.blocks.len().checked_sub(1).ok_or("chain is empty")?;
    let requested = match params.get("topoheight") {
        Some(value) => value.as_i64().ok_or("invalid topoheight")?,
        None => 0,
    };
    let topo = match usize::try_from(requested) {
        Ok(i) if i <= tip && params["treehash"].as_str().unwrap_or("").is_empty() => i,
        _ => tip,
    };
    let block = &store.blocks[topo].0;
    let root = store
        .roothashes
        .get(topo)
        .copied()
        .filter(|r| *r != [0; 32])
        .or_else(|| (topo == tip).then(|| store.roothash()))
        .ok_or("balance root unavailable")?;
    let entry = asset_tree(store, topo, &asset)?.and_then(|tree| tree.get_with_bits(&key));
    let (bits, data) = entry.ok_or("Account Unregistered")?;
    let mut result = json!({"status":"OK","scid":hex::encode(asset),"data":hex::encode(data),"bits":bits,
        "height":block.height,"topoheight":topo,"blockhash":hex::encode(block.get_hash()),"treehash":hex::encode(root),
        "dheight":store.height,"dtopoheight":tip,"dtreehash":hex::encode(store.roothash())});
    if let Some(height) = registration(store, &key) {
        result["registration"] = json!(height);
    }
    Ok(result)
}
