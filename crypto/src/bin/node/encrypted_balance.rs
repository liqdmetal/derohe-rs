// SPDX-License-Identifier: BSD-3-Clause
use super::{balance_dump, ChainStore};
use dero_crypto::rpc_addr::address_to_compressed;
use dero_crypto::transaction::TX_REGISTRATION;
use serde_json::{json, Value};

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
    let mut asset = [0; 32];
    if let Some(scid) = params.get("scid") {
        hex::decode_to_slice(scid.as_str().ok_or("invalid scid")?, &mut asset)
            .map_err(|_| "invalid scid")?;
    }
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
    let entry = if asset == [0; 32] {
        balance_dump::account_tree_at(store, block.height)?.get_with_bits(&key)
    } else {
        store
            .contract_views
            .get(topo as u64, block.get_hash(), &asset)?
            .and_then(|tree| tree.get_with_bits(&key))
    };
    let (bits, data) = entry.ok_or("Account Unregistered")?;
    let mut result = json!({"status":"OK","scid":hex::encode(asset),"data":hex::encode(data),"bits":bits,
        "height":block.height,"topoheight":topo,"blockhash":hex::encode(block.get_hash()),"treehash":hex::encode(root),
        "dheight":store.height,"dtopoheight":tip,"dtreehash":hex::encode(store.roothash())});
    if let Some(height) = registration(store, &key) {
        result["registration"] = json!(height);
    }
    Ok(result)
}
