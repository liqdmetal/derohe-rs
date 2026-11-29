use super::ChainStore;
use dero_crypto::graviton::{tree_keys, Tree};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;

#[cfg(test)]
#[path = "balance_dump_tests.rs"]
mod tests;

type Rows = Vec<(Vec<u8>, Vec<u8>)>;
pub(super) type Genesis = (Rows, Rows);

fn rows(tree: &Tree) -> Rows {
    tree_keys(tree)
        .into_iter()
        .map(|key| {
            let value = tree.get(&key).expect("key enumerated from this tree");
            (key, value)
        })
        .collect()
}

fn tree(name: &str, rows: &Rows) -> Result<Tree, String> {
    let mut result = Tree::new(name);
    for (key, value) in rows {
        if result.get(key).is_some() {
            return Err("duplicate key in genesis snapshot".into());
        }
        result.put(key, value);
    }
    Ok(result)
}

fn hex_rows(rows: &Rows) -> Vec<Value> {
    rows.iter()
        .map(|(k, v)| json!({"key":hex::encode(k),"value":hex::encode(v)}))
        .collect()
}

fn dump(balance: &Tree, meta: &Tree) -> Value {
    json!({"root":hex::encode(balance.hash()), "meta_root":hex::encode(meta.hash()),
           "entries":hex_rows(&rows(balance)), "meta_entries":hex_rows(&rows(meta))})
}

fn genesis_roots(store: &ChainStore, saved: &Genesis) -> Result<([u8; 32], [u8; 32]), String> {
    let balance = tree("BALANCE_TREE", &saved.0)?;
    let meta = tree("SC_META", &saved.1)?;
    let balance_root = balance.hash();
    let meta_root = meta.hash();
    let combined: [u8; 32] = std::array::from_fn(|i| balance_root[i] ^ meta_root[i]);
    if store
        .roothashes
        .first()
        .is_some_and(|r| *r != [0; 32] && *r != combined)
    {
        return Err("genesis balances differ from the recorded canonical state root".into());
    }
    Ok((balance_root, meta_root))
}

fn genesis_view(store: &ChainStore, saved: &Genesis) -> Result<Value, String> {
    let (balance_root, meta_root) = genesis_roots(store, saved)?;
    Ok(
        json!({"root":hex::encode(balance_root), "meta_root":hex::encode(meta_root),
              "entries":hex_rows(&saved.0), "meta_entries":hex_rows(&saved.1)}),
    )
}

fn trees_at(store: &ChainStore, height: u64) -> Option<(&Tree, &Tree)> {
    let tip = &store.blocks.last()?.0;
    if tip.height == height {
        return Some((&store.balance, &store.sc_meta));
    }
    let index = store
        .blocks
        .iter()
        .position(|(block, _)| block.height == height)?;
    let root = store.roothashes.get(index).filter(|r| **r != [0; 32])?;
    store
        .recent
        .iter()
        .find(|(h, r, _, _)| *h == height && r == root)
        .map(|(_, _, balance, meta)| (balance, meta))
}

pub(super) fn account_tree_at(
    store: &ChainStore,
    height: u64,
) -> Result<std::borrow::Cow<'_, Tree>, String> {
    if let Some((accounts, _)) = trees_at(store, height) {
        return Ok(std::borrow::Cow::Borrowed(accounts));
    }
    if height == 0 {
        if let Some((rows, _)) = &store.genesis_snapshot {
            return tree("BALANCE_TREE", rows).map(std::borrow::Cow::Owned);
        }
    }
    Err("balance snapshot unavailable at requested height".into())
}

pub(super) fn get(store: &ChainStore, params: &Value) -> Result<Value, String> {
    let height = match params.get("height") {
        None => 0,
        Some(value) => value
            .as_u64()
            .ok_or("expected nonnegative integer height")?,
    };
    if store.blocks.is_empty() {
        return Err("balance snapshot unavailable on an empty chain".into());
    }
    if height == 0 {
        if let Some(saved) = &store.genesis_snapshot {
            return genesis_view(store, saved);
        }
    }
    if !store.contract_views.is_complete() {
        return Err("balance snapshot unavailable on incomplete chain".into());
    }
    let (balance, meta) =
        trees_at(store, height).ok_or("balance snapshot unavailable at requested height")?;
    Ok(dump(balance, meta))
}

pub(super) fn save(store: &ChainStore, dir: &Path) -> Result<(), String> {
    // Write null when unavailable so reusing a checkpoint slot can never revive
    // a genesis snapshot from a previous generation or branch.
    let captured = if store.genesis_snapshot.is_none() {
        trees_at(store, 0).map(|(b, m)| (rows(b), rows(m)))
    } else {
        None
    };
    let value = if let Some(saved) = store.genesis_snapshot.as_ref().or(captured.as_ref()) {
        let block = &store
            .blocks
            .first()
            .ok_or("genesis snapshot lacks a block")?
            .0;
        let mut value = genesis_view(store, saved)?;
        value["genesis_block"] = json!(hex::encode(block.get_hash()));
        value
    } else {
        Value::Null
    };
    let mut writer =
        BufWriter::new(File::create(dir.join("genesis.json")).map_err(|e| e.to_string())?);
    serde_json::to_writer(&mut writer, &value).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn decode_rows(value: &Value) -> Result<Rows, String> {
    value
        .as_array()
        .ok_or("expected genesis rows")?
        .iter()
        .map(|row| {
            let decode = |field: &str| -> Result<Vec<u8>, String> {
                hex::decode(row[field].as_str().ok_or("missing genesis key or value")?)
                    .map_err(|e| e.to_string())
            };
            Ok((decode("key")?, decode("value")?))
        })
        .collect()
}

pub(super) fn load(store: &ChainStore, dir: &Path) -> Result<Option<Genesis>, String> {
    let file = match File::open(dir.join("genesis.json")) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let value: Value = serde_json::from_reader(BufReader::new(file)).map_err(|e| e.to_string())?;
    if value.is_null() {
        return Ok(None);
    }
    let block = &store
        .blocks
        .first()
        .ok_or("genesis snapshot lacks a block")?
        .0;
    if value["genesis_block"] != hex::encode(block.get_hash()) {
        return Err("genesis snapshot belongs to a different block".into());
    }
    let snapshot = (
        decode_rows(&value["entries"])?,
        decode_rows(&value["meta_entries"])?,
    );
    let (br, mr) = genesis_roots(store, &snapshot)?;
    if value["root"] != hex::encode(br) || value["meta_root"] != hex::encode(mr) {
        return Err("genesis snapshot tree roots differ".into());
    }
    Ok(Some(snapshot))
}
