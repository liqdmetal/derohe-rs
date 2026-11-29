// SPDX-License-Identifier: BSD-3-Clause
use super::{sc_views::WINDOW, ChainStore};
use dero_crypto::graviton::{tree_keys, Tree};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;

type Changes = BTreeMap<String, Option<String>>;
pub(super) type AccountView = (u64, [u8; 32], Tree, Tree);

// Height, canonical block ID, and undo records for accounts and contract metadata.
type PriorState = (u64, String, Changes, Changes);

// Store the changes needed to step back one block from the saved tip.
fn reverse_changes(older: &Tree, newer: &Tree) -> Changes {
    let mut result = Changes::new();
    if older.hash() == newer.hash() {
        return result;
    }
    for key in tree_keys(older) {
        let prior = older.get(&key);
        if prior != newer.get(&key) {
            result.insert(hex::encode(key), prior.map(hex::encode));
        }
    }
    for key in tree_keys(newer) {
        if older.get(&key).is_none() {
            result.insert(hex::encode(key), None);
        }
    }
    result
}

pub(super) fn save(store: &ChainStore, dir: &Path) -> Result<(), String> {
    let mut views = store.recent.iter().rev();
    let mut records = Vec::new();
    if let Some(mut newer) = views.next() {
        for older in views {
            let block = &store
                .blocks
                .get(older.0 as usize)
                .ok_or("unknown account snapshot height")?
                .0;
            records.push((
                older.0,
                hex::encode(block.get_hash()),
                reverse_changes(&older.2, &newer.2),
                reverse_changes(&older.3, &newer.3),
            ));
            newer = older;
        }
    }
    let mut out =
        BufWriter::new(File::create(dir.join("account-history.json")).map_err(|e| e.to_string())?);
    serde_json::to_writer(&mut out, &(1u8, records)).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn reverse(tree: &mut Tree, changes: Changes) -> Result<(), String> {
    for (key, value) in changes {
        let key = hex::decode(key).map_err(|e| e.to_string())?;
        if let Some(value) = value {
            tree.put(&key, &hex::decode(value).map_err(|e| e.to_string())?);
        } else {
            tree.delete(&key);
        }
    }
    Ok(())
}

// The caller records the tip after loading. Older releases only saved the tip.
pub(super) fn load(store: &ChainStore, dir: &Path) -> Result<VecDeque<AccountView>, String> {
    let file = match File::open(dir.join("account-history.json")) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VecDeque::new()),
        Err(e) => return Err(e.to_string()),
    };
    let (version, records): (u8, Vec<PriorState>) =
        serde_json::from_reader(BufReader::new(file)).map_err(|e| e.to_string())?;
    if version != 1 || records.len() >= WINDOW {
        return Err("invalid account history window".into());
    }
    let mut height = store.height;
    let mut balance = store.balance.clone();
    let mut meta = store.sc_meta.clone();
    let mut views = VecDeque::new();
    for (record_height, record_block, balances, metadata) in records {
        height = height
            .checked_sub(1)
            .ok_or("invalid account history height")?;
        let index = usize::try_from(height).map_err(|_| "invalid account history index")?;
        let block = &store
            .blocks
            .get(index)
            .ok_or("account history block missing")?
            .0;
        if record_height != height || record_block != hex::encode(block.get_hash()) {
            return Err("account history does not match canonical chain".into());
        }
        reverse(&mut balance, balances)?;
        reverse(&mut meta, metadata)?;
        let (b, m) = (balance.hash(), meta.hash());
        let root = std::array::from_fn(|i| b[i] ^ m[i]);
        if store.roothashes.get(index) != Some(&root) {
            return Err("account history root mismatch".into());
        }
        views.push_front((height, root, balance.clone(), meta.clone()));
    }
    Ok(views)
}
