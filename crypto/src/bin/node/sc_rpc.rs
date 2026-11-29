use super::ChainStore;
use dero_crypto::dvm::{Variable, Vtype};
use dero_crypto::graviton::{tree_keys, Tree};
use serde_json::{json, Map, Value};

pub(super) fn get_sc(store: &ChainStore, params: &Value) -> Result<Value, String> {
    let text = params["scid"].as_str().ok_or("expected scid")?;
    let scid: [u8; 32] = hex::decode(text.trim_start_matches("0x"))
        .map_err(|_| "invalid scid")?
        .try_into()
        .map_err(|_| "invalid scid")?;
    let height = match params.get("topoheight") {
        None => 0,
        Some(h) => h.as_u64().ok_or("expected unsigned topoheight")?,
    };
    let tip = store
        .blocks
        .len()
        .checked_sub(1)
        .ok_or("chain has no blocks")?;
    let topo = if height == 0 {
        tip
    } else {
        usize::try_from(height).map_err(|_| "invalid topoheight")?
    };
    let (block, _) = store
        .blocks
        .get(topo)
        .ok_or("topoheight outside canonical chain")?;
    if tip - topo >= super::sc_views::WINDOW {
        return Err("contract state unavailable at requested topoheight".into());
    }
    let tree = store
        .contract_views
        .get(topo as u64, block.get_hash(), &scid)?;
    let Some(tree) = tree else {
        let mut result = json!({"status":"OK","code":"","balance":0});
        requested_values(&Tree::new("empty"), params, &mut result)?;
        return Ok(result);
    };
    let balance = match tree.get(&[0; 32]) {
        None => 0,
        Some(bytes) => u64::from_be_bytes(bytes.try_into().map_err(|_| "invalid native balance")?),
    };
    let mut result = json!({"status":"OK", "scid":text, "balance":balance});
    if params["code"].as_bool() == Some(true) {
        if let Some(raw) = tree.get(&dero_crypto::sc::sc_code_key()) {
            let code = Variable::unmarshal_binary(&raw)?;
            result["code"] =
                json!(std::str::from_utf8(code.as_bytes()).map_err(|_| "invalid contract source")?);
        }
    }
    if params["variables"].as_bool() == Some(true) {
        let mut strings = Map::new();
        let mut uints = Map::new();
        let mut balances = Map::new();
        for key in tree_keys(tree) {
            let Some(bytes) = tree.get(&key) else {
                continue;
            };
            if key.len() == 32 && bytes.len() == 8 {
                balances.insert(
                    hex::encode(&key),
                    json!(u64::from_be_bytes(bytes.try_into().unwrap())),
                );
                continue;
            }
            let (Ok(k), Ok(v)) = (
                Variable::unmarshal_binary(&key),
                Variable::unmarshal_binary(&bytes),
            ) else {
                continue;
            };
            match k.vtype {
                Vtype::String => {
                    strings.insert(
                        String::from_utf8_lossy(k.as_bytes()).into_owned(),
                        json_value(&v),
                    );
                }
                Vtype::Uint64 => {
                    uints.insert(k.value_uint64.to_string(), json_value(&v));
                }
                _ => {}
            }
        }
        result["stringkeys"] = Value::Object(strings);
        result["uint64keys"] = Value::Object(uints);
        result["balances"] = Value::Object(balances);
    }
    requested_values(tree, params, &mut result)?;
    Ok(result)
}

fn requested_values(tree: &Tree, params: &Value, result: &mut Value) -> Result<(), String> {
    for (input, output) in [
        ("keysstring", "valuesstring"),
        ("keysuint64", "valuesuint64"),
    ] {
        if let Some(list) = params.get(input).filter(|v| !v.is_null()) {
            let mut values = Vec::new();
            for item in list.as_array().ok_or("expected array of keys")? {
                let key = if input == "keysstring" {
                    Variable::new_string("", item.as_str().ok_or("expected text key")?)
                } else {
                    Variable::new_uint64("", item.as_u64().ok_or("expected integer key")?)
                };
                values.push(lookup(tree, &key));
            }
            result[output] = json!(values);
        }
    }
    if params
        .get("keysbytes")
        .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
    {
        return Err("keysbytes lookup is unsupported".into());
    }
    Ok(())
}

fn json_value(v: &Variable) -> Value {
    if v.vtype == Vtype::Uint64 {
        json!(v.value_uint64)
    } else {
        json!(hex::encode(v.as_bytes()))
    }
}

fn lookup(tree: &Tree, key: &Variable) -> String {
    let Some(raw) = tree.get(&key.marshal_binary()) else {
        return "NOT AVAILABLE err: key not found".into();
    };
    match Variable::unmarshal_binary(&raw) {
        Ok(v) if v.vtype == Vtype::Uint64 => v.value_uint64.to_string(),
        Ok(v) => hex::encode(v.as_bytes()),
        Err(_) => "Unmarshal error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checkpoint, handle_rpc, sc_views::WINDOW, Mempool, Miner};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    const SCID: [u8; 32] = [0xca; 32];

    fn miner() -> Miner {
        Miner {
            address: [0; 33],
            simulator: true,
            secret: None,
        }
    }

    fn append(store: &mut ChainStore) {
        let height = store.blocks.len() as u64;
        let mut block = miner().build_block(store, &Mempool::new(), height + 1000);
        block.height = height;
        store.blocks.push((block, vec![]));
        store.height = height;
        store.raw_txs.push(vec![]);
        store.txids.push(vec![]);
        store.roothashes.push(store.roothash());
        store.snapshot();
    }

    fn apply_state(store: &mut ChainStore, balance: u64) {
        let tree = store
            .sc_data_trees
            .entry(SCID)
            .or_insert_with(|| Tree::new("sc"));
        tree.put(&[0; 32], &balance.to_be_bytes());
        tree.put(
            &Variable::new_string("", "amt").marshal_binary(),
            &Variable::new_uint64("", balance).marshal_binary(),
        );
        tree.put(
            &Variable::new_uint64("", 9).marshal_binary(),
            &[0xff, 0, 0x80, Vtype::String as u8],
        );
        tree.put(
            &dero_crypto::sc::sc_code_key(),
            &Variable::new_string("", "sample source").marshal_binary(),
        );
        let mut meta = vec![0];
        meta.extend_from_slice(&tree.hash());
        store.sc_meta.put(&SCID, &meta);
    }

    fn query(store: &Arc<Mutex<ChainStore>>, height: u64) -> Value {
        let request = json!({"jsonrpc":"2.0","id":7,"method":"getsc","params":{
            "scid":hex::encode(SCID), "topoheight":height, "variables":true, "code":true,
            "keysstring":["amt","absent","amt"], "keysuint64":[9]}});
        serde_json::from_str(&handle_rpc(
            &request.to_string(),
            store,
            &Arc::new(Mutex::new(Mempool::new())),
            &miner(),
            &[],
            &[],
            &Arc::new(Mutex::new(vec![])),
        ))
        .unwrap()
    }

    fn directory() -> PathBuf {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("dero-contract-view-{}", hex::encode(nonce)));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn historical_state_survives_restart_and_unpublished_generation() {
        let root = directory();
        let store = Arc::new(Mutex::new(ChainStore::new(true)));
        {
            let mut s = store.lock().unwrap();
            append(&mut s);
            apply_state(&mut s, 12345);
            append(&mut s);
            s.save(root.to_str().unwrap()).unwrap();
            apply_state(&mut s, 0);
            append(&mut s);
            s.save(root.to_str().unwrap()).unwrap();
        }
        let funded = query(&store, 1);
        let terminal = query(&store, 0);
        assert_eq!(funded["result"]["balance"], 12345);
        assert_eq!(funded["result"]["stringkeys"]["amt"], 12345);
        assert_eq!(
            funded["result"]["valuesstring"],
            json!(["12345", "NOT AVAILABLE err: key not found", "12345"])
        );
        assert_eq!(funded["result"]["uint64keys"]["9"], "ff0080");
        assert_eq!(funded["result"]["valuesuint64"], json!(["ff0080"]));
        assert_eq!(terminal["result"]["balance"], 0);
        assert_eq!(terminal["result"]["code"], "sample source");
        assert!(query(&store, 3).get("error").is_some());
        // A process stopped during its next write must leave the published generation usable.
        assert!(checkpoint::write(&root, |slot| {
            std::fs::write(slot.join("height"), "999").unwrap();
            Err("interrupted writer".into())
        })
        .is_err());
        let mut restored = ChainStore::new(true);
        assert_eq!(restored.load(root.to_str().unwrap()).unwrap(), 3);
        let reopened = Arc::new(Mutex::new(restored));
        assert_eq!(query(&reopened, 1), funded);
        assert_eq!(query(&reopened, 2), terminal);
        let slot = checkpoint::active(&root).unwrap();
        std::fs::write(slot.join("height"), "999").unwrap();
        assert!(ChainStore::new(true).load(root.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pruned_unapplied_and_wrong_branch_views_are_unavailable() {
        let mut s = ChainStore::new(true);
        for _ in 0..(WINDOW + 3) {
            append(&mut s);
        }
        assert!(get_sc(&s, &json!({"scid":hex::encode(SCID),"topoheight":1})).is_err());
        let recent = s.height;
        assert!(s.contract_views.get(recent, [0xee; 32], &SCID).is_err());
        assert!(s
            .contract_views
            .get(recent, s.blocks.last().unwrap().0.get_hash(), &SCID)
            .unwrap()
            .is_none());
        s.contract_views.mark_incomplete();
        append(&mut s);
        assert!(get_sc(&s, &json!({"scid":hex::encode(SCID)})).is_err());
        for _ in 1..WINDOW {
            append(&mut s);
        }
        assert!(get_sc(&s, &json!({"scid":hex::encode(SCID),"topoheight":recent})).is_err());
    }
}
