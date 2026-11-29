use super::*;
use crate::{checkpoint, handle_rpc, Mempool, Miner};
use std::sync::{Arc, Mutex};

fn miner() -> Miner {
    Miner {
        address: [0; 33],
        simulator: true,
        secret: None,
    }
}

fn append(st: &mut ChainStore) {
    let height = st.blocks.len() as u64;
    let mut block = miner().build_block(st, &Mempool::new(), height + 20);
    block.height = height;
    st.blocks.push((block, vec![]));
    st.txids.push(vec![]);
    st.raw_txs.push(vec![]);
    st.height = height;
    st.roothashes.push(st.roothash());
    st.snapshot();
}

fn call(st: &Arc<Mutex<ChainStore>>, height: Value) -> Value {
    let req = json!({"id":"view","method":"DERO.DumpBalances","params":{"height":height}});
    let value: Value = serde_json::from_str(&handle_rpc(
        &req.to_string(),
        st,
        &Arc::new(Mutex::new(Mempool::new())),
        &miner(),
        &[],
        &[],
        &Arc::new(Mutex::new(vec![])),
    ))
    .unwrap();
    assert_eq!(value["id"], "view");
    value
}

fn temp() -> std::path::PathBuf {
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("dero-dump-balances-{}", hex::encode(nonce)));
    std::fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn checkpoint_follows_a_growing_tip_and_retries_a_failed_write() {
    let dir = temp();
    let destination = dir.join("follower");
    let path = destination.to_str().unwrap();
    let mut chain = ChainStore::new(true);
    chain.genesis_snapshot = Some((rows(&chain.balance), rows(&chain.sc_meta)));
    append(&mut chain);
    chain.checkpoint_tip(path).unwrap();
    let first = checkpoint::active(&destination).unwrap();
    chain.checkpoint_tip(path).unwrap();
    assert_eq!(first, checkpoint::active(&destination).unwrap());

    append(&mut chain);
    let blocked = dir.join("regular-file");
    std::fs::write(&blocked, b"not a checkpoint directory").unwrap();
    assert!(chain.checkpoint_tip(blocked.to_str().unwrap()).is_err());
    chain.checkpoint_tip(path).unwrap();
    assert_ne!(first, checkpoint::active(&destination).unwrap());
    let mut restored = ChainStore::new(true);
    restored.load(path).unwrap();
    assert_eq!(restored.height, 1);
    assert_eq!(restored.roothashes, chain.roothashes);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn exact_dump_before_and_after_checkpoint_restart() {
    let dir = temp();
    let store = Arc::new(Mutex::new(ChainStore::new(true)));
    assert!(call(&store, json!(0))["error"].is_object());
    {
        let mut s = store.lock().unwrap();
        s.balance.put(b"account", b"initial");
        s.genesis_snapshot = Some((rows(&s.balance), rows(&s.sc_meta)));
        append(&mut s);
        s.balance.put(b"account", b"one");
        append(&mut s);
        s.balance.put(b"account", b"two");
        append(&mut s);
        s.save(dir.to_str().unwrap()).unwrap();
    }
    let first = call(&store, json!(0));
    let middle = call(&store, json!(1));
    let tip = call(&store, json!(2));
    assert_eq!(
        first["result"]["entries"][0]["value"],
        hex::encode(b"initial")
    );
    assert_eq!(middle["result"]["entries"][0]["value"], hex::encode(b"one"));
    assert_eq!(tip["result"]["entries"][0]["value"], hex::encode(b"two"));
    assert_ne!(first["result"]["root"], tip["result"]["root"]);
    assert_eq!(
        first["result"]["meta_root"],
        hex::encode(Tree::new("SC_META").hash())
    );
    let mut restored = ChainStore::new(true);
    restored.load(dir.to_str().unwrap()).unwrap();
    let restored = Arc::new(Mutex::new(restored));
    assert_eq!(call(&restored, json!(0)), first);
    assert_eq!(call(&restored, json!(1)), middle);
    assert_eq!(call(&restored, json!(2)), tip);
    let history = checkpoint::active(&dir)
        .unwrap()
        .join("account-history.json");
    let original_history = std::fs::read(&history).unwrap();
    let mut broken: Value = serde_json::from_slice(&original_history).unwrap();
    broken[1][0][2][hex::encode(b"account")] = json!(hex::encode(b"other"));
    std::fs::write(&history, serde_json::to_vec(&broken).unwrap()).unwrap();
    assert_eq!(
        ChainStore::new(true)
            .load(dir.to_str().unwrap())
            .unwrap_err(),
        "account history root mismatch"
    );
    std::fs::write(&history, original_history).unwrap();
    for unavailable in [json!(3), json!(-1), json!("2")] {
        assert!(call(&restored, unavailable)["error"].is_object());
    }

    // A flat legacy checkout lacks genesis rows even if its height file is present.
    let legacy = temp();
    let active = checkpoint::active(&dir).unwrap();
    for file in ["blocks.jsonl", "balance.jsonl", "sc_meta.jsonl", "height"] {
        std::fs::copy(active.join(file), legacy.join(file)).unwrap();
    }
    let mut old = ChainStore::new(true);
    old.load(legacy.to_str().unwrap()).unwrap();
    let old = Arc::new(Mutex::new(old));
    assert!(call(&old, json!(0))["error"].is_object());
    assert!(call(&old, json!(1))["error"].is_object());
    assert_eq!(call(&old, json!(2)), tip);
    old.lock().unwrap().save(legacy.to_str().unwrap()).unwrap();
    let path = checkpoint::active(&legacy).unwrap().join("genesis.json");
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap(),
        Value::Null
    );

    // Even internally consistent replacement rows/roots cannot change block 0.
    let path = active.join("genesis.json");
    let mut data: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut different = Tree::new("BALANCE_TREE");
    different.put(b"account", b"different");
    data["entries"][0]["value"] = json!(hex::encode(b"different"));
    data["root"] = json!(hex::encode(different.hash()));
    std::fs::write(path, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(ChainStore::new(true)
        .load(dir.to_str().unwrap())
        .unwrap_err()
        .contains("genesis"));
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(legacy).unwrap();
}
