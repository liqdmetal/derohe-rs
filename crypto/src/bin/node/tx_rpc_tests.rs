use super::*;
use crate::{handle_rpc, Miner};
use dero_crypto::bulletproof::Statement;
use dero_crypto::curve::decode_compressed;
use dero_crypto::rpc_addr::address_to_compressed;
use dero_crypto::transaction::{AssetPayload, TX_NORMAL, TX_REGISTRATION};
use std::sync::{Arc, Mutex};

struct Node {
    store: Arc<Mutex<ChainStore>>,
    pool: Arc<Mutex<Mempool>>,
    miner: Miner,
}

impl Node {
    fn new(simulator: bool) -> Self {
        Self {
            store: Arc::new(Mutex::new(ChainStore::new(simulator))),
            pool: Arc::new(Mutex::new(Mempool::new())),
            miner: Miner {
                address: [0; 33],
                simulator,
                secret: None,
            },
        }
    }
    fn rpc(&self, method: &str, params: Value) -> Value {
        let req = json!({"id":"tx","method":method,"jsonrpc":"2.0","params":params});
        let v: Value = serde_json::from_str(&handle_rpc(
            &req.to_string(),
            &self.store,
            &self.pool,
            &self.miner,
            &[],
            &[],
            &Arc::new(Mutex::new(vec![])),
        ))
        .unwrap();
        assert_eq!(v["id"], "tx");
        v
    }
    fn tx(&self, marker: u8) -> Transaction {
        let mut tx = self
            .miner
            .build_block(&self.store.lock().unwrap(), &Mempool::new(), 0)
            .miner_tx;
        tx.tx_type = TX_REGISTRATION;
        tx.c = [marker; 32];
        tx
    }
    fn append(&self, txs: Vec<Transaction>) -> String {
        let mut st = self.store.lock().unwrap();
        let mut blk = self
            .miner
            .build_block(&st, &Mempool::new(), st.blocks.len() as u64);
        blk.height = st.blocks.len() as u64;
        blk.tx_hashes = txs.iter().map(|t| t.get_hash(3)).collect();
        st.txids.push(blk.tx_hashes.clone());
        st.raw_txs
            .push(txs.iter().map(|t| t.serialize(3)).collect());
        let hash = hex::encode(blk.get_hash());
        st.height = blk.height;
        st.blocks.push((blk, txs));
        hash
    }
}

#[test]
fn raw_submission_aliases_use_the_same_verifier() {
    let node = Node::new(true);
    let error = node.rpc("DERO.SendRawTransaction", json!({"tx_as_hex":"01"}))["error"].clone();
    assert_eq!(error["code"], -32000);
    assert!(error["message"]
        .as_str()
        .unwrap()
        .starts_with("verification failed:"));
    for (method, params) in [
        ("sendrawtransaction", json!({"tx_as_hex":"01"})),
        ("DERO.SubmitTX", json!({"blob":"01"})),
        ("DERO.SubmitTX", json!({"txs":[{"tx":"01"}]})),
    ] {
        assert_eq!(node.rpc(method, params)["error"], error);
    }
    assert!(node.pool.lock().unwrap().txs.is_empty());
}

#[test]
fn wallet_ring_candidates_use_the_requested_network_and_asset() {
    let key =
        hex::decode("184c9043c6d4912756203d945b3057128992869fbc4d2c81ba4c5879d1db08da00").unwrap();
    let asset_key =
        hex::decode("079f2dba31467392b8eb1a80b356f7d86d4a25fa606aa9f70b2f1234381acc3301").unwrap();
    for simulator in [true, false] {
        let node = Node::new(simulator);
        node.append(vec![]);
        {
            let mut st = node.store.lock().unwrap();
            st.balance.put(&key, b"registered");
            let mut assets = dero_crypto::graviton::Tree::new("asset");
            assets.put(&asset_key, b"registered for this asset");
            assets.put(b"contract variable", b"not an account");
            st.sc_data_trees.insert([5; 32], assets);
            st.snapshot();
        }
        let expected = compressed_to_address_for_network(&key, !simulator).unwrap();
        let reply = node.rpc("DERO.GetRandomAddress", json!({}));
        assert_eq!(reply["result"]["address"], json!([expected]));
        assert_eq!(reply["result"]["status"], "OK");
        let asset_reply = node.rpc("DERO.GetRandomAddress", json!({"scid":hex::encode([5;32])}));
        let asset_address = compressed_to_address_for_network(&asset_key, !simulator).unwrap();
        assert_eq!(asset_reply["result"]["address"], json!([asset_address]));
        let absent = node.rpc("DERO.GetRandomAddress", json!({"scid":hex::encode([7;32])}));
        assert_eq!(absent["result"]["address"], json!([]));
    }
}

#[test]
fn ordered_mined_pool_missing_and_duplicate_ids() {
    let node = Node::new(true);
    node.append(vec![]);
    let confirmed = node.tx(1);
    let confirmed_id = hex::encode(confirmed.get_hash(3));
    let raw = hex::encode(confirmed.serialize(3));
    let block = node.append(vec![confirmed]);
    let pending = node.tx(2);
    let pending_id = hex::encode(pending.get_hash(3));
    let pending_raw = pending.serialize(3);
    node.pool.lock().unwrap().add(pending, pending_raw.clone());
    let params =
        json!({"txs_hashes":[pending_id,hex::encode([0xfc;32]),confirmed_id,confirmed_id]});
    let v = node.rpc("gettransactions", params.clone());
    assert_eq!(v, node.rpc("DERO.GetTransaction", params));
    assert_eq!(v["result"]["status"], "OK");
    assert_eq!(
        v["result"]["txs_as_hex"],
        json!([hex::encode(pending_raw), "", raw, raw])
    );
    let rows = v["result"]["txs"].as_array().unwrap();
    assert_eq!(rows[0]["in_pool"], true);
    assert_eq!(rows[0]["block_height"], -1);
    assert_eq!(rows[0]["valid_block"], "");
    assert_eq!(rows[1]["in_pool"], false);
    assert_eq!(rows[1]["tx_hash"], "");
    assert_eq!(rows[1]["valid_block"], "");
    assert_eq!(rows[2]["tx_hash"], confirmed_id);
    assert_eq!(rows[2]["blob"], raw);
    assert_eq!(rows[2]["block_height"], 1);
    assert_eq!(rows[2]["valid_block"], block);
    assert_eq!(rows[2]["signer"], "");
    assert_eq!(rows[2], rows[3]);
    let empty = node.rpc("gettransactions", json!({"txs_hashes":[]}));
    assert_eq!(
        empty["result"],
        json!({"txs":[],"txs_as_hex":[],"status":"OK"})
    );
    assert!(node.rpc("gettransactions", json!({"txs_hashes":["zz"]}))["error"].is_object());
}

#[test]
fn inconsistencies_do_not_create_tx_receipts() {
    for corruption in [
        "wrong-index",
        "foreign-index",
        "wrong-raw",
        "wrong-body",
        "missing-raw",
        "duplicate-block",
        "pool-missing-body",
    ] {
        let node = Node::new(true);
        let tx = node.tx(1);
        let id = tx.get_hash(3);
        let other = node.tx(2);
        let unknown = other.get_hash(3);
        node.append(vec![tx.clone()]);
        let mut search = id;
        if corruption == "duplicate-block" {
            node.append(vec![tx]);
        } else {
            let mut st = node.store.lock().unwrap();
            match corruption {
                "wrong-index" => st.txids[0][0] = unknown,
                "foreign-index" => {
                    st.txids[0][0] = unknown;
                    search = unknown;
                }
                "wrong-raw" => st.raw_txs[0][0] = other.serialize(3),
                "wrong-body" => st.blocks[0].1[0] = other,
                "missing-raw" => st.raw_txs[0].clear(),
                "pool-missing-body" => {
                    search = unknown;
                    node.pool
                        .lock()
                        .unwrap()
                        .raw
                        .insert(unknown, other.serialize(3));
                }
                _ => unreachable!(),
            }
        }
        let r = node.rpc(
            "gettransactions",
            json!({"txs_hashes":[hex::encode(search)]}),
        );
        assert!(r["error"].is_object(), "{corruption}: {r}");
    }
}

#[test]
fn ring_uses_referenced_snapshot_and_network_prefix() {
    let addresses = [
        "deto1qyvyeyzrcm2fzf6kyq7egkes2ufgny5xn77y6typhfx9s7w3mvyd5qqynr5hx",
        "deto1qyre7td6x9r88y4cavdgpv6k7lvx6j39lfsx420hpvh3ydpcrtxrxqg8v8e3z",
    ];
    for sim in [true, false] {
        let node = Node::new(sim);
        let mut tx = node.tx(3);
        tx.tx_type = TX_NORMAL;
        let mut pointers = vec![];
        let mut keys = vec![];
        let root = {
            let mut st = node.store.lock().unwrap();
            for addr in addresses {
                let key = address_to_compressed(addr).unwrap();
                keys.push(decode_compressed(&key).unwrap());
                pointers.extend_from_slice(&dero_crypto::graviton::sum(&key)[..3]);
                st.balance.put(&key, &[1]);
            }
            st.snapshot();
            st.roothash()
        };
        tx.payloads.push(AssetPayload {
            scid: [0; 32],
            burn_value: 0,
            rpc_type: 0,
            rpc_payload: vec![0; 145],
            proof: None,
            statement: Statement {
                pointers,
                c: keys.clone(),
                publickeylist: vec![],
                cln: vec![],
                crn: vec![],
                d: keys[0],
                fees: 0,
                roothash: root,
            },
        });
        let id = hex::encode(tx.get_hash(3));
        node.append(vec![tx]);
        node.store.lock().unwrap().balance.put(b"later state", &[4]);
        let params = json!({"txs_hashes":[id]});
        let known = node.rpc("gettransactions", params.clone());
        for (i, addr) in addresses.iter().enumerate() {
            let member = known["result"]["txs"][0]["ring"][0][i].as_str().unwrap();
            if sim {
                assert_eq!(member, *addr);
            } else {
                assert!(member.starts_with("dero1"));
            }
            assert_eq!(
                address_to_compressed(member).unwrap(),
                address_to_compressed(addr).unwrap()
            );
        }
        assert_eq!(known["result"]["txs"][0]["signer"], "");
        node.store.lock().unwrap().recent.clear();
        let unknown = node.rpc("gettransactions", params);
        assert!(unknown["result"]["txs"][0]["ring"].is_null());
    }
}
