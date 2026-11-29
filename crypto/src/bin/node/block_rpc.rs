use super::ChainStore;
use dero_crypto::chain;
use serde_json::{json, Value};

pub(super) fn info(st: &ChainStore, simulator: bool) -> Value {
    let tip = st.blocks.last().map(|(block, _)| block);
    json!({
        "height": tip.map_or(0, |block| block.height),
        "topoheight": st.blocks.len() as i64 - 1,
        "tips": usize::from(tip.is_some()),
        "roothash": hex::encode(st.roothash()),
        "network": if simulator { "Simulator" } else { "Mainnet" },
        "status": "OK",
        "testnet": simulator,
        "top_block_hash": tip.map(|block| hex::encode(block.get_hash())).unwrap_or_default(),
    })
}

type RpcError = (i64, &'static str);

fn index(params: &Value, key: &'static str) -> Result<usize, RpcError> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|height| usize::try_from(height).ok())
        .ok_or((-32602, "expected a nonnegative integer block index"))
}

pub(super) fn read(st: &ChainStore, params: &Value, header_only: bool) -> Result<Value, RpcError> {
    let missing = (-32000, "block not found");
    let topo = if header_only {
        index(params, "topoheight")?
    } else if let Some(value) = params.get("hash") {
        let mut hash = [0; 32];
        let bad_hash = (-32602, "expected a 64-character hexadecimal block hash");
        hex::decode_to_slice(value.as_str().ok_or(bad_hash)?, &mut hash).map_err(|_| bad_hash)?;
        st.blocks
            .iter()
            .position(|(block, _)| block.get_hash() == hash)
            .ok_or(missing)?
    } else {
        // DERO.GetBlock calls its canonical topo index "height".
        index(params, "height")?
    };
    let (block, _) = st.blocks.get(topo).ok_or(missing)?;
    let hash = hex::encode(block.get_hash());
    let tips: Vec<_> = block.tips.iter().map(hex::encode).collect();
    let tip_height = st.blocks.last().unwrap().0.height;
    let header = json!({
        "hash": hash, "height": block.height, "topoheight": topo,
        "timestamp": block.timestamp, "major_version": block.major_version,
        "minor_version": block.minor_version, "tips": tips, "orphan_status": false,
        "depth": tip_height.saturating_sub(block.height), "txcount": block.tx_hashes.len(),
        "reward": chain::calc_block_reward(block.height),
    });
    if header_only {
        return Ok(json!({"block_header": header, "status": "OK"}));
    }

    // The block's serialized hash list commits to membership even when a peer
    // supplied no transaction bodies, or a lenient parse changed a body's hash.
    let ids: Vec<_> = block.tx_hashes.iter().map(hex::encode).collect();
    // Older checkpoints do not persist the history of state roots. Never
    // substitute the current root or an invented zero root for a historical one.
    let root = if st.roothashes.len() == st.blocks.len() {
        Some(st.roothashes[topo])
    } else if topo + 1 == st.blocks.len() {
        Some(st.roothash())
    } else {
        None
    }
    .filter(|root| *root != [0; 32])
    .map(hex::encode);
    let body = json!({
        "major_version": block.major_version, "minor_version": block.minor_version,
        "timestamp": block.timestamp, "height": block.height, "tips": tips,
        "blid": hash, "roothash": root, "tx_hashes": ids,
    });
    Ok(
        json!({"blob": hex::encode(block.serialize(false)), "json": body.to_string(),
             "merkle_hash": root, "block_header": header, "status": "OK"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{handle_rpc, Mempool, Miner};
    use std::sync::{Arc, Mutex};

    struct Node {
        store: Arc<Mutex<ChainStore>>,
        miner: Miner,
    }

    impl Node {
        fn new(simulator: bool) -> Self {
            Self {
                store: Arc::new(Mutex::new(ChainStore::new(simulator))),
                miner: Miner {
                    address: [0; 33],
                    simulator,
                    secret: None,
                },
            }
        }

        fn add(&self, height: u64, hashes: Vec<[u8; 32]>) -> String {
            let mut store = self.store.lock().unwrap();
            let mut block = self
                .miner
                .build_block(&store, &Mempool::new(), 1000 + height);
            block.height = height;
            block.tx_hashes = hashes;
            let hash = hex::encode(block.get_hash());
            store.blocks.push((block, Vec::new()));
            // Deliberately inconsistent cached membership must never be served.
            store.txids.push(vec![[0xff; 32]]);
            store.height = height;
            hash
        }

        fn rpc(&self, method: &str, params: Value) -> Value {
            let request = json!({"jsonrpc":"2.0","id":13,"method":method,"params":params});
            let response: Value = serde_json::from_str(&handle_rpc(
                &request.to_string(),
                &self.store,
                &Arc::new(Mutex::new(Mempool::new())),
                &self.miner,
                &[],
                &[],
                &Arc::new(Mutex::new(Vec::new())),
            ))
            .unwrap();
            assert_eq!(response["id"], 13);
            response
        }
    }

    #[test]
    fn canonical_membership_and_topological_lookup() {
        let node = Node::new(true);
        let genesis = node.add(0, vec![]);
        let ids = vec![[0x45; 32], [0x67; 32]];
        let tip = node.add(0, ids.clone()); // different topo index, same block height
        let by_hash = node.rpc("getblock", json!({"hash":tip}))["result"].clone();
        assert_eq!(
            by_hash,
            node.rpc("DERO.GetBlock", json!({"height":1}))["result"]
        );
        assert_eq!(by_hash["status"], "OK");
        assert_eq!(by_hash["block_header"]["height"], 0);
        assert_eq!(by_hash["block_header"]["hash"], tip);
        assert_eq!(by_hash["block_header"]["topoheight"], 1);
        assert_eq!(by_hash["block_header"]["orphan_status"], false);
        let body: Value = serde_json::from_str(by_hash["json"].as_str().unwrap()).unwrap();
        assert_eq!(
            body["tx_hashes"],
            json!(ids.iter().map(hex::encode).collect::<Vec<_>>())
        );
        let blob = hex::decode(by_hash["blob"].as_str().unwrap()).unwrap();
        let decoded = dero_crypto::block::Block::deserialize(&blob).unwrap();
        assert_eq!(decoded.tx_hashes, ids);
        assert_eq!(hex::encode(decoded.get_hash()), tip);
        for alias in [
            "getblockheaderbytopoheight",
            "DERO.GetBlockHeaderByTopoHeight",
        ] {
            let r = node.rpc(alias, json!({"topoheight":1}));
            assert_eq!(r["result"]["block_header"], by_hash["block_header"]);
            assert_eq!(r["result"]["status"], "OK");
        }
        let first = node.rpc("getblock", json!({"height":0}));
        assert_eq!(first["result"]["block_header"]["hash"], genesis);
        let empty_body: Value =
            serde_json::from_str(first["result"]["json"].as_str().unwrap()).unwrap();
        assert_eq!(empty_body["tx_hashes"], json!([]));
        assert!(empty_body["roothash"].is_null());
        node.store.lock().unwrap().roothashes = vec![[0; 32]; 2];
        for topo in [0, 1] {
            let legacy = node.rpc("getblock", json!({"height":topo}));
            let body: Value =
                serde_json::from_str(legacy["result"]["json"].as_str().unwrap()).unwrap();
            assert!(body["roothash"].is_null());
            assert!(legacy["result"]["merkle_hash"].is_null());
        }

        for (method, params) in [
            (
                "getblock",
                json!({"hash":hex::encode([0x77;32]),"height":0}),
            ),
            ("getblock", json!({"hash":"","height":0})),
            ("getblock", json!({"height":3})),
            ("getblock", json!({"height":-1})),
            ("getblockheaderbytopoheight", json!({"topoheight":3})),
            ("getblockheaderbytopoheight", json!({"topoheight":"0"})),
        ] {
            assert!(node.rpc(method, params)["error"].is_object());
        }
        let info = node.rpc("get_info", json!({}));
        assert_eq!(info["result"]["network"], "Simulator");
        assert_eq!(info["result"]["topoheight"], 1);
        assert_eq!(info["result"]["height"], 0);
        assert_eq!(info["result"]["top_block_hash"], tip);
        assert_eq!(info["result"]["testnet"], true);
    }

    #[test]
    fn empty_mainnet_has_no_genesis_or_canonical_tip() {
        let node = Node::new(false);
        let r = node.rpc("DERO.GetInfo", json!({}));
        assert_eq!(r["result"]["network"], "Mainnet");
        assert_eq!(r["result"]["testnet"], false);
        assert_eq!(r["result"]["topoheight"], -1);
        assert_eq!(r["result"]["tips"], 0);
        assert_eq!(r["result"]["top_block_hash"], "");
        for (method, params) in [
            ("getblock", json!({"height":0})),
            ("getblockheaderbytopoheight", json!({"topoheight":0})),
        ] {
            assert!(node.rpc(method, params)["error"].is_object());
        }
    }
}
