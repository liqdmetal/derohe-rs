// SPDX-License-Identifier: BSD-3-Clause
//! Genesis of the stock Go cmd/simulator at 3f1195c39baf71f8a368ecccb5d849b4e127ce02.
//! The premine fixture contains only decimal atomic amounts and compressed public
//! keys decoded from validated registrations in premine/list.txt. The two
//! built-in contract programs are fetched from the peer and authenticated with
//! the native snapshot's data roots; they are not bundled with the node.

use super::ChainStore;
use dero_crypto::{
    block::Block, chain::process_miner_transaction, dvm::Variable, graviton::Tree, sc::sc_code_key,
};
use serde_json::{json, Value};

const BLOCK_ID: &str = "2aa5c51a13b195b7faeab3d867e9055be645eab7f3b33a11dd994f31baa86242";
const BALANCE_ROOT: &str = "854b3a84bafa599b1ff0b5f6f7dec87fdeb6087027234107e5ccea1e3bdacae1";
// Low SCID byte, metadata flags, and Graviton root of the single code leaf.
const CONTRACTS: [(u8, u8, &str); 2] = [
    (
        1,
        0,
        "ef74272935d79bc877ba6e4c05cdfaab8c67d373e357f598b86c8ed7041250eb",
    ),
    (
        2,
        0x80,
        "ff775b88018003cb0c2f1d867600296e2b26539ffd6227fe6b47611616b0c1ac",
    ),
];

pub(super) const STOCK_STATE_ROOT: [u8; 32] = [
    0xac, 0x14, 0x0d, 0xcf, 0x22, 0xcc, 0xb7, 0x82, 0x66, 0xa8, 0xd8, 0x44, 0xf4, 0x5f, 0x85, 0x42,
    0xce, 0x5c, 0xef, 0x95, 0xb0, 0xf5, 0x0b, 0xc3, 0xa2, 0xe5, 0xa8, 0x78, 0x84, 0xe8, 0x17, 0xfe,
];

pub(super) const DELAYED_STATE_ROOT: [u8; 32] = [
    0xdc, 0x47, 0xa9, 0x2f, 0x50, 0xd6, 0x61, 0x05, 0xc9, 0xcb, 0x30, 0x9f, 0xcd, 0x23, 0x19, 0xe4,
    0xcb, 0xda, 0x23, 0x9f, 0xb8, 0xfa, 0x15, 0x76, 0xed, 0xdc, 0xea, 0x99, 0x8c, 0x1f, 0x78, 0x58,
];

pub(super) fn is_known_state_root(root: &[u8; 32]) -> bool {
    *root == STOCK_STATE_ROOT || *root == DELAYED_STATE_ROOT
}

type Rpc<'a> = dyn FnMut(&str, Value) -> Result<Value, String> + 'a;

/// Native GetBlock omits the state root. GetEncryptedBalance's treehash is the
/// XOR of the balance and SC metadata roots at the requested topoheight.
pub(super) fn native_state_root(block: &Block, rpc: &mut Rpc) -> Result<[u8; 32], String> {
    let address = dero_crypto::rpc_addr::compressed_to_address_for_network(
        &block.miner_tx.miner_address,
        false,
    )?;
    let reply = rpc(
        "DERO.GetEncryptedBalance",
        json!({"address":address,"topoheight":block.height}),
    )?;
    if reply["status"] != "OK"
        || reply["height"] != block.height
        || reply["topoheight"] != block.height
        || reply["blockhash"] != hex::encode(block.get_hash())
    {
        return Err("peer did not authenticate the requested simulator slot".into());
    }
    let mut root = [0u8; 32];
    hex::decode_to_slice(
        reply["treehash"]
            .as_str()
            .ok_or("missing native treehash")?,
        &mut root,
    )
    .map_err(|e| e.to_string())?;
    Ok(root)
}

pub(super) fn matches_stock_genesis(block: &Block) -> bool {
    block.height == 0 && hex::encode(block.get_hash()) == BLOCK_ID
}

/// The miner's own allocation has already been applied by the normal genesis transition.
pub(super) fn add_premine(balance: &mut Tree) -> Result<(), String> {
    for row in include_str!("simulator_premine.csv").lines() {
        let (amount, key) = row.split_once(',').ok_or("invalid stock premine row")?;
        let amount = amount.parse().map_err(|_| "invalid stock premine amount")?;
        let mut address = [0u8; 33];
        hex::decode_to_slice(key, &mut address).map_err(|e| e.to_string())?;
        process_miner_transaction(&address, amount, &[], true, balance, 0, 0);
    }
    Ok(())
}

/// A balance dump can authenticate the metadata but has no contract data.
pub(super) fn complete(
    store: &mut ChainStore,
    expected: [u8; 32],
    peer_height: u64,
    rpc: &mut Rpc,
) -> Result<(), String> {
    if hex::encode(store.balance.hash()) != BALANCE_ROOT {
        return Err("stock simulator genesis balance root mismatch".into());
    }
    let contracts = match expected {
        STOCK_STATE_ROOT => &CONTRACTS[..],
        DELAYED_STATE_ROOT => &CONTRACTS[..1],
        _ => return Err("unsupported stock simulator genesis state root".into()),
    };
    for contract in contracts {
        // Both Go and Rust treat topoheight 0 as latest. Height 1 carries
        // the genesis code. A pruned peer may supply byte-identical code at tip.
        let tree = fetch_code(*contract, peer_height.min(1), rpc).or_else(|first| {
            if peer_height <= 1 {
                return Err(first);
            }
            fetch_code(*contract, 0, rpc).map_err(|last| format!("{first}; tip lookup: {last}"))
        })?;
        install(store, *contract, tree);
    }
    if store.roothash() != expected {
        return Err("stock simulator genesis state root mismatch".into());
    }
    Ok(())
}

/// The caller must establish the native activation slot independently. A later
/// slot must never be used to authenticate an activation at this height.
pub(super) fn observed_migration(
    topoheight: u64,
    rpc: &mut Rpc,
) -> Result<Option<(Tree, Vec<u8>)>, String> {
    if topoheight == 0 {
        return Err("migration activation requires an exact positive topoheight".into());
    }
    let (id, reply) = read_code(CONTRACTS[1].0, topoheight, rpc)?;
    if reply.get("scid").is_some_and(|v| v != &id) {
        return Err("peer returned a different migration contract".into());
    }
    if reply["status"] == "SC not installed" || (reply["status"] == "OK" && reply["code"] == "") {
        return Ok(None);
    }
    let tree = checked_code(&id, CONTRACTS[1].2, &reply)?;
    let mut metadata = vec![CONTRACTS[1].1];
    metadata.extend_from_slice(&tree.hash());
    Ok(Some((tree, metadata)))
}

fn install(store: &mut ChainStore, (last, flags, _): (u8, u8, &str), tree: Tree) {
    let mut scid = [0u8; 32];
    scid[31] = last;
    let mut metadata = vec![flags];
    metadata.extend_from_slice(&tree.hash());
    store.sc_meta.put(&scid, &metadata);
    store.sc_data_trees.insert(scid, tree);
}

fn fetch_code(
    (last, _, root): (u8, u8, &str),
    topoheight: u64,
    rpc: &mut Rpc,
) -> Result<Tree, String> {
    let (id, reply) = read_code(last, topoheight, rpc)?;
    checked_code(&id, root, &reply).map_err(|err| {
        format!(
            "cannot authenticate stock simulator contract {id} at topoheight {topoheight}: {err}"
        )
    })
}

fn read_code(last: u8, topoheight: u64, rpc: &mut Rpc) -> Result<(String, Value), String> {
    let mut scid = [0u8; 32];
    scid[31] = last;
    let id = hex::encode(scid);
    let reply = rpc(
        "DERO.GetSC",
        json!({"scid":id, "code":true, "topoheight":topoheight}),
    )?;
    Ok((id, reply))
}

fn checked_code(id: &str, root: &str, reply: &Value) -> Result<Tree, String> {
    if reply["status"] != "OK" || reply.get("scid").is_some_and(|v| v != id) {
        return Err("peer did not return requested contract".into());
    }
    let code = reply["code"].as_str().ok_or("missing contract code")?;
    let mut tree = Tree::new(id);
    tree.put(
        &sc_code_key(),
        &Variable::new_string("", code).marshal_binary(),
    );
    if hex::encode(tree.hash()) != root {
        return Err("contract data root mismatch".into());
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{balance_dump, sc_rpc, sc_sync};
    use dero_crypto::graviton::tree_keys;

    fn block() -> Block {
        let bytes = hex::decode(concat!(
            "010100000000000000000001000000d9ed060138e3194af7ff9a0dda87a3687b",
            "5befc90ece57942798c39fc7473cf5f7eb2e0000000000000000000000000000",
            "00000000000000000000000000000000000000000000"
        ))
        .unwrap();
        Block::deserialize(&bytes).unwrap()
    }

    #[test]
    fn public_allocations_and_components_match_native_genesis() {
        let block = block();
        assert!(matches_stock_genesis(&block));
        let mut store = ChainStore::new(true);
        process_miner_transaction(
            &block.miner_tx.miner_address,
            block.miner_tx.value,
            &[],
            true,
            &mut store.balance,
            0,
            0,
        );
        add_premine(&mut store.balance).unwrap();
        assert_eq!(tree_keys(&store.balance).len(), 1327);
        assert_eq!(hex::encode(store.balance.hash()), BALANCE_ROOT);
        for (index, (last, flags, root)) in CONTRACTS.iter().enumerate() {
            let mut key = [0u8; 32];
            key[31] = *last;
            let mut metadata = vec![*flags];
            metadata.extend(hex::decode(root).unwrap());
            store.sc_meta.put(&key, &metadata);
            let (meta_root, overall) = if index == 0 {
                (
                    "590c93abea2c389ed63b85693afdd19b156c2bef9fd9547108100087b7c5b2b9",
                    DELAYED_STATE_ROOT,
                )
            } else {
                (
                    "295f374b9836ee1979586db203814d3d10eae7e597d64ac447294266bf32dd1f",
                    STOCK_STATE_ROOT,
                )
            };
            assert_eq!(hex::encode(store.sc_meta.hash()), meta_root);
            assert_eq!(store.roothash(), overall);
        }
    }

    #[test]
    fn encrypted_balance_requires_the_requested_canonical_slot() {
        let mut block = block();
        block.height = 3;
        let valid = json!({"height":3,"topoheight":3,"blockhash":hex::encode(block.get_hash()),
                           "status":"OK","treehash":hex::encode([0xfb;32])});
        let lookup = |result: Value| {
            native_state_root(&block, &mut |method, request| {
                assert_eq!(method, "DERO.GetEncryptedBalance");
                assert_eq!(request["topoheight"], 3);
                Ok(result.clone())
            })
        };
        assert_eq!(lookup(valid.clone()).unwrap(), [0xfb; 32]);
        for (field, replacement) in [
            ("height", json!(0)),
            ("topoheight", json!(4)),
            ("blockhash", json!("")),
            ("treehash", json!("abcd")),
            ("status", json!("BUSY")),
        ] {
            let mut bad = valid.clone();
            bad[field] = replacement;
            assert!(lookup(bad).is_err());
        }
    }

    #[test]
    fn activation_requires_exact_positive_slot_and_valid_data() {
        assert!(observed_migration(0, &mut |_, _| panic!("unexpected RPC")).is_err());
        let observe = |reply: Value| {
            observed_migration(2, &mut |method, params| {
                assert_eq!(method, "DERO.GetSC");
                assert_eq!(params["topoheight"], 2);
                Ok(reply.clone())
            })
        };
        for absent in [
            json!({"status":"OK","code":""}),
            json!({"status":"SC not installed"}),
        ] {
            assert!(observe(absent).unwrap().is_none());
        }
        for invalid in [
            json!({"status":"OK"}),
            json!({"status":"BUSY","code":""}),
            json!({"status":"OK","code":"modified"}),
            json!({"status":"SC not installed","scid":"other"}),
        ] {
            assert!(observe(invalid).is_err());
        }
    }

    fn sync_genesis(
        simulator: bool,
        expected: [u8; 32],
        dump: Option<Value>,
        code: impl Fn(&str) -> Result<Value, String>,
    ) -> Result<ChainStore, String> {
        let block = block();
        let mut state = ChainStore::new(simulator);
        sc_sync::sync(
            &mut state,
            simulator,
            0,
            &mut |method, params| match method {
                "DERO.GetInfo" => Ok(json!({"height":0,"topoheight":0})),
                "DERO.GetBlock" => Ok(
                    json!({"blob":hex::encode(block.serialize(false)),"json":r#"{"height":0,"tx_hashes":[]}"#}),
                ),
                "DERO.DumpBalances" => dump
                    .clone()
                    .ok_or_else(|| r#"rpc error: {"code":-32601}"#.into()),
                "DERO.GetEncryptedBalance" => Ok(
                    json!({"height":0,"topoheight":0,"blockhash":BLOCK_ID,"status":"OK","treehash":hex::encode(expected)}),
                ),
                "DERO.GetSC" => {
                    assert_eq!(params["topoheight"], 0);
                    code(params["scid"].as_str().unwrap())
                }
                _ => panic!("unexpected RPC {method}"),
            },
        )?;
        Ok(state)
    }

    #[test]
    fn unknown_state_and_malformed_stock_dumps_do_not_bootstrap() {
        assert!(sync_genesis(true, [0xff; 32], None, |_| panic!("unexpected GetSC")).is_err());
        assert!(sync_genesis(
            true,
            STOCK_STATE_ROOT,
            Some(json!({"entries":[],"meta_entries":[]})),
            |_| panic!("unexpected GetSC")
        )
        .is_err());
        let generic = sync_genesis(false, STOCK_STATE_ROOT, None, |_| {
            panic!("unexpected GetSC")
        })
        .unwrap();
        assert_eq!(tree_keys(&generic.balance).len(), 1);
        assert!(generic.sc_data_trees.is_empty());
    }

    #[test]
    #[ignore = "set DERO_GENESIS_GO_ROOT to the external pinned Go reference checkout"]
    fn native_and_rust_dump_bootstrap_both_authenticated_profiles() {
        let go = std::path::PathBuf::from(
            std::env::var_os("DERO_GENESIS_GO_ROOT").expect("external pinned Go checkout required"),
        );
        let code = |id: &str| -> Result<Value, String> {
            let file = match &id[62..] {
                "01" => "blockchain/hardcoded_sc/nameservice_updateable.bas",
                "02" => "dvm/hardcoded_sc/seamless_migration.bas",
                _ => panic!("unexpected genesis contract"),
            };
            let source = std::fs::read_to_string(go.join(file)).map_err(|e| e.to_string())?;
            Ok(json!({"status":"OK","code":source}))
        };
        for (root, count) in [(STOCK_STATE_ROOT, 2), (DELAYED_STATE_ROOT, 1)] {
            let native = sync_genesis(true, root, None, code).unwrap();
            assert_eq!(native.roothash(), root);
            assert_eq!(native.sc_data_trees.len(), count);
            let dump = balance_dump::get(&native, &json!({"height":0})).unwrap();
            assert_eq!(dump["entries"].as_array().unwrap().len(), 1327);
            assert_eq!(dump["meta_entries"].as_array().unwrap().len(), count);
            let relay = sync_genesis(true, root, Some(dump.clone()), |id| {
                sc_rpc::get_sc(&native, &json!({"scid":id,"code":true}))
            })
            .unwrap();
            assert_eq!(relay.roothash(), root);
            assert_eq!(relay.sc_data_trees.len(), count);
            let mut corrupt = dump;
            corrupt["meta_root"] = json!(hex::encode([0; 32]));
            assert!(
                sync_genesis(true, root, Some(corrupt), |_| panic!("unexpected GetSC")).is_err()
            );
        }
    }
}
