// SPDX-License-Identifier: BSD-3-Clause
//! Public RPC capture from the pinned Go simulator. The reference daemon's
//! ring, signer and stored SapHTLC records are independent of this port.
use dero_crypto::{
    balance_serdes::NonceBalance,
    block::Block,
    chain::{add_complete_block, bind_native_ring_members, native_sc_signer},
    curve::decode_compressed,
    dvm::Variable,
    elgamal::ElGamal,
    graviton::{sum, Tree},
    hash_to_point::base_g,
    rpc_addr::address_to_compressed,
    transaction::Transaction,
};
use serde_json::Value;
use std::collections::HashMap;

fn capture() -> Value {
    serde_json::from_str(include_str!("data/sap_signer_capture.json")).unwrap()
}

fn decode(row: &Value) -> Transaction {
    Transaction::deserialize(&hex::decode(row["wire"].as_str().unwrap()).unwrap(), 3).unwrap()
}

fn register(tree: &mut Tree, address: &str) {
    let key = address_to_compressed(address).unwrap();
    let nb = NonceBalance {
        nonce_height: 0,
        balance: ElGamal::new(decode_compressed(&key).unwrap(), base_g()),
    };
    tree.put(&key, &nb.serialize());
}

fn members(row: &Value) -> Tree {
    let mut tree = Tree::new("balances");
    for addr in row["ring"].as_array().unwrap() {
        register(&mut tree, addr.as_str().unwrap());
    }
    tree
}

#[test]
fn native_proof_selects_both_ring_positions_on_confirmed_sap_calls() {
    let capture = capture();
    for (row, index) in capture["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .zip([0, 1, 1])
    {
        let mut tx = decode(row);
        let reference = members(row);
        let expected_addr = row["signer"].as_str().unwrap();
        assert_eq!(row["ring"][index], expected_addr);
        let expected = address_to_compressed(expected_addr).unwrap();
        assert!(tx.payloads[0].statement.publickeylist.is_empty());
        assert_eq!(
            native_sc_signer(&tx, &reference).unwrap().as_slice(),
            expected
        );
        bind_native_ring_members(&mut tx, &reference).unwrap();
        assert_eq!(hex::encode(tx.serialize(3)), row["wire"]);
        assert_eq!(hex::encode(tx.get_hash(3)), row["txid"]);
    }
}

#[test]
fn captured_sap_fund_and_refund_commit_go_signer_and_receipt() {
    let capture = capture();
    let rows = capture["transactions"].as_array().unwrap();
    let mut balances = Tree::new("balances");
    for row in rows {
        for addr in row["ring"].as_array().unwrap() {
            register(&mut balances, addr.as_str().unwrap());
        }
    }
    let mut meta = Tree::new("meta");
    let mut data = HashMap::new();
    let scid = decode(&rows[0]).get_hash(3);
    for row in rows {
        let mut tx = decode(row);
        bind_native_ring_members(&mut tx, &members(row)).unwrap();
        let block =
            Block::deserialize(&hex::decode(row["block_wire"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(block.tx_hashes, [tx.get_hash(3)]);
        data = add_complete_block(
            &mut balances,
            &mut meta,
            &block,
            &[tx],
            block.height,
            false,
            None,
            None,
            &data,
        )
        .unwrap()
        .3;
        if block.height == 3 {
            let key = capture["settled_contract_keys"]
                .as_object()
                .unwrap()
                .keys()
                .find(|key| key.starts_with("sender_"))
                .unwrap();
            let state = data[&scid]
                .get(&Variable::new_string("", key).marshal_binary())
                .unwrap();
            assert_eq!(
                Variable::unmarshal_binary(&state).unwrap().as_bytes(),
                address_to_compressed(row["signer"].as_str().unwrap()).unwrap()
            );
        }
    }
    for (key, expected) in capture["settled_contract_keys"].as_object().unwrap() {
        let value = data[&scid]
            .get(&Variable::new_string("", key).marshal_binary())
            .unwrap_or_else(|| panic!("missing Go contract record {key}"));
        let v = Variable::unmarshal_binary(&value).unwrap();
        if let Some(hex) = expected.as_str() {
            assert_eq!(hex::encode(v.as_bytes()), hex, "{key}");
        } else {
            assert_eq!(v.value_uint64, expected.as_u64().unwrap(), "{key}");
        }
    }
}

#[test]
fn native_graviton_leaf_depths_match_the_four_public_ring_members() {
    let capture = capture();
    let rows = capture["transactions"].as_array().unwrap();
    let mut tree = Tree::new("balance");
    for row in rows {
        for addr in row["ring"].as_array().unwrap() {
            register(&mut tree, addr.as_str().unwrap());
        }
    }
    // Pinned Go GetKeyValueFromKey on these same four distinct compressed keys.
    for (row, depths) in rows.iter().zip([[2, 3], [3, 2], [2, 2]]) {
        for (addr, depth) in row["ring"].as_array().unwrap().iter().zip(depths) {
            let key = address_to_compressed(addr.as_str().unwrap()).unwrap();
            let (bits, balance) = tree.get_with_bits(&key).unwrap();
            assert_eq!(bits, depth);
            assert_eq!(Some(balance), tree.get(&key));
        }
    }
    assert!(tree.get_with_bits(b"missing").is_none());
}

#[test]
fn missing_native_member_stops_staged_replay() {
    let capture = capture();
    let row = &capture["transactions"][1];
    let mut tx = decode(row);
    // The first member exists but the native signer's registration is missing.
    let mut original = Tree::new("balances");
    register(&mut original, row["ring"][0].as_str().unwrap());
    let root = original.hash();
    assert!(native_sc_signer(&tx, &original)
        .unwrap_err()
        .contains("member 1"));
    assert!(bind_native_ring_members(&mut tx, &original)
        .unwrap_err()
        .contains("member 1"));
    let block =
        Block::deserialize(&hex::decode(row["block_wire"].as_str().unwrap()).unwrap()).unwrap();
    let mut staged = original.clone();
    let result = add_complete_block(
        &mut staged,
        &mut Tree::new("meta"),
        &block,
        &[tx],
        block.height,
        false,
        None,
        None,
        &HashMap::new(),
    );
    assert!(result.unwrap_err().contains("member 1"));
    assert_eq!(original.hash(), root);
}

#[test]
fn a_lone_unrelated_leaf_cannot_resolve_a_pointer() {
    let capture = capture();
    let row = &capture["transactions"][1];
    let mut tx = decode(row);
    let mut tree = Tree::new("balance");
    let wire = &mut tx.payloads[0].statement.pointers;
    register(&mut tree, row["ring"][0].as_str().unwrap());
    wire[1] ^= 1; // same first trie branch, different three-byte prefix
    assert!(native_sc_signer(&tx, &tree)
        .unwrap_err()
        .contains("member 0"));
}

#[test]
fn full_width_pointers_resolve_and_anonymous_rings_have_no_signer() {
    let capture = capture();
    let row = &capture["transactions"][1];
    let mut tx = decode(row);
    let tree = members(row);
    let ring = row["ring"].as_array().unwrap();
    let keys: Vec<_> = ring
        .iter()
        .map(|a| address_to_compressed(a.as_str().unwrap()).unwrap())
        .collect();
    tx.payloads[0].statement.pointers = keys.iter().flat_map(|k| sum(k)).collect();
    assert_eq!(native_sc_signer(&tx, &tree).unwrap().as_slice(), keys[1]);
    let mut token_only = tx.clone();
    token_only.payloads[0].scid = [1; 32];
    assert_eq!(native_sc_signer(&token_only, &tree).unwrap(), [0; 33]);
    let mut ring4 = tx.clone();
    let st = &mut ring4.payloads[0].statement;
    st.c.extend_from_within(..);
    st.pointers.extend_from_within(..);
    assert_eq!(native_sc_signer(&ring4, &tree).unwrap(), [0; 33]);
    tx.payloads[0].proof = None;
    assert!(native_sc_signer(&tx, &tree)
        .unwrap_err()
        .contains("proof parity"));
}
