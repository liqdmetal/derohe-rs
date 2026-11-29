// SPDX-License-Identifier: BSD-3-Clause
//! Exercise block execution with typed SC call arguments and no wallet proofs.

use dero_crypto::{
    balance_serdes::NonceBalance,
    block::Block,
    chain::{add_complete_block, be32},
    curve::encode_compressed,
    dvm::Variable,
    elgamal::ElGamal,
    graviton::Tree,
    hash_to_point::base_g,
    rpc_addr::compressed_to_address,
    rpc_args::{ArgValue, Argument, Arguments, DATA_HASH, DATA_STRING, DATA_UINT64},
    transaction::{Transaction, TX_COINBASE, TX_SC},
};
use std::collections::HashMap;

const CODE: &str = r#"
Function Initialize() Uint64
10 STORE("total", 0)
20 RETURN 0
End Function

Function Award(amount Uint64, recipient String) Uint64
10 STORE("total", LOAD("total") + amount)
20 SEND_ASSET_TO_ADDRESS(ADDRESS_RAW(recipient), amount, SCID())
30 RETURN 0
End Function"#;

fn arg(name: &str, data_type: u8, value: ArgValue) -> Argument {
    Argument {
        name: name.into(),
        data_type,
        value,
    }
}

fn tx(args: Vec<Argument>) -> Transaction {
    Transaction {
        version: 1,
        source_network: 0,
        dest_network: 0,
        tx_type: TX_SC,
        value: 0,
        miner_address: [0; 33],
        c: [0; 32],
        s: [0; 32],
        height: 0,
        blid: [0; 32],
        scdata: Arguments(args),
        payloads: vec![],
    }
}

fn apply(
    height: u64,
    txs: &[Transaction],
    balances: &mut Tree,
    meta: &mut Tree,
    prior: &HashMap<[u8; 32], Tree>,
) -> HashMap<[u8; 32], Tree> {
    let mut miner_tx = tx(vec![]);
    miner_tx.tx_type = TX_COINBASE;
    miner_tx.miner_address = encode_compressed(&base_g());
    let block = Block {
        major_version: 1,
        minor_version: 1,
        timestamp: height,
        height,
        miner_tx,
        proof: [0; 32],
        tips: vec![],
        mini_blocks: vec![],
        tx_hashes: txs.iter().map(|tx| tx.get_hash(3)).collect(),
    };
    add_complete_block(
        balances, meta, &block, txs, height, false, None, None, prior,
    )
    .unwrap()
    .3
}

#[test]
fn two_calls_in_one_block_commit_under_the_installed_contract() {
    let mut balances = Tree::new("balances");
    let mut meta = Tree::new("meta");
    let install = tx(vec![
        arg("SC_ACTION", DATA_UINT64, ArgValue::U64(1)),
        arg("SC_CODE", DATA_STRING, ArgValue::Str(CODE.into())),
    ]);
    let scid = install.get_hash(3);
    let installed = apply(1, &[install], &mut balances, &mut meta, &HashMap::new());
    let prior_root = installed[&scid].hash();
    let recipient = encode_compressed(&base_g());
    let award = |amount| {
        tx(vec![
            arg("SC_ACTION", DATA_UINT64, ArgValue::U64(0)),
            arg("SC_ID", DATA_HASH, ArgValue::Hash(scid)),
            arg("entrypoint", DATA_STRING, ArgValue::Str("Award".into())),
            arg("amount", DATA_UINT64, ArgValue::U64(amount)),
            arg(
                "recipient",
                DATA_STRING,
                ArgValue::Str(compressed_to_address(&recipient).unwrap()),
            ),
        ])
    };
    let calls = [award(3), award(5)];
    let updated = apply(2, &calls, &mut balances, &mut meta, &installed);
    let data = &updated[&scid];
    let total = Variable::new_string("", "total").marshal_binary();
    assert_eq!(
        data.get(&total),
        Some(Variable::new_uint64("", 8).marshal_binary())
    );
    let credited =
        NonceBalance::deserialize(&data.get(&recipient).expect("recipient token balance")).unwrap();
    let expected = ElGamal::new(base_g(), base_g()).plus(&be32(8));
    assert_eq!(credited.balance, expected);
    assert_eq!(installed[&scid].hash(), prior_root);
    assert_ne!(data.hash(), prior_root);
    assert_eq!(&meta.get(&scid).unwrap()[1..], &data.hash());
    assert_eq!(updated.len(), 1);
    for call in calls {
        assert!(meta.get(&call.get_hash(3)).is_none());
    }
}
