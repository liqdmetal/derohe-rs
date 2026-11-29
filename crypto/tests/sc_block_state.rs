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

#[test]
fn issuer_receives_its_token_without_recording_an_own_asset_custody_leaf() {
    use dero_crypto::dvm::parse_smart_contract;
    use dero_crypto::sc::{execute_sc_function, load_sc_asset_value, TreeWrapper};

    let scid = [0x83; 32];
    let collateral = [0xba; 32];
    let program = parse_smart_contract(
        "Function Repay() Uint64\n10 STORE(\"repaid\", ASSETVALUE(SCID()))\n20 RETURN 0\nEnd Function",
    ).unwrap();
    let mut data = TreeWrapper::new(Tree::new("vault"));
    execute_sc_function(
        &mut TreeWrapper::new(Tree::new("meta")),
        &mut data,
        &scid,
        100,
        100,
        1,
        &[1; 32],
        &[2; 32],
        &program,
        "Repay",
        0,
        &[0; 33],
        &HashMap::from([(scid, 11), (collateral, 7)]),
        &Arguments(vec![]).marshal_binary().unwrap(),
        0,
    )
    .unwrap();
    assert_eq!(
        data.tree
            .get(&Variable::new_string("", "repaid").marshal_binary()),
        Some(Variable::new_uint64("", 11).marshal_binary())
    );
    assert_eq!(data.tree.get(&scid), None);
    assert_eq!(load_sc_asset_value(&data, &scid, &collateral), 7);
}

#[test]
fn contract_storage_budget_matches_native_across_local_function_calls() {
    use dero_crypto::dvm::parse_smart_contract;
    use dero_crypto::sc::{execute_sc_function, TreeWrapper};

    let code = parse_smart_contract(
        r#"
Function Check() Uint64
10 DIM result AS Uint64
20 STORE("word", "abcdefghijklmnopqrstu")
30 LET result = Inner()
40 RETURN result
End Function
Function Inner() Uint64
10 DIM word AS String
20 LET word = LOAD("word")
30 IF EXISTS("missing") == 0 THEN GOTO 50
40 RETURN 1
50 LET word = LOAD("prior")
60 RETURN 0
End Function"#,
    )
    .unwrap();
    let mut data = TreeWrapper::new(Tree::new("data"));
    let key = Variable::new_string("", "prior").marshal_binary();
    let value = Variable::new_string("", &"q".repeat(30)).marshal_binary();
    data.tree.put(&key, &value);
    let initial_root = data.tree.hash();
    let run = |data: &mut TreeWrapper, args: &[u8], fee| {
        execute_sc_function(
            &mut TreeWrapper::new(Tree::new("meta")),
            data,
            &[0x80; 32],
            1,
            1,
            1,
            &[2; 32],
            &[3; 32],
            &code,
            "Check",
            0,
            &[0; 33],
            &HashMap::new(),
            args,
            fee,
        )
    };
    let args = Arguments(vec![
        arg("SC_ACTION", DATA_UINT64, ArgValue::U64(0)),
        arg("SC_ID", DATA_HASH, ArgValue::Hash([0x80; 32])),
        arg("entrypoint", DATA_STRING, ArgValue::Str("Check".into())),
    ])
    .marshal_binary()
    .unwrap();
    // Pinned Go 3f1195c measured 72 bytes of arguments, 22 for the write,
    // and 2 + 1 + 3 for reads from the current call, an absent key and disk.
    assert_eq!(args.len(), 72);
    let cost = 100;
    assert_eq!(
        run(&mut data, &args, cost - 1).unwrap_err(),
        "Insufficient Storage Gas"
    );
    assert_eq!(data.tree.hash(), initial_root);
    assert_eq!(run(&mut data, &args, cost).unwrap().1, cost);
    assert_ne!(data.tree.hash(), initial_root);
    assert_eq!(run(&mut data, &args, 0).unwrap().1, cost);

    // Fees larger than the native cap cannot buy a larger storage budget.
    let long = Arguments(vec![arg(
        "memo",
        DATA_STRING,
        ArgValue::Str("x".repeat(20_000)),
    )])
    .marshal_binary()
    .unwrap();
    assert_eq!(
        run(&mut data, &long, u64::MAX).unwrap_err(),
        "Insufficient Storage Gas"
    );
}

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
