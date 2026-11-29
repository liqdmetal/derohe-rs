// SPDX-License-Identifier: BSD-3-Clause
//! Run from crypto with SAP_CONTRACT_ROOT set to the Sap repository root:
//! `cargo test --locked --offline --test sap_htlc_lifecycle -- --include-ignored`.
//! Uses the actual contract and native Go HF4 simulator vectors from that checkout.

use dero_crypto::balance_serdes::NonceBalance;
use dero_crypto::chain::be32;
use dero_crypto::curve::decode_compressed;
use dero_crypto::dvm::{parse_smart_contract, SmartContract, Variable, Vtype};
use dero_crypto::elgamal::ElGamal;
use dero_crypto::graviton::{tree_keys, Tree};
use dero_crypto::rpc_args::{ArgValue, Argument, Arguments, DATA_HASH, DATA_STRING, DATA_UINT64};
use dero_crypto::sc::{
    execute_sc_function, load_sc_asset_value, process_external, sanity_check_external_transfers,
    Snapshot, TreeWrapper,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, fs, path::PathBuf};

const REVIEWED_SOURCES: [&str; 2] = [
    "613c1fd547e332bd0930b85abea79c38bd2f3f901ae87320bc387d00cdd6aa25",
    "6016317b6db9612d3ddce934dd66d5b4cc90138bbefd61e45138c399623ac2e4",
];
const SCID: [u8; 32] = [0x90; 32];
const DERO: [u8; 32] = [0; 32];
const BUYER: &str = "184c9043c6d4912756203d945b3057128992869fbc4d2c81ba4c5879d1db08da00";
const SHOP: &str = "079f2dba31467392b8eb1a80b356f7d86d4a25fa606aa9f70b2f1234381acc3301";
const SHOP_ADDRESS: &str = "deto1qyre7td6x9r88y4cavdgpv6k7lvx6j39lfsx420hpvh3ydpcrtxrxqg8v8e3z";
const PRINCIPAL: u64 = 12_345;
const EXPIRY: u64 = 105;

fn key(raw: &str) -> [u8; 33] {
    hex::decode(raw).unwrap().try_into().unwrap()
}

fn text(name: &str, value: &str) -> Argument {
    Argument {
        name: name.into(),
        data_type: DATA_STRING,
        value: ArgValue::Str(value.into()),
    }
}

fn number(name: &str, value: u64) -> Argument {
    Argument {
        name: name.into(),
        data_type: DATA_UINT64,
        value: ArgValue::U64(value),
    }
}

struct Escrow {
    code: SmartContract,
    meta: TreeWrapper,
    data: TreeWrapper,
    balances: Tree,
    expected: Value,
    h: String,
    pre: String,
}

impl Escrow {
    fn funded() -> Self {
        let contracts = PathBuf::from(
            env::var_os("SAP_CONTRACT_ROOT")
                .expect("set SAP_CONTRACT_ROOT to the Sap repository root"),
        )
        .join("contracts");
        let source = fs::read_to_string(contracts.join("SapHTLC.dvm")).expect("read SapHTLC.dvm");
        let source_hash = hex::encode(Sha256::digest(source.replace("\r\n", "\n").as_bytes()));
        assert!(
            REVIEWED_SOURCES.contains(&source_hash.as_str()),
            "unreviewed SapHTLC source"
        );
        let oracle = fs::read(contracts.join("tests/testdata/sap_htlc_hf4_go.json"))
            .expect("read the native Go HF4 simulator vector from the matching Sap checkout");
        let expected: Value = serde_json::from_slice(&oracle).expect("parse native Go vector");
        let preimage: Vec<_> = (0x80_u8..=0x9f).collect();
        let h = hex::encode(Sha256::digest(&preimage));
        assert_eq!(expected["contract_sha256_lf"], source_hash);
        assert_eq!(
            expected["go_revision"],
            "3f1195c39baf71f8a368ecccb5d849b4e127ce02"
        );
        assert_eq!(expected["hashlock"], h);
        let mut escrow = Self {
            code: parse_smart_contract(&source).expect("parse SapHTLC.dvm"),
            meta: TreeWrapper::new(Tree::new("meta")),
            data: TreeWrapper::new(Tree::new("sap-htlc")),
            balances: Tree::new("balances"),
            expected,
            h,
            pre: hex::encode(preimage),
        };
        for address in [key(BUYER), key(SHOP)] {
            let public_key = decode_compressed(&address).expect("go fixture curve key");
            let account = NonceBalance {
                nonce_height: 0,
                balance: ElGamal::commit(&public_key, &be32(0), &be32(9)),
            };
            escrow.balances.put(&address, &account.serialize());
        }
        let install = vec![number("SC_ACTION", 1), text("SC_CODE", &source)];
        escrow
            .execute("Initialize", install, 99, SCID, key(BUYER), 0)
            .expect("Initialize");
        let params = vec![
            text("h", &escrow.h),
            text("recipient", SHOP_ADDRESS),
            number("exp", EXPIRY),
        ];
        escrow
            .call("Fund", params, 100, [0xa1; 32], key(BUYER), PRINCIPAL)
            .expect("Fund");
        assert!(escrow.data.transfers.is_empty());
        assert_eq!(load_sc_asset_value(&escrow.data, &SCID, &DERO), PRINCIPAL);
        escrow.assert_go_state("fund", json!([]));
        escrow
    }

    fn execute(
        &mut self,
        entry: &str,
        args: Vec<Argument>,
        height: u64,
        txid: [u8; 32],
        signer: [u8; 33],
        deposit: u64,
    ) -> Result<(), String> {
        let mut incoming = HashMap::new();
        if deposit > 0 {
            incoming.insert(DERO, deposit);
        }
        let scdata = Arguments(args).marshal_binary()?;
        let (result, _) = execute_sc_function(
            &mut self.meta,
            &mut self.data,
            &SCID,
            height,
            height,
            height,
            &[0xf0; 32],
            &txid,
            &self.code,
            entry,
            0,
            &signer,
            &incoming,
            &scdata,
            0,
        )?;
        assert_eq!(result, 0);
        Ok(())
    }

    fn call(
        &mut self,
        entry: &str,
        mut args: Vec<Argument>,
        height: u64,
        txid: [u8; 32],
        signer: [u8; 33],
        deposit: u64,
    ) -> Result<(), String> {
        args.extend([
            number("SC_ACTION", 0),
            text("entrypoint", entry),
            Argument {
                name: "SC_ID".into(),
                data_type: DATA_HASH,
                value: ArgValue::Hash(SCID),
            },
        ]);
        self.execute(entry, args, height, txid, signer, deposit)
    }

    fn claim_args(&self) -> Vec<Argument> {
        vec![
            text("h", &self.h),
            text("pre", &self.pre),
            text("recipient", SHOP_ADDRESS),
        ]
    }

    fn reject(
        &mut self,
        entry: &str,
        args: Vec<Argument>,
        height: u64,
        tx_byte: u8,
        signer: [u8; 33],
    ) {
        let original = self.data.tree.hash();
        assert_eq!(
            self.call(entry, args, height, [tx_byte; 32], signer, 0)
                .unwrap_err(),
            "Discarded knowingly"
        );
        assert!(self.data.transfers.is_empty());
        assert!(self.data.entries.is_empty());
        assert_eq!(
            self.data.tree.hash(),
            original,
            "rejected {entry} committed writes"
        );
    }

    fn assert_go_state(&self, stage: &str, outgoing: Value) {
        let mut storage = Map::new();
        for key in tree_keys(&self.data.tree) {
            if key == DERO {
                continue;
            }
            let (kind, name) = key.split_last().unwrap();
            assert_eq!(*kind, Vtype::String as u8);
            let name = std::str::from_utf8(name).expect("ASCII Sap storage key");
            let raw = self.data.tree.get(&key).unwrap();
            let (kind, bytes) = raw.split_last().unwrap();
            let value = match Vtype::from_u8(*kind) {
                Vtype::String => json!(hex::encode(bytes)),
                Vtype::Uint64 => json!(Variable::unmarshal_binary(&raw).unwrap().value_uint64),
                other => panic!("unexpected type {other:?} at {name}"),
            };
            storage.insert(name.into(), value);
        }
        let state = json!({
            "storage": storage, "outgoing": outgoing,
            "native_balance": load_sc_asset_value(&self.data, &SCID, &DERO),
        });
        assert_eq!(
            state, self.expected["states"][stage],
            "native Rust vs native Go {stage}"
        );
    }

    fn settle(&mut self, stage: &str, recipient: [u8; 33], other: [u8; 33]) {
        let [payout] = self.data.transfers.as_slice() else {
            panic!("expected exactly one payout")
        };
        assert_eq!(
            (payout.asset, payout.address, payout.amount),
            (DERO, recipient, PRINCIPAL)
        );
        let outgoing = json!([{"asset": hex::encode(payout.asset), "address": hex::encode(payout.address), "amount": payout.amount}]);
        let mut expected =
            NonceBalance::deserialize(&self.balances.get(&recipient).unwrap()).unwrap();
        expected.balance = expected.balance.plus(&be32(PRINCIPAL));
        let other_before = self.balances.get(&other).unwrap();
        sanity_check_external_transfers(&mut self.data, &mut self.balances, &SCID)
            .expect("validate and debit");
        let mut cache = HashMap::new();
        let snapshot = Snapshot {
            trees: HashMap::new(),
        };
        process_external(
            &mut cache,
            &snapshot,
            &mut self.balances,
            &SCID,
            &mut self.data,
            &mut self.meta,
        );
        assert!(self.data.transfers.is_empty());
        assert_eq!(load_sc_asset_value(&self.data, &SCID, &DERO), 0);
        assert_eq!(
            self.balances.get(&recipient).unwrap(),
            expected.serialize(),
            "exact recipient credit"
        );
        assert_eq!(
            self.balances.get(&other).unwrap(),
            other_before,
            "other account credited"
        );
        self.assert_go_state(stage, outgoing);
    }
}

#[test]
#[ignore = "requires SAP_CONTRACT_ROOT and its Go reference vector"]
fn claim_at_expiry() {
    let mut escrow = Escrow::funded();
    escrow.reject(
        "Refund",
        vec![text("h", &escrow.h)],
        EXPIRY,
        0xd1,
        key(BUYER),
    );
    escrow
        .call(
            "Claim",
            escrow.claim_args(),
            EXPIRY,
            [0xb2; 32],
            key(SHOP),
            0,
        )
        .expect("Claim at expiry");
    escrow.settle("claim", key(SHOP), key(BUYER));
    escrow.reject("Claim", escrow.claim_args(), EXPIRY, 0xd2, key(SHOP));
}

#[test]
#[ignore = "requires SAP_CONTRACT_ROOT and its Go reference vector"]
fn funder_refund_after_expiry() {
    let mut escrow = Escrow::funded();
    escrow.reject("Claim", escrow.claim_args(), EXPIRY + 1, 0xd3, key(SHOP));
    escrow.reject(
        "Refund",
        vec![text("h", &escrow.h)],
        EXPIRY + 1,
        0xd4,
        key(SHOP),
    );
    escrow
        .call(
            "Refund",
            vec![text("h", &escrow.h)],
            EXPIRY + 1,
            [0xc3; 32],
            key(BUYER),
            0,
        )
        .expect("Refund after expiry");
    escrow.settle("refund", key(BUYER), key(SHOP));
    escrow.reject(
        "Refund",
        vec![text("h", &escrow.h)],
        EXPIRY + 1,
        0xd5,
        key(BUYER),
    );
}
