// SPDX-License-Identifier: BSD-3-Clause
//
//! Chain state transitions — mirrors derohe `blockchain/transaction_execute.go`.
//!
//! The pure consensus core that applies a block's transactions to the
//! graviton balance trees:
//!   - `calc_block_reward` — block subsidy (Bitcoin-style halving)
//!   - `process_miner_transaction` — coinbase/premine reward distribution
//!   - `process_transaction` — registration / normal / burn / SC balance moves
//!     (homomorphic ElGamal additions, nonce-height updates)
//!
//! Clean-room: written from the reference source, not copied.

use crate::bulletproof::{parity, Statement};
use crate::curve::decode_compressed;
use crate::elgamal::ElGamal;
use crate::graviton::Tree;
use crate::rpc_args::{ArgValue, SC_ID};
use crate::transaction::{AssetPayload, Transaction, TX_BURN, TX_NORMAL, TX_REGISTRATION, TX_SC};

use ark_bn254::G1Projective;

// config/config.go
pub const BLOCK_TIME: u64 = 18;
pub const BPP_MAINNET: u8 = 3;

// transaction_execute.go
const REWARD_REDUCTION_INTERVAL: u64 = 210000 * 600 / BLOCK_TIME; // 7,000,000
const BASE_REWARD: u64 = (41 * 100000 * BLOCK_TIME) / 600; // 123,000

/// Refuse the reserved HF4 claim endpoint after activation until claim proof
/// verification and atomic settlement are implemented. `None` means
/// unscheduled; the simulator/testnet currently activates at genesis.
pub fn validate_hf4_claim_call(
    tx: &Transaction,
    height: u64,
    activation_height: Option<u64>,
) -> Result<(), &'static str> {
    const UNAVAILABLE: &str = "HF4 claim settlement is not implemented";

    if tx.tx_type != TX_SC || !activation_height.is_some_and(|activation| height >= activation) {
        return Ok(());
    }

    let mut reserved_scid = [0u8; 32];
    reserved_scid[31] = 3;
    let reserved_hex = hex::encode(reserved_scid);
    for arg in tx.scdata.iter() {
        if arg.name != SC_ID {
            continue;
        }
        match &arg.value {
            ArgValue::Hash(value) if *value == reserved_scid => return Err(UNAVAILABLE),
            ArgValue::Str(value)
                if value.eq_ignore_ascii_case(&reserved_hex)
                    || value.as_bytes() == reserved_scid.as_slice() =>
            {
                return Err(UNAVAILABLE);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Bitcoin-style block subsidy, halved every interval.
pub fn calc_block_reward(height: u64) -> u64 {
    BASE_REWARD >> ((height + REWARD_REDUCTION_INTERVAL) / REWARD_REDUCTION_INTERVAL)
}

/// tx.Fees(): sum of statement.Fees over SCID-zero payloads.
pub fn tx_fees(tx: &Transaction) -> u64 {
    let mut fees = 0u64;
    for p in &tx.payloads {
        if p.scid.iter().all(|&b| b == 0) {
            fees += p.statement.fees;
        }
    }
    fees
}

/// Go `ConstructElGamal(C[i], D)` — the change ciphertext added
/// homomorphically to a ring member's encrypted balance.
fn construct_elgamal(c: &G1Projective, d: &G1Projective) -> ElGamal {
    ElGamal::new(*c, *d)
}

/// 32-byte big-endian encoding of a u64 (for ElGamal::plus).
pub fn be32(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

/// process_miner_transaction — give the integrator + each miniblock miner
/// their share of (base reward + fees).
pub fn process_miner_transaction(
    miner_address: &[u8; 33],
    premine_value: u64,
    miniblocks: &[crate::block::MiniBlock],
    genesis: bool,
    balance_tree: &mut Tree,
    fees: u64,
    height: u64,
) {
    if genesis {
        // premine: register the miner with the premine value
        let key = decode_compressed(miner_address).expect("miner address must be valid");
        // Go ConstructElGamal(key, base_g): zero ciphertext for this key;
        // Plus(premine) adds premine·G to Left.
        let balance = elgamal_zero(&key).plus(&be32(premine_value));
        let nb = crate::balance_serdes::NonceBalance {
            nonce_height: 0,
            balance,
        };
        balance_tree.put(miner_address, &nb.serialize());
        return;
    }

    // general coinbase: (base + fees) split across miniblocks + integrator
    let base_reward = calc_block_reward(height);
    let full_reward = base_reward + fees;
    let n = miniblocks.len().max(1) as u64;
    let share = full_reward / n;
    let leftover = full_reward - share * n;

    // integrator (miner tx address)
    {
        let balance_serialized = balance_tree
            .get(miner_address)
            .unwrap_or_else(|| panic!("miner address not registered"));
        let mut nb = crate::balance_serdes::NonceBalance::deserialize(&balance_serialized)
            .expect("bad balance");
        nb.balance = nb.balance.plus(&be32(share + leftover));
        balance_tree.put(miner_address, &nb.serialize());
    }

    // other (non-final) miniblocks
    for mbl in miniblocks {
        if mbl.final_block {
            continue;
        }
        let kh16 = &mbl.key_hash[..16];
        let (key_compressed, balance_serialized) = match balance_tree.get_key_value_from_hash(kh16)
        {
            Some(v) => v,
            None => continue, // miner not registered yet — skip (matches Go)
        };
        let mut nb = crate::balance_serdes::NonceBalance::deserialize(&balance_serialized)
            .expect("bad balance");
        nb.balance = nb.balance.plus(&be32(share));
        balance_tree.put(&key_compressed, &nb.serialize());
    }
}

/// ConstructElGamal(pk, base_g): a zero-balance ciphertext for pk.
/// Go: (Left = pk, Right = base_g) is NOT right — read the reference:
/// `ConstructElGamal(key, G)` returns (key·? ). We verified against
/// algebra_elgamal.go: Left = G·(value) + key·r ... with r drawn from the
/// base. For a ZERO balance the reference uses:
///   balance := crypto.ConstructElGamal(acckey.G1(), crypto.ElGamal_BASE_G)
/// which builds (Left = base_g, Right = key) — i.e. value 0, r = sk-derived.
/// Empirically (from the differential): zero ciphertext = (base_g, key).
fn elgamal_zero(key: &G1Projective) -> ElGamal {
    // Go ConstructElGamal(acckey, ElGamal_BASE_G): Left = pk, Right = G.
    ElGamal::new(*key, crate::hash_to_point::base_g())
}

// The wire carries a fixed-width digest prefix for each commitment.
fn ring_pointers(st: &Statement) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    let ring = st.c.len();
    if ring == 0 {
        return Err("empty ring".into());
    }
    if st.pointers.is_empty() && st.publickeylist.len() == ring {
        // Locally constructed transactions serialize the keys using the default bpp.
        let width = usize::from(st.bpp());
        let mut pointers = Vec::with_capacity(ring * width);
        for pk in &st.publickeylist {
            let digest = crate::graviton::sum(&crate::curve::encode_compressed(pk));
            pointers.extend_from_slice(&digest[..width]);
        }
        return Ok(std::borrow::Cow::Owned(pointers));
    }
    let width = st.pointers.len() / ring;
    if !(1..=32).contains(&width) || st.pointers.len() != width * ring {
        return Err("invalid ring pointer width".into());
    }
    Ok(std::borrow::Cow::Borrowed(&st.pointers))
}

fn pointer_account(tree: &Tree, pointer: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    tree.get_key_value_from_hash(pointer)
        .filter(|(key, _)| key.len() == 33)
}

/// Resolve every native wire ring at the transaction's referenced snapshot.
/// The caller checks BLID, statement root and proof independently. The bound
/// keys are execution metadata and do not change the transaction bytes or ID.
pub fn bind_native_ring_members(tx: &mut Transaction, reference: &Tree) -> Result<(), String> {
    for payload in tx.payloads.iter_mut().filter(|p| p.scid == [0; 32]) {
        payload.statement.publickeylist = resolve_native_ring(&payload.statement, reference)?;
    }
    Ok(())
}

fn resolve_native_ring(st: &Statement, reference: &Tree) -> Result<Vec<G1Projective>, String> {
    let pointers = ring_pointers(st)?;
    let width = pointers.len() / st.c.len();
    pointers
        .chunks_exact(width)
        .enumerate()
        .map(|(i, pointer)| {
            let (key, _) = pointer_account(reference, pointer).ok_or_else(|| {
                format!("native ring member {i} missing from reference balance tree")
            })?;
            decode_compressed(&key).map_err(|e| format!("invalid native ring member {i}: {e}"))
        })
        .collect()
}

fn signer_payload(tx: &Transaction) -> Option<&AssetPayload> {
    tx.payloads
        .iter()
        .find(|p| p.scid == [0; 32] && p.statement.c.len() == 2)
}

fn signer_index(payload: &AssetPayload) -> Result<usize, String> {
    let proof = payload
        .proof
        .as_ref()
        .filter(|p| p.f.length() > 0)
        .ok_or("native two-member ring has no proof parity")?;
    Ok(usize::from(!parity(proof)))
}

/// Go Extract_signer for a confirmed transaction. A native two-member ring
/// discloses one signer. All other rings give the DVM its unknown identity.
pub fn native_sc_signer(tx: &Transaction, reference: &Tree) -> Result<[u8; 33], String> {
    let Some(p) = signer_payload(tx) else {
        return Ok([0; 33]);
    };
    let keys = resolve_native_ring(&p.statement, reference)?;
    Ok(crate::curve::encode_compressed(&keys[signer_index(p)?]))
}

/// process_transaction — apply a tx's balance changes to the state trees.
/// Returns the fees the tx pays. `changed` holds the SC data trees (keyed by
/// SCID); the main balance tree is passed separately. `simulator` enables
/// the testnet/simulator 100M registration bonus (Go: `!IsMainnet() ||
/// chain.simulator`).
pub fn process_transaction(
    changed: &mut std::collections::HashMap<[u8; 32], Tree>,
    tx: &Transaction,
    balance_tree: &mut Tree,
    height: u64,
    simulator: bool,
) -> u64 {
    process_transaction_checked(changed, tx, balance_tree, height, simulator)
        .expect("invalid transaction balance transition")
}

fn process_transaction_checked(
    changed: &mut std::collections::HashMap<[u8; 32], Tree>,
    tx: &Transaction,
    balance_tree: &mut Tree,
    height: u64,
    simulator: bool,
) -> Result<u64, String> {
    match tx.tx_type {
        TX_REGISTRATION => {
            // register the address with a zero (or mainnet-early) balance
            let key = decode_compressed(&tx.miner_address)
                .map_err(|e| format!("invalid registration address: {e}"))?;
            let mut balance = elgamal_zero(&key);
            if simulator {
                balance = balance.plus(&be32(100000000)); // testnet/simulator bonus
            } else if height < 144000 {
                balance = balance.plus(&be32(200)); // early mainnet bonus
            }
            let nb = crate::balance_serdes::NonceBalance {
                nonce_height: 0,
                balance,
            };
            balance_tree.put(&tx.miner_address, &nb.serialize());
            Ok(0) // registration pays no fees
        }
        TX_BURN | TX_NORMAL | TX_SC => {
            for payload in &tx.payloads {
                let scid_zero = payload.scid.iter().all(|&b| b == 0);
                let proof_parity = payload
                    .proof
                    .as_ref()
                    .filter(|p| p.f.length() > 0)
                    .map(parity);
                if scid_zero
                    && payload.statement.c.len() == 2
                    && tx.tx_type == TX_SC
                    && proof_parity.is_none()
                {
                    return Err("native two-member ring has no proof parity".into());
                }
                let proof_parity = proof_parity.unwrap_or(false);
                if scid_zero {
                    process_payload(balance_tree, None, payload, proof_parity, height)?;
                } else {
                    let tree: &mut Tree = changed
                        .get_mut(&payload.scid)
                        .ok_or("SC tree not in cache")?;
                    process_payload(tree, Some(balance_tree), payload, proof_parity, height)?;
                }
            }
            Ok(tx_fees(tx))
        }
        _ => Err("unknown transaction type".into()),
    }
}

/// Apply one payload's ring changes (Go process_transaction inner loop).
/// `balance_tree` is the optional fallback for SC trees (immutable here).
fn process_payload(
    tree: &mut Tree,
    balance_tree: Option<&Tree>,
    payload: &AssetPayload,
    parity: bool,
    height: u64,
) -> Result<(), String> {
    let st = &payload.statement;
    let pointers = ring_pointers(st)?;
    let width = pointers.len() / st.c.len();
    let binding = !st.publickeylist.is_empty();
    if binding && st.publickeylist.len() != st.c.len() {
        return Err("incomplete native ring binding".into());
    }
    for (i, pointer) in pointers.chunks_exact(width).enumerate() {
        let account = if binding {
            // Identity came from the referenced snapshot. Read its *current* balance.
            let key = crate::curve::encode_compressed(&st.publickeylist[i]);
            if !crate::graviton::sum(&key).starts_with(pointer) {
                return Err(format!(
                    "native ring member {i} conflicts with wire pointer"
                ));
            }
            tree.get(&key).map(|v| (key.to_vec(), v))
        } else {
            pointer_account(tree, pointer)
        };
        let (key_compressed, balance_serialized) = match account {
            Some(kv) => kv,
            None => {
                let fallback = balance_tree
                    .ok_or_else(|| format!("native ring member {i} missing from balance tree"))?;
                let key = if binding {
                    let key = crate::curve::encode_compressed(&st.publickeylist[i]);
                    fallback.get(&key).map(|_| key.to_vec())
                } else {
                    pointer_account(fallback, pointer).map(|(k, _)| k)
                }
                .ok_or_else(|| format!("asset ring member {i} missing from both balance trees"))?;
                let pk = decode_compressed(&key).map_err(|e| format!("invalid ring key: {e}"))?;
                let nb = crate::balance_serdes::NonceBalance {
                    nonce_height: 0,
                    balance: elgamal_zero(&pk),
                };
                (key, nb.serialize())
            }
        };
        let mut nb = crate::balance_serdes::NonceBalance::deserialize(&balance_serialized)
            .map_err(|e| format!("invalid balance for ring member {i}: {e}"))?;
        // homomorphic addition of changes: C[i] (Left), D (Right)
        let echanges = construct_elgamal(&st.c[i], &st.d);
        nb.balance = nb.balance.add(&echanges);
        if (i % 2 == 0) == parity {
            nb.nonce_height = height;
        }
        tree.put(&key_compressed, &nb.serialize());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reward_formula() {
        // mainnet: BaseReward = 41*100000*18/600 = 123000;
        // REWARD_REDUCTION_INTERVAL = 210000*600/18 = 7,000,000.
        // The reference "wipes" the first interval, so at height 0 the shift
        // is (0+7M)/7M = 1 → 123000 >> 1 = 61500.
        assert_eq!(calc_block_reward(0), 61500);
        assert_eq!(calc_block_reward(100), 61500);
        assert_eq!(calc_block_reward(6_999_999), 61500);
        assert_eq!(calc_block_reward(7_000_000), 30750);
        assert_eq!(calc_block_reward(14_000_000), 15375);
    }

    #[test]
    fn contract_uses_signer_detection() {
        use crate::dvm::contract_uses_signer;
        use crate::dvm::parse_smart_contract;
        // SIGNER in body -> true
        let sc = parse_smart_contract(
            "Function F() Uint64\n10 dim x as String\n20 LET x = SIGNER()\n30 RETURN 0\nEnd Function",
        )
        .unwrap();
        assert!(contract_uses_signer(&sc));
        // lowercase signer -> true (case-insensitive dispatch)
        let sc = parse_smart_contract(
            "Function F() Uint64\n10 dim x as String\n20 LET x = signer()\n30 RETURN 0\nEnd Function",
        )
        .unwrap();
        assert!(contract_uses_signer(&sc));
        // no SIGNER -> false
        let sc = parse_smart_contract(
            "Function Init() Uint64\n10 STORE(\"owner\", \"alice\")\n20 RETURN 0\nEnd Function",
        )
        .unwrap();
        assert!(!contract_uses_signer(&sc));
        // REM comment mentioning SIGNER -> false (whole-line comment, Go parity)
        let sc = parse_smart_contract(
            "Function C() Uint64\n10 REM SIGNER is mentioned in a comment\n20 RETURN 0\nEnd Function",
        )
        .unwrap();
        assert!(!contract_uses_signer(&sc));
    }

    fn hf4_test_tx(tx_type: u64, name: &str, value: ArgValue) -> Transaction {
        Transaction {
            version: 1,
            source_network: 0,
            dest_network: 0,
            tx_type,
            value: 0,
            miner_address: [0u8; 33],
            c: [0u8; 32],
            s: [0u8; 32],
            height: 0,
            blid: [0u8; 32],
            scdata: crate::rpc_args::Arguments(vec![crate::rpc_args::Argument {
                name: name.to_string(),
                data_type: crate::rpc_args::DATA_HASH,
                value,
            }]),
            payloads: Vec::new(),
        }
    }

    #[test]
    fn hf4_reserved_claim_endpoint_matches_reference_shape() {
        let mut reserved = [0u8; 32];
        reserved[31] = 3;
        let lower_hex = hex::encode(reserved);
        let upper_hex = lower_hex.to_uppercase();
        let raw_bytes_as_string = String::from_utf8(reserved.to_vec()).unwrap();

        // The Go reference checks the SCID argument's value representation,
        // not its DataType or the SC entrypoint. Keep that broad match here.
        for value in [
            ArgValue::Hash(reserved),
            ArgValue::Str(lower_hex),
            ArgValue::Str(upper_hex),
            ArgValue::Str(raw_bytes_as_string),
        ] {
            let tx = hf4_test_tx(TX_SC, SC_ID, value);
            assert_eq!(
                validate_hf4_claim_call(&tx, 0, Some(0)),
                Err("HF4 claim settlement is not implemented")
            );
        }

        let wrong_name = hf4_test_tx(TX_SC, "target", ArgValue::Hash(reserved));
        assert_eq!(validate_hf4_claim_call(&wrong_name, 0, Some(0)), Ok(()));

        let ordinary_scid = hf4_test_tx(TX_SC, SC_ID, ArgValue::Hash([0u8; 32]));
        assert_eq!(validate_hf4_claim_call(&ordinary_scid, 0, Some(0)), Ok(()));

        let non_sc_tx = hf4_test_tx(TX_NORMAL, SC_ID, ArgValue::Hash(reserved));
        assert_eq!(validate_hf4_claim_call(&non_sc_tx, 0, Some(0)), Ok(()));
    }

    #[test]
    fn active_hf4_claim_guard_does_not_capture_visible_migration_funnel() {
        // The pre-existing visible Migrate funnel is SCID 00..02; HF4 Claim is
        // SCID 00..03. Keep every reference representation accepted so this
        // guard cannot silently broaden from the claim endpoint to both IDs.
        let mut migration_scid = [0u8; 32];
        migration_scid[31] = 2;
        let lower_hex = hex::encode(migration_scid);
        let raw_bytes_as_string = String::from_utf8(migration_scid.to_vec()).unwrap();

        for value in [
            ArgValue::Hash(migration_scid),
            ArgValue::Str(lower_hex.clone()),
            ArgValue::Str(lower_hex.to_uppercase()),
            ArgValue::Str(raw_bytes_as_string),
        ] {
            let tx = hf4_test_tx(TX_SC, SC_ID, value);
            assert_eq!(validate_hf4_claim_call(&tx, 0, Some(0)), Ok(()));
        }
    }

    #[test]
    fn hf4_reserved_claim_endpoint_respects_activation() {
        let mut reserved = [0u8; 32];
        reserved[31] = 3;
        let tx = hf4_test_tx(TX_SC, SC_ID, ArgValue::Hash(reserved));

        // Mainnet remains unscheduled; testnet development activates at genesis.
        assert_eq!(validate_hf4_claim_call(&tx, u64::MAX, None), Ok(()));
        assert_eq!(validate_hf4_claim_call(&tx, 0, Some(5)), Ok(()));
        assert_eq!(
            validate_hf4_claim_call(&tx, 5, Some(5)),
            Err("HF4 claim settlement is not implemented")
        );
        assert_eq!(
            validate_hf4_claim_call(&tx, 6, Some(5)),
            Err("HF4 claim settlement is not implemented")
        );
    }

    #[test]
    fn active_hf4_claim_rejection_leaves_block_state_unchanged() {
        let mut reserved = [0u8; 32];
        reserved[31] = 3;
        let claim = hf4_test_tx(TX_SC, SC_ID, ArgValue::Hash(reserved));

        let miner_address = crate::curve::encode_compressed(&crate::hash_to_point::base_g());
        let mut miner_tx = claim.clone();
        miner_tx.tx_type = TX_NORMAL;
        miner_tx.miner_address = miner_address;
        miner_tx.value = 1;
        let block = crate::block::Block {
            major_version: 0,
            minor_version: 0,
            timestamp: 0,
            height: 1,
            miner_tx,
            proof: [0; 32],
            tips: Vec::new(),
            mini_blocks: Vec::new(),
            tx_hashes: Vec::new(),
        };

        let mut balance = Tree::new("balance");
        balance.put(b"existing-balance", b"must stay byte-identical");
        let mut sc_meta = Tree::new("sc-meta");
        sc_meta.put(b"existing-metadata", b"also unchanged");
        let balance_root = balance.hash();
        let sc_meta_root = sc_meta.hash();

        let result = add_complete_block(
            &mut balance,
            &mut sc_meta,
            &block,
            &[claim],
            1,
            false,
            None,
            Some(0),
            &std::collections::HashMap::new(),
        );

        assert_eq!(
            result.unwrap_err(),
            "HF4 claim settlement is not implemented"
        );
        assert_eq!(balance.hash(), balance_root);
        assert_eq!(sc_meta.hash(), sc_meta_root);
        assert!(balance.get(&miner_address).is_none());
    }
}

/// process_transaction_sc — SC install/call dispatch (Go
/// blockchain.process_transaction_sc). Handles SC_INSTALL (parse + install +
/// Initialize) and SC_CALL (run entrypoint); commits SC data tree + external
/// transfers on success, or reverts the incoming value on error.
#[allow(clippy::too_many_arguments)]
pub fn process_transaction_sc(
    cache: &mut std::collections::HashMap<[u8; 32], crate::graviton::Tree>,
    ss: &mut crate::sc::Snapshot,
    balance_tree: &mut crate::graviton::Tree,
    sc_meta: &mut crate::graviton::Tree,
    bl_height: u64,
    bl_topoheight: u64,
    bl_timestamp: u64,
    blid: &[u8; 32],
    tx: &Transaction,
    k0_floor_height: Option<u64>,
) -> Result<u64, String> {
    apply_transaction_sc(
        cache,
        ss,
        balance_tree,
        sc_meta,
        bl_height,
        bl_topoheight,
        bl_timestamp,
        blid,
        tx,
        k0_floor_height,
    )
    .map_err(|failure| match failure {
        ScFailure::Contract(reason) | ScFailure::Block(reason) => reason,
    })
}

enum ScFailure {
    Contract(String),
    Block(String),
}

impl From<String> for ScFailure {
    fn from(reason: String) -> Self {
        Self::Contract(reason)
    }
}

impl From<&str> for ScFailure {
    fn from(reason: &str) -> Self {
        Self::Contract(reason.to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_transaction_sc(
    cache: &mut std::collections::HashMap<[u8; 32], crate::graviton::Tree>,
    ss: &mut crate::sc::Snapshot,
    balance_tree: &mut crate::graviton::Tree,
    sc_meta: &mut crate::graviton::Tree,
    bl_height: u64,
    bl_topoheight: u64,
    bl_timestamp: u64,
    blid: &[u8; 32],
    tx: &Transaction,
    k0_floor_height: Option<u64>,
) -> Result<u64, ScFailure> {
    if tx.scdata.is_empty() {
        return Ok(tx_fees(tx));
    }
    let fees = tx_fees(tx);
    // SCACTION must be present
    let action = match tx.scdata.get_uint64("SC_ACTION") {
        Some(a) => a,
        None => return Ok(fees),
    };
    if std::env::var("SC_DEBUG").is_ok() {
        let ks: Vec<String> = tx.scdata.iter().map(|a| a.name.clone()).collect();
        eprintln!("SC tx action={} scdata keys={:?}", action, ks);
    }
    // txid/scid = keccak(core statement). The statement's bpp comes from the
    // WIRE (wallet txs use 2, mainnet 3) — must match Go's GetHash exactly
    // or the SCID (and thus the SC_META key + the state root) diverges.
    let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(3);
    let txid = tx.get_hash(bpp);
    let scid;
    let scdata_bytes = tx.scdata.marshal_binary()?;
    let incoming_value: std::collections::HashMap<[u8; 32], u64> =
        tx.payloads.iter().map(|p| (p.scid, p.burn_value)).collect();
    let signer = match signer_payload(tx) {
        Some(p) if p.statement.publickeylist.len() == 2 => {
            // Block replay has checked the complete binding during the balance transition.
            let i = signer_index(p)?;
            let key = crate::curve::encode_compressed(&p.statement.publickeylist[i]);
            let pointers = ring_pointers(&p.statement)?;
            let width = pointers.len() / 2;
            if !crate::graviton::sum(&key).starts_with(&pointers[i * width..(i + 1) * width])
                || balance_tree.get(&key).is_none()
            {
                return Err("native signer binding conflicts with balance tree".into());
            }
            key
        }
        _ => native_sc_signer(tx, balance_tree)?,
    };

    use crate::sc::{
        execute_sc_function, process_external, read_sc, sanity_check_external_transfers,
        sc_code_key, sc_meta_key, wrapped_tree, TreeWrapper,
    };

    // NOTE: Go wraps the CALLER's sc_tree directly (transaction_execute.go:
    // w_sc_tree := &Tree_Wrapper{Tree: sc_tree, ...}) so meta writes land in
    // the tree the caller hashes. We clone for the wrapper (owning the
    // mutable entry buffer) and flush back into the caller's sc_meta after
    // process_external, so the caller's tree reflects the SC meta (incl. the
    // K0 B2 NoSigner bit) exactly like Go's.
    let mut w_sc_tree = TreeWrapper::new(sc_meta.clone());
    let mut w_sc_data_tree;
    let entrypoint;
    let mut meta_type: u8 = 0;

    let execution = match action {
        1 => {
            // SC_INSTALL (Go rpc.SC_INSTALL = 1; SC_CALL = 0)
            scid = txid;
            let code = match tx.scdata.get_string("SC_CODE") {
                Some(c) => c,
                None => return Err("no code provided".into()),
            };
            if std::env::var("SC_DEBUG").is_ok() {
                eprintln!(
                    "SC code len={} head={:?}",
                    code.len(),
                    &code[..code.len().min(80)]
                );
            }
            if code.is_empty() {
                return Err("no code provided".into());
            }
            let sc =
                crate::dvm::parse_smart_contract(&code).map_err(|e| format!("parse error: {e}"))?;
            if std::env::var("SC_DEBUG").is_ok() {
                let ks: Vec<&String> = sc.functions.keys().collect();
                eprintln!("SC parsed functions: {:?}", ks);
            }
            if sc.functions.contains_key("InitializePrivate") {
                meta_type = 1;
            }
            // K0 Fix B2 (Go mirror): from the fork height onward, a contract
            // that never calls SIGNER() gets the NoSigner bit (0x80) in the
            // meta Type byte — ringsize-2 SC_TX to it is then rejected at
            // consensus. Must match Go byte-for-byte or the SC_META tree
            // (chain state root) diverges. Pre-fork: bit never set.
            if let Some(floor) = k0_floor_height {
                if bl_height >= floor && !crate::dvm::contract_uses_signer(&sc) {
                    meta_type |= 0x80;
                }
            }
            w_sc_data_tree = wrapped_tree(cache, ss, &scid);
            // install: write code + meta into the wrapped trees
            let code_var = crate::dvm::Variable::new_string("", &code);
            w_sc_data_tree.put(&sc_code_key(), &code_var.marshal_binary());
            // the SC's zero-asset balance entry (Go LoadSCAssetValue creates
            // it at the zero-hash asset key: 8 bytes of zero)
            let zerokey = [0u8; 32];
            if w_sc_data_tree.get(&zerokey).is_none() {
                w_sc_data_tree.put(&zerokey, &[0u8; 8]);
            }
            // meta: type byte + zeros (Go SC_META_DATA{MarshalBinary})
            let mut meta_bytes = vec![meta_type];
            meta_bytes.extend_from_slice(&[0u8; 32]); // datahash zero (pre-HF2)
            w_sc_tree.put(&sc_meta_key(&scid), &meta_bytes);
            // entrypoint: PRIVATE bit (0x01) is tested BITWISE like Go's
            // meta.IsPrivate() — the K0 NoSigner bit (0x80) may also be set,
            // making meta_type 0x81. `== 1` would wrongly select Initialize.
            entrypoint = if meta_type & 0x01 == 0x01 {
                "InitializePrivate"
            } else {
                "Initialize"
            }
            .to_string();
            let (balance, sc_parsed) = read_sc(&mut w_sc_data_tree, &scid);
            let sc_parsed = sc_parsed.ok_or("SC not found")?;
            execute_sc_function(
                &mut w_sc_tree,
                &mut w_sc_data_tree,
                &scid,
                bl_height,
                bl_topoheight,
                bl_timestamp,
                blid,
                &txid,
                &sc_parsed,
                &entrypoint,
                balance,
                &signer,
                &incoming_value,
                &scdata_bytes,
                fees,
            )?;
            Ok(())
        }
        0 => {
            // A missing call argument reaches native ErrorRevert before it loads
            // the target. An unknown installed target below returns directly.
            let (Some(target), Some(entry)) = (
                tx.scdata.get_hash("SC_ID"),
                tx.scdata.get_string("entrypoint"),
            ) else {
                return Err(discard_call(
                    "missing SCID or entrypoint".into(),
                    cache,
                    ss,
                    balance_tree,
                    &signer,
                    &txid,
                    &incoming_value,
                    is_seamless_migration_call(tx),
                ));
            };
            scid = target;
            entrypoint = entry;
            // must be installed
            if w_sc_tree.get(&sc_meta_key(&scid)).is_none() {
                return Err("scid not installed".into());
            }
            w_sc_data_tree = wrapped_tree(cache, ss, &scid);
            let (balance, sc_parsed) = read_sc(&mut w_sc_data_tree, &scid);
            sc_parsed
                .ok_or_else(|| "SC not found".to_owned())
                .and_then(|sc| {
                    execute_sc_function(
                        &mut w_sc_tree,
                        &mut w_sc_data_tree,
                        &scid,
                        bl_height,
                        bl_topoheight,
                        bl_timestamp,
                        blid,
                        &txid,
                        &sc,
                        &entrypoint,
                        balance,
                        &signer,
                        &incoming_value,
                        &scdata_bytes,
                        fees,
                    )
                    .map(|_| ())
                })
        }
        _ => return Err("unknown action".into()),
    };

    let execution = execution
        .and_then(|()| sanity_check_external_transfers(&mut w_sc_data_tree, balance_tree, &scid));
    if let Err(reason) = execution {
        return Err(discard_call(
            reason,
            cache,
            ss,
            balance_tree,
            &signer,
            &scid,
            &incoming_value,
            is_seamless_migration_call(tx),
        ));
    }
    // process_external consumes the transfers. Keep the issued-asset IDs so
    // their updated recipient balances are included in the block's metadata.
    let sent_assets: std::collections::HashSet<_> = w_sc_data_tree
        .transfers
        .iter()
        .map(|transfer| transfer.asset)
        .filter(|id| *id != [0; 32] && *id != scid)
        .collect();
    process_external(
        cache,
        ss,
        balance_tree,
        &scid,
        &mut w_sc_data_tree,
        &mut w_sc_tree,
    );
    // flush the cloned meta tree's SC-meta entry back into the caller's
    // sc_meta so the caller's tree reflects the SC meta (incl. the K0 B2
    // NoSigner bit), matching Go where the wrapper wraps the caller's tree
    // directly.
    let meta_key = sc_meta_key(&scid);
    let meta = w_sc_tree
        .get(&meta_key)
        .ok_or_else(|| ScFailure::Block("executed contract has no metadata".to_owned()))?;
    sc_meta.put(&meta_key, &meta);
    commit_asset_root(cache, sc_meta, &scid).map_err(ScFailure::Block)?;
    for asset in sent_assets {
        commit_asset_root(cache, sc_meta, &asset).map_err(ScFailure::Block)?;
    }
    Ok(fees)
}

const SEAMLESS_MIGRATION: [u8; 32] = {
    let mut id = [0; 32];
    id[31] = 2;
    id
};

fn is_seamless_migration_call(tx: &Transaction) -> bool {
    tx.scdata.get_uint64("SC_ACTION") == Some(0)
        && tx.scdata.iter().any(|arg| {
            arg.name == SC_ID
                && match &arg.value {
                    ArgValue::Hash(id) => *id == SEAMLESS_MIGRATION,
                    ArgValue::Str(id) => {
                        id.as_bytes() == SEAMLESS_MIGRATION
                            || id.eq_ignore_ascii_case(&hex::encode(SEAMLESS_MIGRATION))
                    }
                    _ => false,
                }
        })
}

fn discard_call(
    reason: String,
    cache: &mut std::collections::HashMap<[u8; 32], Tree>,
    ss: &crate::sc::Snapshot,
    balance: &mut Tree,
    signer: &[u8; 33],
    scid: &[u8; 32],
    incoming: &std::collections::HashMap<[u8; 32], u64>,
    migration_call: bool,
) -> ScFailure {
    if migration_call {
        return ScFailure::Block(reason);
    }
    match crate::sc::error_revert(cache, ss, balance, signer, scid, incoming) {
        Ok(()) => ScFailure::Contract(reason),
        Err(err) => ScFailure::Block(format!(
            "cannot return discarded call's attached funds: {err}"
        )),
    }
}

fn commit_asset_root(
    trees: &std::collections::HashMap<[u8; 32], Tree>,
    meta_tree: &mut Tree,
    id: &[u8; 32],
) -> Result<(), String> {
    let data = trees.get(id).ok_or("missing changed asset tree")?;
    let mut meta = meta_tree
        .get(id)
        .ok_or("changed asset tree has no contract metadata")?;
    if meta.len() != 33 {
        return Err("invalid contract metadata".into());
    }
    meta[1..].copy_from_slice(&data.hash());
    meta_tree.put(id, &meta);
    Ok(())
}

/// Add_Complete_Block — apply a full block (its txs + the miner tx) to the
/// persistent balance + SC_META trees. Returns (fees, balance_root,
/// sc_meta_root, per-SCID SC data trees). Mirrors blockchain.go
/// Add_Complete_Block's execute phase (the commit/snapshot part is the
/// caller's store).
pub fn add_complete_block(
    balance_tree: &mut Tree,
    sc_meta: &mut Tree,
    bl: &crate::block::Block,
    txs: &[Transaction],
    height: u64,
    genesis: bool,
    k0_floor: Option<u64>,
    hf4_activation_height: Option<u64>,
    // accumulated SC data trees from prior blocks — the snapshot source so
    // SC calls can see contracts installed in earlier blocks
    prior_sc_data: &std::collections::HashMap<[u8; 32], Tree>,
) -> Result<
    (
        u64,
        [u8; 32],
        [u8; 32],
        std::collections::HashMap<[u8; 32], Tree>,
    ),
    String,
> {
    // Reject unsupported HF4 claim calls before even the miner-registration
    // convenience write below. The caller must not retain any partial state
    // from a block whose claim endpoint cannot be settled.
    for tx in txs {
        validate_hf4_claim_call(tx, height, hf4_activation_height)?;
    }

    // ensure the miner is registered (zero balance) so the reward add works
    if !genesis
        && balance_tree
            .get(&bl.miner_tx.miner_address.to_vec())
            .is_none()
    {
        if let Ok(pk) = decode_compressed(&bl.miner_tx.miner_address) {
            let zb = ElGamal::new(pk, crate::hash_to_point::base_g());
            let nb = crate::balance_serdes::NonceBalance {
                nonce_height: 0,
                balance: zb,
            };
            balance_tree.put(&bl.miner_tx.miner_address, &nb.serialize());
        }
    }
    let mut fees = 0u64;
    let mut sc_data: std::collections::HashMap<[u8; 32], Tree> = prior_sc_data.clone();
    // sc_data holds the prior block and all preceding transactions in this
    // block. Its keys are raw SCIDs, including non-UTF-8 bytes. An uncached
    // SCID starts with an empty tree.
    let mut ss = crate::sc::Snapshot {
        trees: std::collections::HashMap::new(),
    };
    for tx in txs {
        fees += process_transaction_checked(&mut sc_data, tx, balance_tree, height, true)?;
        if tx.tx_type == TX_SC {
            let blid = bl.get_hash();
            match apply_transaction_sc(
                &mut sc_data,
                &mut ss,
                balance_tree,
                sc_meta,
                height,
                height,
                bl.timestamp / 1000,
                &blid,
                tx,
                k0_floor,
            ) {
                Ok(_) => {}
                Err(ScFailure::Contract(reason)) if is_seamless_migration_call(tx) => {
                    return Err(reason)
                }
                Err(ScFailure::Contract(reason)) => eprintln!("SC apply error: {reason}"),
                Err(ScFailure::Block(reason)) => return Err(reason),
            }
        }
    }
    // Token transfers can change more trees than the invoked contract. Go commits
    // each touched SC data root to SC_META after all transactions in the block.
    let assets: std::collections::HashSet<_> = txs
        .iter()
        .flat_map(|tx| &tx.payloads)
        .map(|p| p.scid)
        .filter(|id| *id != [0; 32])
        .collect();
    for id in assets {
        commit_asset_root(&sc_data, sc_meta, &id)?;
    }
    process_miner_transaction(
        &bl.miner_tx.miner_address,
        bl.miner_tx.value,
        &bl.mini_blocks,
        genesis,
        balance_tree,
        fees,
        height,
    );
    Ok((fees, balance_tree.hash(), sc_meta.hash(), sc_data))
}
