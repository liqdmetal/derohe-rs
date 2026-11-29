// SPDX-License-Identifier: BSD-3-Clause
//
//! SC execution plumbing — mirrors derohe `dvm/sc.go` + `dvm/simulator.go`.
//!
//! Wraps graviton trees so SC writes can be discarded on error, runs the DVM
//! entrypoint, then commits data/transfers or reverts.

use crate::curve::decode_compressed;
use crate::dvm::{self, run_smart_contract_internal, SmartContract, Variable};
use crate::elgamal::ElGamal;
use crate::graviton::{tree_keys, Tree};
use crate::hash_to_point::base_g;

/// Tree_Wrapper (sc.go): pending writes + external transfers over a tree.
pub struct TreeWrapper {
    pub tree: Tree,
    pub entries: std::collections::HashMap<Vec<u8>, Vec<u8>>,
    pub transfers: Vec<TransferExternal>,
}

#[derive(Clone, Debug)]
pub struct TransferExternal {
    pub asset: [u8; 32],
    pub address: [u8; 33],
    pub amount: u64,
}

impl TreeWrapper {
    pub fn new(tree: Tree) -> Self {
        Self {
            tree,
            entries: std::collections::HashMap::new(),
            transfers: Vec::new(),
        }
    }
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if let Some(v) = self.entries.get(key) {
            return Some(v.clone());
        }
        self.tree.get(key)
    }
    pub fn put(&mut self, key: &[u8], value: &[u8]) {
        self.entries.insert(key.to_vec(), value.to_vec());
    }
    pub fn delete(&mut self, key: &[u8]) {
        self.entries.insert(key.to_vec(), Vec::new());
    }
}

/// SC_Meta_Key / SC_Code_Key (sc.go).
pub fn sc_meta_key(scid: &[u8; 32]) -> Vec<u8> {
    scid.to_vec()
}
pub fn sc_code_key() -> Vec<u8> {
    // Variable{Type: String, ValueString: "C"}.MarshalBinaryPanic()
    let v = Variable::new_string("", "C");
    v.marshal_binary()
}

/// LoadSCAssetValue: the SC's balance for an asset (8-byte BE u64 at asset key).
pub fn load_sc_asset_value(data: &TreeWrapper, _scid: &[u8; 32], asset: &[u8; 32]) -> u64 {
    let key = asset.to_vec();
    match data.get(&key) {
        Some(v) if v.len() == 8 => u64::from_be_bytes(v.try_into().unwrap()),
        _ => 0,
    }
}

/// StoreSCValue excludes the issuer's own asset key from persistent custody.
pub fn store_sc_value(data: &mut TreeWrapper, scid: &[u8; 32], key: &[u8], value: &[u8]) {
    if key != scid {
        data.put(key, value);
    }
}

/// Wrapped_tree (sc.go): grab the SC data tree (from cache or snapshot),
/// wrapping it so writes are discardable.
pub fn wrapped_tree(
    cache: &mut std::collections::HashMap<[u8; 32], Tree>,
    ss: &Snapshot,
    id: &[u8; 32],
) -> TreeWrapper {
    let tree = if let Some(t) = cache.get(id) {
        t.clone()
    } else {
        ss.get_tree(&String::from_utf8_lossy(id).to_string())
    };
    cache.insert(*id, tree.clone());
    TreeWrapper::new(tree)
}

/// Minimal snapshot: a set of named trees (the oracle provides them).
pub struct Snapshot {
    pub trees: std::collections::HashMap<String, Tree>,
}
impl Snapshot {
    pub fn get_tree(&self, name: &str) -> Tree {
        self.trees
            .get(name)
            .cloned()
            .unwrap_or_else(|| Tree::new(name))
    }
}

/// Execute_sc_function (sc.go): run the entrypoint with the DVM, commit the
/// SC data tree writes + external transfers on success, else return err.
#[allow(clippy::too_many_arguments)]
pub fn execute_sc_function(
    w_sc_tree: &mut TreeWrapper,
    data_tree: &mut TreeWrapper,
    scid: &[u8; 32],
    bl_height: u64,
    bl_topoheight: u64,
    bl_timestamp: u64,
    blid: &[u8; 32],
    txid: &[u8; 32],
    sc_parsed: &SmartContract,
    entrypoint: &str,
    balance_at_start: u64,
    signer: &[u8; 33],
    incoming_value: &std::collections::HashMap<[u8; 32], u64>,
    scdata_bytes: &[u8],
    gasstorage_incoming: u64,
) -> Result<(u64, u64), String> {
    // incoming asset credits
    for (asset, value) in incoming_value {
        let stored = load_sc_asset_value(data_tree, scid, asset);
        let newv = stored.wrapping_add(*value);
        store_sc_value(data_tree, scid, asset, &newv.to_be_bytes());
    }

    // build params from the function's declared Params + the tx SCDATA
    // (the reference: for each function param, look it up in SCDATA by
    // name+type; "value" = the incoming asset value)
    let scdata = crate::rpc_args::Arguments::unmarshal_binary(scdata_bytes).unwrap_or_default();
    let params: std::collections::HashMap<String, String> = {
        let mut p = std::collections::HashMap::new();
        if let Some(f) = sc_parsed.functions.get(entrypoint) {
            for fp in &f.params {
                let zerohash = [0u8; 32];
                match (&fp.vtype, fp.name.as_str()) {
                    (crate::dvm::Vtype::Uint64, "value") => {
                        p.insert(
                            fp.name.clone(),
                            format!("{}", incoming_value.get(&zerohash).copied().unwrap_or(0)),
                        );
                    }
                    (crate::dvm::Vtype::Uint64, _) => {
                        if let Some(v) = scdata.get_uint64(&fp.name) {
                            p.insert(fp.name.clone(), format!("{v}"));
                        } else {
                            return Err(format!("entrypoint '{entrypoint}' parameter '{}' missing or not yet supported", fp.name));
                        }
                    }
                    (crate::dvm::Vtype::String, _) => {
                        if let Some(v) = scdata.get_string(&fp.name) {
                            p.insert(fp.name.clone(), v);
                        } else {
                            return Err(format!("entrypoint '{entrypoint}' parameter '{}' missing or not yet supported", fp.name));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "entrypoint '{entrypoint}' parameter type not yet supported"
                        ))
                    }
                }
            }
        }
        p
    };

    let mut state = dvm::SharedState::new(
        scid,
        blid,
        txid,
        signer,
        bl_height,
        bl_topoheight,
        bl_timestamp,
    );
    // Native fees cap storage work, including the serialized call arguments.
    // A zero budget still reports storage use but does not impose a limit.
    state.gas_store_limit = gasstorage_incoming.min(20_000) as i64;
    state.gas_store_check = gasstorage_incoming != 0;
    state.charge_storage_gas(scdata_bytes.len() as i64)?;
    // Wire incoming assets into the DVM state so DEROVALUE()/ASSETVALUE()
    // read them (Go sc.go:245-250 does state.Assets[asset] += value). Without
    // this, DEROVALUE() always returns 0 even when value is sent to the SC.
    for (asset, value) in incoming_value {
        *state.assets.entry(*asset).or_insert(0) += value;
    }
    // Pre-seed the store's raw_keys with the committed SC data tree so that
    // LOAD inside this call sees state STOREd by EARLIER calls (e.g.
    // AcceptSwap reads CreateSwap's maker/state/timeout). New STOREs in this
    // call overwrite the seeded entries; the flush below re-writes all of them
    // back to the tree, which is idempotent. Mirrors Go's diskloader.
    seed_store_from_tree(&mut state.store, data_tree);
    if std::env::var("SC_DEBUG").is_ok() {
        eprintln!("execute_sc_function: entrypoint={entrypoint} params={params:?}");
    }
    let result = run_smart_contract_internal(sc_parsed, entrypoint, &mut state, &params)?;

    // confirm: result must be Uint64 0
    if result.vtype != dvm::Vtype::Uint64 || result.value_uint64 != 0 {
        return Err("Discarded knowingly".into());
    }

    // flush the DVM's STORE writes (TXStorage.raw_keys) into the data tree.
    // Go: the interpreter's StoreSCValue writes go through the same wrapper,
    // so every STORE lands in the SC data tree (key = DataKey marshal with
    // the trailing type byte, value = Variable marshal).
    for (k, v) in state.store.raw_keys.iter() {
        let kb = k.as_slice();
        if kb == scid {
            continue;
        }
        if v.is_empty() {
            data_tree.tree.delete(kb);
        } else {
            data_tree.tree.put(kb, v);
        }
    }

    // commit the wrapped data tree entries
    for (k, v) in data_tree.entries.iter() {
        if v.is_empty() {
            data_tree.tree.delete(k);
        } else {
            data_tree.tree.put(k, v);
        }
    }
    data_tree.entries.clear();

    // flush the DVM's accumulated external transfers (SEND_*) into the wrapper
    // so sanity_check_external_transfers / process_external_transfers see them.
    // Go sc.go:323: on success copy Transfers[scid].TransferE into the data tree
    // (only this SC's own transfers, keyed by the executing SCID).
    if let Some(transfers) = state.store.transfers.get(scid) {
        data_tree.transfers.extend(transfers.iter().cloned());
    }

    let _ = (w_sc_tree, balance_at_start);
    Ok((0, state.gas_store_used as u64))
}

/// Seed a fresh TXStorage's raw_keys with the committed SC data tree so LOAD
/// sees state STOREd by earlier calls. Key = DataKey marshal (same bytes the
/// flush writes to the tree and STORE uses for raw_keys); value = Variable
/// marshal. Mirrors Go's diskloader.
pub fn seed_store_from_tree(store: &mut dvm::TXStorage, data_tree: &TreeWrapper) {
    // pending writes in the wrapper take precedence over the committed tree
    for (k, v) in &data_tree.entries {
        if !v.is_empty() {
            store.raw_keys.insert(k.clone(), v.clone());
        }
    }
    for k in tree_keys(&data_tree.tree) {
        if let Some(v) = data_tree.tree.get(&k) {
            if !v.is_empty() {
                store.raw_keys.insert(k, v);
            }
        }
    }
}

/// ReadSC (sc.go): the SC's DERO balance + parsed code.
pub fn read_sc(data_tree: &mut TreeWrapper, scid: &[u8; 32]) -> (u64, Option<SmartContract>) {
    let zerohash = [0u8; 32];
    let balance = load_sc_asset_value(data_tree, scid, &zerohash);
    let code_key = sc_code_key();
    let sc = match data_tree.get(&code_key) {
        Some(bytes) => {
            // Variable{String}.UnmarshalBinary -> the code
            match Variable::unmarshal_binary(&bytes) {
                Ok(var) if var.vtype == dvm::Vtype::String => {
                    dvm::parse_smart_contract(&var.value_string).ok()
                }
                _ => None,
            }
        }
        None => None,
    };
    (balance, sc)
}

/// SanityCheckExternalTransfers (simulator.go): total per-asset transfers
/// must not exceed the SC's stored balance (except its own token).
pub fn sanity_check_external_transfers(
    w_sc_data_tree: &mut TreeWrapper,
    balance_tree: &Tree,
    scid: &[u8; 32],
) -> Result<(), String> {
    let mut total_per_asset: std::collections::HashMap<[u8; 32], u64> =
        std::collections::HashMap::new();
    for transfer in &w_sc_data_tree.transfers {
        if transfer.amount == 0 {
            continue;
        }
        if transfer.asset != *scid {
            let cur = total_per_asset.get(&transfer.asset).copied().unwrap_or(0);
            if cur.wrapping_add(transfer.amount) <= cur {
                return Err("Balance calculation overflow".into());
            }
            total_per_asset.insert(transfer.asset, cur + transfer.amount);
        }
    }
    for (asset, value) in total_per_asset {
        let stored = load_sc_asset_value(w_sc_data_tree, scid, &asset);
        if asset != *scid && stored.wrapping_sub(value) > stored {
            return Err("Balance calculation underflow".into());
        }
        store_sc_value(
            w_sc_data_tree,
            scid,
            &asset,
            &(stored - value).to_be_bytes(),
        );
    }
    // all destinations must be registered
    for transfer in &w_sc_data_tree.transfers {
        if balance_tree.get(&transfer.address.to_vec()).is_none() {
            return Err("account is unregistered".into());
        }
    }
    Ok(())
}

/// ErrorRevert (simulator.go): on SC error, give the incoming value back to
/// the signer (per asset, from the right tree).
pub fn error_revert(
    cache: &mut std::collections::HashMap<[u8; 32], Tree>,
    ss: &Snapshot,
    balance_tree: &mut Tree,
    signer: &[u8; 33],
    scid: &[u8; 32],
    incoming_values: &std::collections::HashMap<[u8; 32], u64>,
) -> Result<(), String> {
    // process_transaction has already applied the wire deltas and fee.
    // Validate every refund account before crediting any of them. A missing
    // signer or leaf is a block transition error in the reference.
    let mut credits = Vec::with_capacity(incoming_values.len());
    for (asset, amount) in incoming_values {
        let prior = if *asset == [0; 32] {
            &*balance_tree
        } else {
            cache
                .get(asset)
                .or_else(|| {
                    // The called contract's own tree must already be present.
                    if asset == scid {
                        return None;
                    }
                    let name = std::str::from_utf8(asset).ok()?;
                    ss.trees.get(name)
                })
                .ok_or("missing refund asset tree")?
        };
        let raw = prior
            .get(signer)
            .ok_or("refund signer has no balance in the asset tree")?;
        let mut account = crate::balance_serdes::NonceBalance::deserialize(&raw)?;
        account.balance = account.balance.plus(&crate::chain::be32(*amount));
        credits.push((*asset, account.serialize()));
    }
    for (asset, data) in credits {
        let tree = if asset == [0; 32] {
            &mut *balance_tree
        } else {
            match cache.entry(asset) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let name =
                        std::str::from_utf8(&asset).map_err(|_| "invalid refund tree name")?;
                    e.insert(
                        ss.trees
                            .get(name)
                            .ok_or("missing refund asset tree")?
                            .clone(),
                    )
                }
            }
        };
        tree.put(signer, &data);
    }
    Ok(())
}

/// ProcessExternal (simulator.go): commit the SC data tree writes + meta,
/// then execute each external transfer (add the amount to the recipient's
/// balance in the right tree).
pub fn process_external(
    cache: &mut std::collections::HashMap<[u8; 32], Tree>,
    ss: &Snapshot,
    balance_tree: &mut Tree,
    scid: &[u8; 32],
    w_sc_data_tree: &mut TreeWrapper,
    w_sc_tree: &mut TreeWrapper,
) {
    for (k, v) in w_sc_data_tree.entries.iter() {
        if v.is_empty() {
            w_sc_data_tree.tree.delete(k);
        } else {
            w_sc_data_tree.tree.put(k, v);
        }
    }
    w_sc_data_tree.entries.clear();
    // Transfers of the contract's own asset credit recipients in this tree.
    // Publish the committed debits before applying those recipient credits.
    cache.insert(*scid, w_sc_data_tree.tree.clone());
    for (k, v) in w_sc_tree.entries.iter() {
        w_sc_tree.tree.put(k, v);
    }
    w_sc_tree.entries.clear();

    let zeroscid = [0u8; 32];
    // first verify all destinations are registered (immutable pass)
    for transfer in w_sc_data_tree.transfers.iter() {
        if transfer.amount == 0 {
            continue;
        }
        if balance_tree.get(&transfer.address.to_vec()).is_none() {
            panic!("sending to non registered account");
        }
    }
    for transfer in w_sc_data_tree.transfers.iter() {
        if transfer.amount == 0 {
            continue;
        }
        let curbtree: &mut Tree = if transfer.asset == zeroscid {
            balance_tree
        } else if transfer.asset == *scid {
            cache.get_mut(scid).expect("sc tree in cache")
        } else {
            cache.entry(transfer.asset).or_insert_with(|| {
                ss.get_tree(&String::from_utf8_lossy(&transfer.asset).to_string())
            })
        };
        let addr_bytes = transfer.address.to_vec();
        let balance_serialized = match curbtree.get(&addr_bytes) {
            Some(b) => b,
            None => {
                // init zero balance from the address key
                let pk = decode_compressed(&addr_bytes).expect("bad key");
                let nb = crate::balance_serdes::NonceBalance {
                    nonce_height: 0,
                    balance: ElGamal::new(pk, base_g()),
                };
                nb.serialize()
            }
        };
        let mut nb = crate::balance_serdes::NonceBalance::deserialize(&balance_serialized)
            .expect("bad balance");
        nb.balance = nb.balance.plus(&crate::chain::be32(transfer.amount));
        curbtree.put(&addr_bytes, &nb.serialize());
    }
    w_sc_data_tree.transfers.clear();
}
