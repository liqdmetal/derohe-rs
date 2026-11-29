// SPDX-License-Identifier: BSD-3-Clause
use super::{sc_sync, ChainStore};
use dero_crypto::{
    balance_serdes::NonceBalance, bulletproof, curve, elgamal::ElGamal, graviton::Tree,
    hash_to_point, transaction::Transaction,
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

type Hash = [u8; 32];
pub(super) const NATIVE: Hash = [0; 32];

/// A missing asset tree is distinct from an unavailable historical view.
pub(super) fn tree_at<'a>(
    store: &'a ChainStore,
    slot: usize,
    asset: &Hash,
) -> Result<Option<&'a Tree>, String> {
    let block = &store.blocks[slot].0;
    if asset == &NATIVE {
        return store
            .balance_at_roothash(&store.roothashes[slot])
            .map(Some)
            .ok_or_else(|| sc_sync::REFERENCE_STATE_UNAVAILABLE.to_owned());
    }
    store
        .contract_views
        .get(slot as u64, block.get_hash(), asset)
        .map_err(|_| sc_sync::REFERENCE_STATE_UNAVAILABLE.to_owned())
}

/// Go expands each statement in wire order. Repeated payloads for a single asset
/// use the temporary ciphertexts resulting from the preceding payloads.
pub(super) fn expand(store: &ChainStore, tx: &mut Transaction) -> Result<(), String> {
    if !tx.payloads.iter().any(|p| p.scid == NATIVE) {
        return Err("transaction has no native payload".into());
    }
    let slot = store.reference_slot(tx)?;
    let native = tree_at(store, slot, &NATIVE)?.ok_or("missing native reference state")?;
    let mut counts = HashMap::new();
    for p in &tx.payloads {
        *counts.entry(p.scid).or_insert(0usize) += 1;
    }
    let mut trees = HashMap::new();
    for p in &mut tx.payloads {
        let asset = p.scid;
        let tree = match trees.entry(asset) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(match tree_at(store, slot, &asset)? {
                    Some(t) => Cow::Borrowed(t),
                    None => Cow::Owned(Tree::new("empty-asset")),
                })
            }
        };
        let remaining = counts.get_mut(&asset).unwrap();
        *remaining -= 1;
        let st = &mut p.statement;
        let ring = st.c.len();
        let width = usize::from(st.bpp());
        if !(2..=128).contains(&ring)
            || !ring.is_power_of_two()
            || !(1..=32).contains(&width)
            || st.pointers.len() != ring * width
        {
            return Err("invalid wire ring dimensions".into());
        }
        let mut seen = HashSet::new();
        st.publickeylist.clear();
        st.cln.clear();
        st.crn.clear();
        for (i, pointer) in st.pointers.chunks_exact(width).enumerate() {
            if !seen.insert(pointer) {
                return Err("duplicate ring pointer".into());
            }
            let (key, balance) = match tree.get_key_value_from_hash(pointer) {
                Some((key, data)) => {
                    let pk = curve::decode_compressed(&key)?;
                    (pk, NonceBalance::deserialize(&data)?)
                }
                None if asset != NATIVE => {
                    let (key, _) = native.get_key_value_from_hash(pointer).ok_or_else(|| {
                        format!("asset ring member {i} missing from both reference trees")
                    })?;
                    let pk = curve::decode_compressed(&key)?;
                    (
                        pk,
                        NonceBalance {
                            nonce_height: 0,
                            balance: ElGamal::new(pk, hash_to_point::base_g()),
                        },
                    )
                }
                None => {
                    return Err(format!(
                        "native ring member {i} missing from reference balance tree"
                    ))
                }
            };
            st.publickeylist.push(key);
            let left = balance.balance.left + st.c[i];
            let right = balance.balance.right + st.d;
            st.cln.push(left);
            st.crn.push(right);
            if *remaining > 0 {
                let next = NonceBalance {
                    nonce_height: balance.nonce_height,
                    balance: ElGamal::new(left, right),
                };
                tree.to_mut()
                    .put(&curve::encode_compressed(&key), &next.serialize());
            }
        }
    }
    Ok(())
}

// The simulator producer applies the native K0 ring rules at the candidate height.
pub(super) fn check_mixed_ring_policy(store: &ChainStore, tx: &Transaction) -> Result<(), String> {
    use dero_crypto::{
        dvm,
        transaction::{TX_BURN, TX_NORMAL, TX_SC},
    };
    if !tx.payloads.iter().any(|p| p.scid != NATIVE)
        || !tx.payloads.iter().any(|p| p.statement.c.len() == 2)
    {
        return Ok(());
    }
    let active = store
        .k0_floor
        .is_some_and(|h| store.height.saturating_add(1) >= h);
    let action = tx.scdata.get_uint64("SC_ACTION");
    if active
        && (matches!(tx.tx_type, TX_NORMAL | TX_BURN) || (tx.tx_type == TX_SC && action.is_none()))
    {
        return Err("normal and burn asset transactions require a ring of at least four".into());
    }
    if tx.tx_type == TX_SC && action == Some(1) && active {
        if let Some(code) = tx.scdata.get_string("SC_CODE").filter(|v| !v.is_empty()) {
            if !dvm::contract_uses_signer(&dvm::parse_smart_contract(&code)?) {
                return Err("ring-two contract install requires a signer-bearing contract".into());
            }
        }
    }
    if tx.tx_type == TX_SC && action == Some(0) {
        if let Some(scid) = tx.scdata.get_hash("SC_ID") {
            let slot = store.reference_slot(tx)?;
            let root = store.roothashes[slot];
            let (_, _, _, meta) = store
                .recent
                .iter()
                .rev()
                .find(|(_, r, _, _)| *r == root)
                .ok_or_else(|| sc_sync::REFERENCE_STATE_UNAVAILABLE.to_owned())?;
            if meta
                .get(&scid)
                .is_some_and(|v| v.len() == 33 && v[0] & 0x80 != 0)
            {
                return Err("ring-two contract call to a NoSigner contract".into());
            }
        }
    }
    Ok(())
}

pub(super) fn verify_proofs(tx: &Transaction) -> Result<Hash, String> {
    let id = tx.get_hash(
        tx.payloads
            .first()
            .ok_or("missing proof payloads")?
            .statement
            .bpp(),
    );
    let mut indices = HashMap::new();
    for (i, p) in tx.payloads.iter().enumerate() {
        let proof = p
            .proof
            .as_ref()
            .ok_or_else(|| format!("payload {i} has no proof"))?;
        let index = indices.entry(p.scid).or_insert(0);
        if !bulletproof::verify(&p.scid, *index, &p.statement, proof, &id, p.burn_value) {
            return Err(format!("payload {i} proof verification failed"));
        }
        *index += 1;
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mempool, Miner};
    use dero_crypto::{
        bulletproof::Statement,
        transaction::{AssetPayload, TX_NORMAL},
    };

    #[test]
    fn token_ring_uses_its_own_balance_initializes_registered_keys_and_chains_legs() {
        let mut store = ChainStore::new(true);
        let base = hash_to_point::base_g();
        let points = [base, base + base];
        let mut pointers = Vec::new();
        let mut issued = Tree::new("test-token");
        let id = [17; 32];
        for (i, pk) in points.iter().enumerate() {
            let key = curve::encode_compressed(pk);
            pointers.extend_from_slice(&dero_crypto::graviton::sum(&key)[..3]);
            let native = NonceBalance {
                nonce_height: 1,
                balance: ElGamal::new(*pk + base, base + base),
            };
            store.balance.put(&key, &native.serialize());
            if i == 0 {
                let token = NonceBalance {
                    nonce_height: 0,
                    balance: ElGamal::new(*pk + base + base, base),
                };
                issued.put(&key, &token.serialize());
            }
        }
        store.sc_data_trees.insert(id, issued);
        let miner = Miner {
            simulator: true,
            address: curve::encode_compressed(&base),
            secret: None,
        };
        let block = miner.build_block(&store, &Mempool::new(), 0);
        let mut tx = block.miner_tx.clone();
        tx.height = 0;
        tx.tx_type = TX_NORMAL;
        tx.blid = block.get_hash();
        let root = store.roothash();
        store.roothashes.push(root);
        store.blocks.push((block, vec![]));
        store.snapshot();
        let payload = AssetPayload {
            scid: id,
            burn_value: 0,
            rpc_type: 0,
            rpc_payload: vec![0; 145],
            proof: None,
            statement: Statement {
                publickeylist: vec![],
                c: vec![base; 2],
                d: base,
                cln: vec![],
                crn: vec![],
                fees: 0,
                roothash: root,
                pointers,
            },
        };
        tx.payloads = vec![
            payload.clone(),
            payload.clone(),
            AssetPayload {
                scid: NATIVE,
                ..payload
            },
        ];
        expand(&store, &mut tx).unwrap();
        assert_eq!(
            tx.payloads[0].statement.cln,
            vec![points[0] + base + base + base, points[1] + base]
        );
        assert_eq!(
            tx.payloads[1].statement.cln,
            vec![
                points[0] + base + base + base + base,
                points[1] + base + base
            ]
        );
        assert_eq!(tx.payloads[2].statement.crn, vec![base + base + base; 2]);
        assert!(store.sc_data_trees[&id]
            .get(&curve::encode_compressed(&points[1]))
            .is_none());
        assert!(check_mixed_ring_policy(&store, &tx).is_err());
        assert!(verify_proofs(&tx).is_err());
        let mut no_native = tx.clone();
        no_native.payloads.pop();
        assert!(expand(&store, &mut no_native).is_err());
        tx.payloads[0].statement.pointers[..3].copy_from_slice(&[0xff; 3]);
        assert!(expand(&store, &mut tx)
            .unwrap_err()
            .contains("missing from both"));
    }
}
