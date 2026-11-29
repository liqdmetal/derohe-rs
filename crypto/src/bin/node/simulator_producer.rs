// SPDX-License-Identifier: BSD-3-Clause
//! Opt-in block construction for an isolated, linear DERO simulation chain.
use super::{
    asset_rings, sc_sync, simulator_genesis, Block, ChainStore, Mempool, Miner, MiniBlock,
    Transaction,
};
use dero_crypto::{
    balance_serdes::NonceBalance, bulletproof, chain, curve, graviton, transaction::TX_REGISTRATION,
};
use std::collections::{HashMap, HashSet};

type Hash = [u8; 32];

fn version(height: u64, v4_at: u64) -> u64 {
    if height >= v4_at {
        4
    } else if height > 0 {
        2
    } else {
        1
    }
}

/// Headers have a separate schedule from the state migration in the simulator.
/// The stock genesis commits its built-in contracts at slot zero.
pub(super) fn check_chain(store: &ChainStore, v4_at: u64, miner: &[u8; 33]) -> Result<(), String> {
    if !store
        .blocks
        .first()
        .is_some_and(|(b, _)| simulator_genesis::matches_stock_genesis(b))
        || store.roothashes.first() != Some(&simulator_genesis::STOCK_STATE_ROOT)
    {
        return Err(
            "v4 production requires the verified stock simulator genesis and initial state".into(),
        );
    }
    if store
        .blocks
        .iter()
        .skip(1)
        .any(|(b, _)| b.major_version != version(b.height, v4_at))
    {
        return Err("existing simulator headers disagree with the selected schedule".into());
    }
    let balance = store
        .balance
        .get(miner)
        .ok_or("simulator miner is not registered")?;
    NonceBalance::deserialize(&balance).map_err(|e| format!("invalid registered miner: {e}"))?;
    Ok(())
}

fn selected_ids(pool: &Mempool) -> Result<Vec<Hash>, String> {
    let mut ranked = Vec::with_capacity(pool.txs.len());
    for (id, tx) in &pool.txs {
        let body = pool
            .raw
            .get(id)
            .filter(|b| !b.is_empty())
            .ok_or("missing raw transaction body in mempool")?;
        // The reference sorts by integer fee per byte. Break ties by ID for stable body order.
        ranked.push((
            std::cmp::Reverse(chain::tx_fees(tx) / body.len() as u64),
            *id,
        ));
    }
    ranked.sort_unstable();
    Ok(ranked.into_iter().map(|(_, id)| id).collect())
}

fn ordered_transactions(
    pool: &Mempool,
    ids: &[Hash],
    strict: bool,
) -> Result<(Vec<Transaction>, Vec<Vec<u8>>), String> {
    let mut txs = Vec::with_capacity(ids.len());
    let mut bodies = Vec::with_capacity(ids.len());
    for id in ids {
        let raw = pool
            .raw
            .get(id)
            .ok_or("missing raw transaction body in mempool")?;
        let tx = if strict {
            Transaction::deserialize(raw, 3)?
        } else {
            pool.txs
                .get(id)
                .ok_or("missing parsed transaction in mempool")?
                .clone()
        };
        let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(3);
        if tx.get_hash(bpp) != *id || (strict && tx.serialize(bpp) != *raw) {
            return Err("transaction body does not match selected ID or native encoding".into());
        }
        txs.push(tx);
        bodies.push(raw.clone());
    }
    Ok((txs, bodies))
}

/// Follow the reference template checks for ordinary native spends: fresh reference,
/// current account nonce height, distinct proof nonces, and matching reference heights
/// for overlapping sender accounts within this block.
fn select(store: &ChainStore, pool: &Mempool) -> Result<Vec<Hash>, String> {
    let mut chosen = Vec::new();
    let mut heights = HashMap::new();
    let mut used_nonces = HashSet::new();
    for id in selected_ids(pool)? {
        let tx = &pool.txs[&id];
        let height = store.height + 1;
        if tx.tx_type == TX_REGISTRATION
            || tx.height >= height
            || height - tx.height >= 11
            || store.txids.iter().rev().take(11).any(|h| h.contains(&id))
        {
            continue;
        }
        let Some((block, _)) = store.blocks.get(tx.height as usize) else {
            continue;
        };
        if block.get_hash() != tx.blid {
            continue;
        }
        let mut tx = tx.clone();
        asset_rings::check_mixed_ring_policy(store, &tx)?;
        asset_rings::expand(store, &mut tx)?;
        let mut senders = Vec::new();
        let mut nonces = HashSet::new();
        let mut stale = false;
        for p in &tx.payloads {
            let proof = p
                .proof
                .as_ref()
                .filter(|p| p.f.length() > 0)
                .ok_or("missing native transaction proof")?;
            let proof_nonce = bulletproof::nonce(proof);
            if used_nonces.contains(&proof_nonce) || !nonces.insert(proof_nonce) {
                stale = true;
            }
            let parity = bulletproof::parity(proof);
            let reference = asset_rings::tree_at(store, tx.height as usize, &p.scid)?;
            let current = if p.scid == asset_rings::NATIVE {
                Some(&store.balance)
            } else {
                store.sc_data_trees.get(&p.scid)
            };
            for (i, key) in p.statement.publickeylist.iter().enumerate() {
                if (i % 2 == 0) == parity {
                    let key = curve::encode_compressed(key);
                    let nonce = |tree: Option<&graviton::Tree>| {
                        tree.and_then(|t| t.get(&key))
                            .map(|v| NonceBalance::parse_nonce(&v))
                            .transpose()
                    };
                    let old = nonce(reference)?;
                    let tip = nonce(current)?;
                    if p.scid == asset_rings::NATIVE && (old.is_none() || tip.is_none()) {
                        return Err("missing native sender".into());
                    }
                    let account = (p.scid, key);
                    if matches!((old, tip), (Some(a), Some(b)) if b > a)
                        || heights.get(&account).is_some_and(|h| *h != tx.height)
                    {
                        stale = true;
                    }
                    senders.push(account);
                }
            }
        }
        if stale {
            continue;
        }
        let raw = &pool.raw[&id];
        let width = tx
            .payloads
            .first()
            .ok_or("missing native payload")?
            .statement
            .bpp();
        if tx.serialize(width) != *raw || asset_rings::verify_proofs(&tx)? != id {
            return Err("mempool body does not match its signed transaction".into());
        }
        heights.extend(senders.into_iter().map(|key| (key, tx.height)));
        used_nonces.extend(nonces);
        chosen.push(id);
        if chosen.len() == 8 {
            break;
        }
    }
    Ok(chosen)
}

fn complete_template(block: &mut Block, bodies: &[Vec<u8>], v4_at: u64) -> Result<(), String> {
    if block.tx_hashes.len() != bodies.len() {
        return Err("incomplete template body list".into());
    }
    let [parent] = block.tips.as_slice() else {
        return Err("simulator producer requires one parent".into());
    };
    let tip = u32::from_be_bytes(parent[..4].try_into().unwrap());
    block.major_version = version(block.height, v4_at);
    block.minor_version = block.major_version;
    block.proof = if block.major_version >= 4 {
        sc_sync::body_commitment(bodies)
    } else {
        [0; 32]
    };
    block.mini_blocks.clear();
    let member = graviton::sum(&block.miner_tx.miner_address);
    // Go ConvertBlockToMiniblock: BLOCK_TIME (18) - MINIBLOCK_HIGHDIFF (9)
    // ordinary contributions, then a final high-difficulty header commitment.
    const ORDINARY: usize = 9;
    let mut salt = [0; 8];
    getrandom::getrandom(&mut salt).map_err(|e| format!("miniblock randomness: {e}"))?;
    for i in 0..=ORDINARY {
        let final_block = i == ORDINARY;
        let key_hash = if final_block {
            block.get_hash()
        } else {
            member
        };
        block.mini_blocks.push(MiniBlock {
            version: 1,
            high_diff: final_block,
            final_block,
            past_count: 1,
            timestamp: block.timestamp as u16,
            height: block.height,
            past: [tip, 0],
            key_hash,
            flags: 0,
            nonce: [
                u32::from_be_bytes(salt[..4].try_into().unwrap()),
                u32::from_be_bytes(salt[4..].try_into().unwrap()),
                i as u32,
            ],
        });
    }
    Ok(())
}

pub(super) fn mine(
    miner: &Miner,
    store: &mut ChainStore,
    pool: &mut Mempool,
    timestamp: u64,
    v4_at: Option<u64>,
) -> Result<Hash, String> {
    let mut block = miner.build_block(store, pool, timestamp);
    if v4_at.is_some() {
        let parent = &store.blocks.last().ok_or("missing simulator parent")?.0;
        block.timestamp = timestamp.max(
            parent
                .timestamp
                .checked_add(1)
                .ok_or("parent timestamp overflow")?,
        );
        block.tx_hashes = select(store, pool)?;
    }
    let (txs, bodies) = ordered_transactions(pool, &block.tx_hashes, v4_at.is_some())?;
    if let Some(height) = v4_at {
        complete_template(&mut block, &bodies, height)?;
    } else {
        miner.solve(&mut block);
    }
    let id = block.get_hash();
    let selected = block.tx_hashes.clone();
    // Stage native balances, contract state, history and wire bytes as one
    // transition. Failed selection or execution leaves the pool available for retry.
    sc_sync::apply_complete(store, block, txs, bodies, None, None)?;
    for id in selected {
        pool.txs.remove(&id);
        pool.raw.remove(&id);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real native Go blocks and bodies. Parsing these through the ordinary wire types also
    // exercises the preserved proof bytes, rather than testing commitments over dummy IDs.
    fn native(index: usize) -> (Block, Transaction, Vec<u8>) {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/data/sap_signer_capture.json"))
                .unwrap();
        let row = &data["transactions"][index];
        let raw = hex::decode(row["wire"].as_str().unwrap()).unwrap();
        let block =
            Block::deserialize(&hex::decode(row["block_wire"].as_str().unwrap()).unwrap()).unwrap();
        (block, Transaction::deserialize(&raw, 3).unwrap(), raw)
    }

    #[test]
    fn versions_and_complete_miniblocks_follow_the_requested_simulator_schedule() {
        let (mut block, _, first) = native(0);
        let (_, _, second) = native(1);
        let a = block.tx_hashes[0];
        let b = native(1).0.tx_hashes[0];
        block.tx_hashes = vec![a, b];
        let bodies = vec![first, second];
        complete_template(&mut block, &bodies, 3).unwrap();
        assert_eq!(
            (block.major_version, block.minor_version, block.proof),
            (2, 2, [0; 32])
        );
        complete_template(&mut block, &bodies, 2).unwrap();
        assert_eq!((block.major_version, block.minor_version), (4, 4));
        sc_sync::verify_body_commitment(&block, &bodies).unwrap();
        let mut reversed = bodies.clone();
        reversed.reverse();
        assert!(sc_sync::verify_body_commitment(&block, &reversed).is_err());
        assert!(complete_template(&mut block, &bodies[..1], 2).is_err());
        let wire = Block::deserialize(&block.serialize(false)).unwrap();
        assert_eq!(wire.tx_hashes, [a, b]);
        assert_eq!(wire.mini_blocks.len(), 10);
        let parent = u32::from_be_bytes(wire.tips[0][..4].try_into().unwrap());
        let mut distinct = HashSet::new();
        for m in &wire.mini_blocks[..9] {
            assert!(!m.final_block && !m.high_diff);
            assert_eq!(
                m.key_hash[..16],
                graviton::sum(&wire.miner_tx.miner_address)[..16]
            );
            assert_eq!(
                (m.height, m.past, m.past_count),
                (wire.height, [parent, 0], 1)
            );
            assert!(distinct.insert(m.serialize()));
        }
        let last = &wire.mini_blocks[9];
        assert!(last.final_block && last.high_diff);
        assert_eq!(
            last.key_hash[..16],
            wire.get_hash_skip_last_mini_block()[..16]
        );
        assert_eq!(wire.get_hash(), block.get_hash());
    }

    #[test]
    fn missing_wire_body_leaves_pool_and_chain_available_for_retry() {
        let (block, tx, raw) = native(0);
        let id = block.tx_hashes[0];
        let miner = Miner {
            address: block.miner_tx.miner_address,
            simulator: true,
            secret: None,
        };
        let mut store = ChainStore::new(true);
        store.height = block.height;
        store.blocks.push((block, vec![]));
        let mut pool = Mempool::new();
        assert!(pool.add(tx, raw.clone()));
        pool.raw.remove(&id);
        let root = store.roothash();
        assert!(mine(&miner, &mut store, &mut pool, 1, Some(2))
            .unwrap_err()
            .contains("missing raw"));
        assert_eq!(store.roothash(), root);
        assert_eq!(store.blocks.len(), 1);
        assert!(pool.txs.contains_key(&id));
        pool.raw.insert(id, raw.clone());
        let (txs, bodies) = ordered_transactions(&pool, &[id], true).unwrap();
        assert_eq!(txs[0].get_hash(3), id);
        assert_eq!(bodies, [raw]);
        pool.raw.insert(id, native(1).2);
        assert!(ordered_transactions(&pool, &[id], true).is_err());
    }

    #[test]
    fn arbitrary_or_unsynced_chain_cannot_enable_the_profile() {
        let store = ChainStore::new(true);
        assert!(check_chain(&store, 2, &[0; 33])
            .unwrap_err()
            .contains("verified stock"));
    }
}
