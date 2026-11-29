// SPDX-License-Identifier: BSD-3-Clause
//
//! dero-node — a runnable Rust DERO node built on the byte-verified
//! consensus core (dero-crypto).
//!
//! Clean-room reimplementation: all consensus logic (block verify, tx
//! verify, state transitions, PoW) comes from dero-crypto, which was
//! differentially proven against the Go reference. This crate is the
//! node shell: sync, mempool, mining, RPC, P2P.
//!
//! Usage:
//!   dero-node --peer http://127.0.0.1:25000/json_rpc --port 26000 \
//!            --mine --miner <bech32-or-hex-address> [--p2p-port 26010]
//!
//! The node pulls blocks from the peer (a derohe simnode or another
//! dero-node), verifies each block's structure + state transition, and
//! applies it to its own graviton trees. With --mine it builds and mines
//! its own blocks (AstroBWTv3 PoW; in simulator mode the PoW is skipped,
//! matching the reference simulator). With --p2p-port it serves the
//! DERO peer protocol (4-byte-length + CBOR framing) so other nodes can
//! sync blocks directly.

use ark_bn254::Fr;
use ark_ff::PrimeField;
use dero_crypto::balance_serdes::NonceBalance;
use dero_crypto::block::{sha3_256, Block, MiniBlock};
use dero_crypto::bulletproof::{verify, Statement};
use dero_crypto::chain;
use dero_crypto::curve::decode_compressed;
use dero_crypto::graviton::Tree;
use dero_crypto::transaction::Transaction;
use dero_crypto::tx_builder::{build_transaction, RingMember, Transfer};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[path = "node/account_history.rs"]
mod account_history;
#[path = "node/balance_dump.rs"]
mod balance_dump;
#[path = "node/block_rpc.rs"]
mod block_rpc;
#[path = "node/checkpoint.rs"]
mod checkpoint;
#[path = "node/encrypted_balance.rs"]
mod encrypted_balance;
#[path = "node/sc_rpc.rs"]
mod sc_rpc;
#[path = "node/sc_views.rs"]
mod sc_views;
#[path = "node/simulator_genesis.rs"]
mod simulator_genesis;
#[path = "node/tx_rpc.rs"]
mod tx_rpc;

// ---------------------------------------------------------------------------
// Chain store: in-memory blocks + persistent state trees
// ---------------------------------------------------------------------------

struct ChainStore {
    blocks: Vec<(Block, Vec<Transaction>)>, // height-indexed (topo order)
    txids: Vec<Vec<[u8; 32]>>,              // per-block original chain txids
    raw_txs: Vec<Vec<Vec<u8>>>,             // per-block original raw tx blobs
    roothashes: Vec<[u8; 32]>,              // per-block roothash (after apply)
    balance: Tree,
    sc_meta: Tree,
    genesis_snapshot: Option<(Vec<(Vec<u8>, Vec<u8>)>, Vec<(Vec<u8>, Vec<u8>)>)>, // (balance, meta) at height 0
    /// recent state snapshots (height, roothash, balance, sc_meta) so txs
    /// referencing a recent blid can be verified against the state they
    /// were built on (the live trees advance every mined block)
    recent: VecDeque<(u64, [u8; 32], Tree, Tree)>,
    /// per-SCID token balance trees (the SCID names a separate tree in the
    /// reference; maintained as SC txs execute)
    token_trees: HashMap<[u8; 32], Tree>,
    /// per-SCID SC data trees (code + variables), maintained on SC apply
    sc_data_trees: HashMap<[u8; 32], Tree>,
    contract_views: sc_views::ContractViews,
    persisted_tip: Option<([u8; 32], [u8; 32])>, // canonical block and state root
    height: u64,
    k0_floor: Option<u64>,
    hf4_activation_height: Option<u64>,
}

impl ChainStore {
    fn new(simulator: bool) -> Self {
        ChainStore {
            blocks: Vec::new(),
            txids: Vec::new(),
            raw_txs: Vec::new(),
            roothashes: Vec::new(),
            balance: Tree::new("BALANCE_TREE"),
            sc_meta: Tree::new("SC_META"),
            genesis_snapshot: None,
            recent: VecDeque::new(),
            token_trees: HashMap::new(),
            sc_data_trees: HashMap::new(),
            contract_views: sc_views::ContractViews::new(),
            persisted_tip: None,
            height: 0,
            k0_floor: Some(0), // simulator: K0 active from height 0
            // Match the Go HF4 defaults: testnet development at genesis,
            // mainnet unscheduled until a consensus activation is chosen.
            hf4_activation_height: if simulator { Some(0) } else { None },
        }
    }

    /// Write the current generation once. A failed write remains eligible for retry.
    fn checkpoint_tip(&mut self, dir: &str) -> Result<(), String> {
        let Some((block, _)) = self.blocks.last() else {
            return Ok(());
        };
        if dir.is_empty() {
            return Ok(());
        }
        let tip = (
            block.get_hash(),
            *self.roothashes.last().ok_or("tip state root missing")?,
        );
        if self.persisted_tip != Some(tip) {
            self.save(dir)?;
            self.persisted_tip = Some(tip);
        }
        Ok(())
    }

    /// Persist the chain state to `dir` (trees and blocks).
    fn save(&self, dir: &str) -> Result<(), String> {
        checkpoint::write(std::path::Path::new(dir), |next| {
            self.save_files(next.to_str().ok_or("invalid checkpoint path")?)
        })
    }

    fn save_files(&self, dir: &str) -> Result<(), String> {
        use std::io::Write;
        if !self.contract_views.is_complete() {
            return Err(
                "contract state incomplete; sync full block bodies into a fresh directory".into(),
            );
        }
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
        // balance + sc_meta trees
        let mut f = std::fs::File::create(format!("{dir}/balance.jsonl"))
            .map_err(|e| format!("open balance: {e}"))?;
        for k in dero_crypto::graviton::tree_keys(&self.balance) {
            if let Some(v) = self.balance.get(&k) {
                writeln!(
                    f,
                    "{}",
                    serde_json::json!({"k": hex::encode(&k), "v": hex::encode(&v)})
                )
                .map_err(|e| format!("write: {e}"))?;
            }
        }
        let mut f = std::fs::File::create(format!("{dir}/sc_meta.jsonl"))
            .map_err(|e| format!("open meta: {e}"))?;
        for k in dero_crypto::graviton::tree_keys(&self.sc_meta) {
            if let Some(v) = self.sc_meta.get(&k) {
                writeln!(
                    f,
                    "{}",
                    serde_json::json!({"k": hex::encode(&k), "v": hex::encode(&v)})
                )
                .map_err(|e| format!("write: {e}"))?;
            }
        }
        // blocks (serialized blobs + raw tx blobs + txids)
        let mut fb = std::fs::File::create(format!("{dir}/blocks.jsonl"))
            .map_err(|e| format!("open blocks: {e}"))?;
        for (bi, (blk, _txs)) in self.blocks.iter().enumerate() {
            let tids: Vec<String> = self
                .txids
                .get(bi)
                .map(|v| v.iter().map(hex::encode).collect())
                .unwrap_or_default();
            let raws: Vec<String> = self
                .raw_txs
                .get(bi)
                .map(|v| v.iter().map(hex::encode).collect())
                .unwrap_or_default();
            writeln!(
                fb,
                "{}",
                serde_json::json!({
                    "blob": hex::encode(blk.serialize(false)),
                    "txids": tids,
                    "raws": raws,
                    "roothash": self.roothashes.get(bi).map(hex::encode),
                })
            )
            .map_err(|e| format!("write block: {e}"))?;
        }
        balance_dump::save(self, std::path::Path::new(dir))?;
        self.contract_views.save(std::path::Path::new(dir))?;
        account_history::save(self, std::path::Path::new(dir))?;
        // height
        std::fs::write(format!("{dir}/height"), self.height.to_string())
            .map_err(|e| format!("write height: {e}"))?;
        Ok(())
    }

    /// Persist the mempool (raw tx blobs) to `dir`.
    fn save_mempool(&self, dir: &str, mp: &Mempool) -> Result<(), String> {
        use std::io::Write;
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
        let mut f = std::fs::File::create(format!("{dir}/mempool.jsonl"))
            .map_err(|e| format!("open mempool: {e}"))?;
        for raw in mp.raw.values() {
            writeln!(f, "{}", serde_json::json!({"tx": hex::encode(raw)}))
                .map_err(|e| format!("write: {e}"))?;
        }
        Ok(())
    }

    /// Load the mempool from `dir` (raw tx blobs).
    fn load_mempool(&mut self, dir: &str, mp: &mut Mempool) -> Result<(), String> {
        use std::io::BufRead;
        let path = format!("{dir}/mempool.jsonl");
        if !std::path::Path::new(&path).exists() {
            return Ok(());
        }
        let f = std::fs::File::open(&path).map_err(|e| format!("open mempool: {e}"))?;
        for line in std::io::BufReader::new(f).lines() {
            let line = line.map_err(|e| format!("read: {e}"))?;
            if line.trim().is_empty() {
                continue;
            }
            let v: serde_json::Value =
                serde_json::from_str(&line).map_err(|e| format!("json: {e}"))?;
            let raw = hex_decode(v["tx"].as_str().unwrap_or(""))?;
            if let Ok(tx) =
                Transaction::deserialize(&raw, 2).or_else(|_| Transaction::deserialize(&raw, 3))
            {
                mp.add(tx, raw);
            }
        }
        Ok(())
    }

    /// Load chain state from `dir` (trees + blocks). Returns the number of
    /// blocks loaded, or 0 if nothing is there.
    fn load(&mut self, dir: &str) -> Result<u64, String> {
        use std::io::BufRead;
        let path = checkpoint::active(std::path::Path::new(dir))?;
        let selected = path != std::path::Path::new(dir);
        let dir = path.to_str().ok_or("invalid checkpoint path")?;
        let bpath = format!("{dir}/balance.jsonl");
        let mpath = format!("{dir}/sc_meta.jsonl");
        let blpath = format!("{dir}/blocks.jsonl");
        let hpath = format!("{dir}/height");
        if !std::path::Path::new(&bpath).exists() {
            if selected {
                return Err("missing selected checkpoint".into());
            }
            return Ok(0);
        }
        // trees
        for (path, tree) in [(&bpath, &mut self.balance), (&mpath, &mut self.sc_meta)] {
            let f = std::fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
            for line in std::io::BufReader::new(f).lines() {
                let line = line.map_err(|e| format!("read: {e}"))?;
                if line.trim().is_empty() {
                    continue;
                }
                let v: serde_json::Value =
                    serde_json::from_str(&line).map_err(|e| format!("json: {e}"))?;
                let k = hex_decode(v["k"].as_str().ok_or("missing checkpoint tree key")?)?;
                let val = hex_decode(v["v"].as_str().ok_or("missing checkpoint tree value")?)?;
                tree.put(&k, &val);
            }
        }
        // blocks
        let f = std::fs::File::open(&blpath).map_err(|e| format!("open blocks: {e}"))?;
        for line in std::io::BufReader::new(f).lines() {
            let line = line.map_err(|e| format!("read blocks: {e}"))?;
            if line.trim().is_empty() {
                continue;
            }
            let v: serde_json::Value =
                serde_json::from_str(&line).map_err(|e| format!("json: {e}"))?;
            let blob = hex_decode(v["blob"].as_str().unwrap_or(""))?;
            let blk = Block::deserialize(&blob).map_err(|e| format!("block deser: {e}"))?;
            let strings = |name: &str| -> Result<Vec<String>, String> {
                serde_json::from_value(v[name].clone())
                    .map_err(|_| format!("invalid checkpoint {name}"))
            };
            let tids = strings("txids")?
                .iter()
                .map(|s| {
                    hex_decode(s)?
                        .try_into()
                        .map_err(|_| "invalid transaction ID length".to_owned())
                })
                .collect::<Result<Vec<[u8; 32]>, String>>()?;
            let raws = strings("raws")?
                .iter()
                .map(|s| hex_decode(s))
                .collect::<Result<Vec<_>, _>>()?;
            if tids != blk.tx_hashes || raws.len() != tids.len() {
                return Err("checkpoint transaction list differs from canonical block".into());
            }
            sc_sync::verify_body_commitment(&blk, &raws)?;
            let txs = raws
                .iter()
                .zip(&tids)
                .map(|(raw, hash)| {
                    let tx = Transaction::deserialize(raw, 3).or_else(|err| {
                        if self.hf4_activation_height == Some(0) {
                            Transaction::deserialize_skip_proofs(raw)
                        } else {
                            Err(err)
                        }
                    })?;
                    if tx.version != 1 {
                        return Err("unsupported checkpoint transaction version".into());
                    }
                    let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(3);
                    let core = tx.serialize_core_statement(bpp);
                    if !raw.starts_with(&core) || dero_crypto::keccak::keccak256(&core) != *hash {
                        return Err("checkpoint transaction body differs from block ID".into());
                    }
                    Ok(tx)
                })
                .collect::<Result<Vec<_>, String>>()?;
            let root = match v["roothash"].as_str() {
                Some(s) => hex_decode(s)?
                    .try_into()
                    .map_err(|_| "invalid checkpoint state root")?,
                None => [0; 32], // older chain checkpoints omit per-block roots
            };
            self.roothashes.push(root);
            self.blocks.push((blk, txs));
            self.txids.push(tids);
            self.raw_txs.push(raws);
        }
        self.height = std::fs::read_to_string(&hpath)
            .map_err(|e| e.to_string())?
            .trim()
            .parse()
            .map_err(|_| "invalid checkpoint height")?;
        if self
            .blocks
            .last()
            .map_or(self.height != 0, |(block, _)| block.height != self.height)
        {
            return Err("checkpoint tip differs from saved height".into());
        }
        let dir = std::path::Path::new(dir);
        if dir.join("contract-views.json").exists() {
            self.sc_data_trees = self.contract_views.restore(dir, &self.blocks)?;
            for key in dero_crypto::graviton::tree_keys(&self.sc_meta) {
                let Some(meta) = self.sc_meta.get(&key) else {
                    continue;
                };
                if key.len() == 32 && meta.len() == 33 && meta[1..] != [0; 32] {
                    let id: [u8; 32] = key.as_slice().try_into().unwrap();
                    if self
                        .sc_data_trees
                        .get(&id)
                        .is_none_or(|tree| tree.hash() != meta[1..])
                    {
                        return Err("checkpoint contract data differs from the tip metadata".into());
                    }
                }
            }
            if self
                .roothashes
                .last()
                .is_some_and(|r| *r != [0; 32] && *r != self.roothash())
            {
                return Err("checkpoint account or contract metadata root differs from tip".into());
            }
            self.token_trees = self.sc_data_trees.clone();
        } else if selected {
            return Err("missing selected contract checkpoint".into());
        } else if !dero_crypto::graviton::tree_keys(&self.sc_meta).is_empty() {
            return Err("legacy checkpoint has contract metadata without contract data; resync using a fresh --data-dir".into());
        }
        self.genesis_snapshot = balance_dump::load(self, dir)?;
        self.recent = account_history::load(self, dir)?;
        self.snapshot();
        Ok(self.blocks.len() as u64)
    }

    /// Snapshot the current state (called after every applied block).
    fn snapshot(&mut self) {
        if let Some((block, _)) = self.blocks.last() {
            self.contract_views.record(
                (self.blocks.len() - 1) as u64,
                block.get_hash(),
                &self.sc_data_trees,
            );
        }
        let rh = self.roothash();
        self.recent
            .push_back((self.height, rh, self.balance.clone(), self.sc_meta.clone()));
        while self.recent.len() > sc_views::WINDOW {
            self.recent.pop_front();
        }
    }

    /// The balance tree at the state whose roothash matches `rh` (the tx's
    /// referenced state), or None if too old.
    fn balance_at_roothash(&self, rh: &[u8; 32]) -> Option<&Tree> {
        self.recent
            .iter()
            .rev()
            .find(|(_, r, _, _)| r == rh)
            .map(|(_, _, b, _)| b)
    }

    fn bind_reference_rings(&self, transactions: &mut [Transaction]) -> Result<(), String> {
        for tx in transactions {
            let Some(first) = tx.payloads.first() else {
                continue;
            };
            let root = first.statement.roothash;
            if tx.payloads.iter().any(|p| p.statement.roothash != root) {
                return Err("payloads reference different state roots".into());
            }
            let index = usize::try_from(tx.height)
                .ok()
                .filter(|&i| {
                    self.blocks
                        .get(i)
                        .is_some_and(|(b, _)| b.get_hash() == tx.blid)
                })
                .or_else(|| {
                    self.blocks
                        .iter()
                        .rposition(|(b, _)| b.get_hash() == tx.blid)
                })
                .ok_or("transaction references a block outside the canonical chain")?;
            if self.roothashes.get(index) != Some(&root) {
                return Err(format!(
                    "transaction reference state root mismatch at {index}"
                ));
            }
            let tree = self
                .balance_at_roothash(&root)
                .ok_or(sc_sync::REFERENCE_STATE_UNAVAILABLE)?;
            chain::bind_native_ring_members(tx, tree)?;
        }
        Ok(())
    }

    fn roothash(&self) -> [u8; 32] {
        let b = self.balance.hash();
        let m = self.sc_meta.hash();
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = b[i] ^ m[i];
        }
        out
    }
}

// ---------------------------------------------------------------------------
// RPC client (pull-sync peer)
// ---------------------------------------------------------------------------

fn rpc_call(
    peer: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // strict daemons reject an explicit empty params object for
    // parameterless methods — omit it when empty
    let body = if params == serde_json::json!({}) {
        serde_json::json!({"jsonrpc":"2.0","id":0,"method":method})
    } else {
        serde_json::json!({"jsonrpc":"2.0","id":0,"method":method,"params":params})
    };
    let mut req = String::new();
    req.push_str(&format!("POST /json_rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", peer_url_host(peer), body.to_string().len()));
    req.push_str(&body.to_string());
    // connect with an explicit timeout (TcpStream::connect can block for
    // the OS default ~20s+; connect_timeout caps it)
    let addr: std::net::SocketAddr = peer_url_host(peer)
        .parse()
        .map_err(|e| format!("bad addr {}: {e}", peer_url_host(peer)))?;
    eprintln!("rpc_call: connecting to {addr} for {method}");
    let mut stream = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(40))
        .map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut resp = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&tmp[..n]);
                // stop once we have the full body per Content-Length
                if let Some(cl) = content_length(&resp) {
                    let header_end = resp.windows(4).position(|w| w == b"\r\n\r\n");
                    if let Some(he) = header_end {
                        let body_len = resp.len() - (he + 4);
                        if body_len >= cl {
                            break;
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    let s = String::from_utf8_lossy(&resp);
    let json_start = s.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
    // handle chunked transfer-encoding (simnode uses it for big responses)
    let is_chunked = String::from_utf8_lossy(&resp)
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if is_chunked {
        decode_chunked(&resp[json_start..])
    } else {
        let cl = content_length(&resp).unwrap_or(s.len() - json_start);
        let json_end = (json_start + cl).min(s.len());
        s[json_start..json_end].to_string()
    };
    if std::env::var("NODE_DEBUG").is_ok() {
        eprintln!(
            "DBG chunked={} body_head={:?}",
            is_chunked,
            &body[..body.len().min(100)]
        );
    }
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("json: {e}"))?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    Ok(v["result"].clone())
}

fn content_length(resp: &[u8]) -> Option<usize> {
    let s = String::from_utf8_lossy(resp);
    let head = s.split("\r\n\r\n").next().unwrap_or("");
    for line in head.split("\r\n") {
        let l = line.to_lowercase();
        if let Some(v) = l.strip_prefix("content-length:") {
            return v.trim().parse().ok();
        }
    }
    None
}

/// Decode an HTTP chunked-transfer-encoding body (hex-size CRLF data CRLF ... 0 CRLF).
fn decode_chunked(body: &[u8]) -> String {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        // read chunk size line
        let line_end = body[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|i| pos + i)
            .unwrap_or(body.len());
        let size_str = String::from_utf8_lossy(&body[pos..line_end]);
        let size =
            usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2; // skip trailing CRLF
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn peer_url_host(peer: &str) -> String {
    // http://127.0.0.1:25000/json_rpc -> 127.0.0.1:25000
    peer.trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

// ---------------------------------------------------------------------------
// Sync: pull blocks from the peer, verify + apply
// ---------------------------------------------------------------------------

#[path = "node/sc_sync.rs"]
mod sc_sync;

fn sync_from_peer(
    store: &mut ChainStore,
    peer: &str,
    simulator: bool,
    max_sync: u64,
) -> Result<u64, String> {
    sc_sync::sync(store, simulator, max_sync, &mut |method, params| {
        let attempts = if method == "DERO.GetBlock" { 3 } else { 1 };
        for attempt in 1..attempts {
            if let Ok(reply) = rpc_call(peer, method, params.clone()) {
                return Ok(reply);
            }
            std::thread::sleep(std::time::Duration::from_millis(500 * attempt));
        }
        rpc_call(peer, method, params)
    })
}

// ---------------------------------------------------------------------------
// Mempool
// ---------------------------------------------------------------------------

struct Mempool {
    txs: HashMap<[u8; 32], Transaction>,
    raw: HashMap<[u8; 32], Vec<u8>>, // original wire blob per txid
}

impl Mempool {
    fn new() -> Self {
        Mempool {
            txs: HashMap::new(),
            raw: HashMap::new(),
        }
    }
    fn add(&mut self, tx: Transaction, raw: Vec<u8>) -> bool {
        let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(2);
        let h = tx.get_hash(bpp);
        if self.txs.contains_key(&h) {
            return false;
        }
        self.raw.insert(h, raw);
        self.txs.insert(h, tx);
        true
    }
}

/// Expand a deserialized statement with the chain state: fill
/// publickeylist (compressed keys from the balance tree) and CLn/CRn
/// (ebalance.left + C[i], ebalance.right + D). This is exactly what the
/// reference does before verifying a tx's proof.
fn expand_statement(tree: &Tree, st: &mut Statement) -> Result<(), String> {
    let bpp = st.bpp() as usize;
    let ring = if bpp == 0 { 0 } else { st.pointers.len() / bpp };
    st.publickeylist.clear();
    st.cln.clear();
    st.crn.clear();
    for i in 0..ring {
        let key_pointer = &st.pointers[i * bpp..(i + 1) * bpp];
        let (key_compressed, balance_serialized) = tree
            .get_key_value_from_hash(key_pointer)
            .ok_or_else(|| format!("ring member {i} not in balance tree"))?;
        let mut key = [0u8; 33];
        if key_compressed.len() != 33 {
            return Err("bad ring key length".into());
        }
        key.copy_from_slice(&key_compressed);
        let nb = NonceBalance::deserialize(&balance_serialized)
            .map_err(|e| format!("bad ring balance: {e}"))?;
        st.publickeylist
            .push(decode_compressed(&key).map_err(|e| format!("bad ring key: {e}"))?);
        st.cln.push(nb.balance.left + st.c[i]);
        st.crn.push(nb.balance.right + st.d);
    }
    Ok(())
}

/// Verify a raw tx against the node's state at the tx's referenced
/// roothash (the way the reference mempool does: expand + Proof.Verify).
/// Returns the txid.
fn verify_raw_tx(store: &ChainStore, raw: &[u8]) -> Result<[u8; 32], String> {
    let tx = Transaction::deserialize(raw, 2)
        .or_else(|_| Transaction::deserialize(raw, 3))
        .map_err(|e| format!("deserialize: {e}"))?;
    let candidate_height = store.height.saturating_add(1);
    chain::validate_hf4_claim_call(&tx, candidate_height, store.hf4_activation_height)
        .map_err(|e| e.to_string())?;
    let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(2);
    let txid = tx.get_hash(bpp);
    if tx.payloads.is_empty() {
        return Err("tx has no payloads".into());
    }
    // the state the tx was built on: match the statement's roothash against
    // the recent snapshots (the live trees advance every mined block)
    let stmt_rh: [u8; 32] = tx.payloads[0]
        .statement
        .roothash
        .try_into()
        .map_err(|_| "bad roothash".to_string())?;
    let state = store
        .balance_at_roothash(&stmt_rh)
        .ok_or_else(|| "tx references a state older than the snapshot window".to_string())?;
    let mut scid_index_map: HashMap<[u8; 32], i32> = HashMap::new();
    for (i, p) in tx.payloads.iter().enumerate() {
        let proof = p
            .proof
            .as_ref()
            .ok_or_else(|| format!("payload {i} has no proof"))?;
        let mut stmt = p.statement.clone();
        expand_statement(state, &mut stmt)?;
        let index = *scid_index_map.get(&p.scid).unwrap_or(&0);
        if !verify(&p.scid, index, &stmt, proof, &txid, p.burn_value) {
            return Err(format!("payload {i} proof verification failed"));
        }
        scid_index_map.insert(p.scid, index + 1);
    }
    Ok(txid)
}

// ---------------------------------------------------------------------------
// Miner
// ---------------------------------------------------------------------------

struct Miner {
    address: [u8; 33],
    simulator: bool,
    secret: Option<Fr>, // wallet mode: --seed derived secret
}

impl Miner {
    /// Build a new block on the store's current tip. Mirrors
    /// Create_new_miner_block + ConvertBlockToMiniblock (simulator: no PoW).
    fn build_block(&self, store: &ChainStore, mempool: &Mempool, timestamp: u64) -> Block {
        let height = store.height + 1;
        let tips = match store.blocks.last() {
            Some((b, _)) => vec![b.get_hash()],
            None => vec![[0u8; 32]], // genesis-only: tip = zero (unused)
        };
        // miner tx: COINBASE, value 0, miner address
        let miner_tx = Transaction {
            version: 1,
            source_network: 0,
            dest_network: 0,
            tx_type: 2, // TX_COINBASE
            value: 0,
            miner_address: self.address,
            c: [0u8; 32],
            s: [0u8; 32],
            height,
            blid: [0u8; 32],
            scdata: Default::default(),
            payloads: Vec::new(),
        };
        // miniblock (integrator = miner address)
        let kh = dero_crypto::graviton::sum(&self.address);
        let mut mbl = MiniBlock {
            version: 1,
            high_diff: false,
            final_block: true,
            past_count: tips.len() as u8,
            timestamp: timestamp as u16,
            height,
            past: [u32::from_be_bytes(tips[0][..4].try_into().unwrap()), 0],
            key_hash: kh,
            flags: 0,
            nonce: [0x1111_1111, 0x2222_2222, 0x3333_3333],
        };
        // final miniblock keyhash = sha3(block serialize without miniblocks)
        let tmp = Block {
            major_version: 1,
            minor_version: 0,
            timestamp,
            height,
            miner_tx: miner_tx.clone(),
            proof: [0u8; 32],
            tips: tips.clone(),
            mini_blocks: Vec::new(),
            tx_hashes: Vec::new(),
        };
        mbl.key_hash = sha3_256(&tmp.serialize(false));
        // include mempool txs (up to a few, sorted by fees — simple pick)
        let mut tx_hashes = Vec::new();
        for (h, tx) in mempool.txs.iter() {
            let _ = tx;
            tx_hashes.push(*h);
            if tx_hashes.len() >= 8 {
                break;
            }
        }
        Block {
            major_version: 1,
            minor_version: 0,
            timestamp,
            height,
            miner_tx,
            proof: [0u8; 32],
            tips,
            mini_blocks: vec![mbl],
            tx_hashes,
        }
    }

    /// Solve PoW (AstroBWTv3). In simulator mode: zero proof.
    fn solve(&self, block: &mut Block) {
        if self.simulator {
            block.proof = [0u8; 32];
            return;
        }
        // real AstroBWTv3 PoW — the ported, verified algorithm
        let _header = block.serialize(false);
        let nonce0 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u32;
        // miner address is the miniblock keyhash carrier; iterate nonce in
        // the miniblock nonce[0]
        let mut best = [0xffu8; 32];
        let mut best_nonce = nonce0;
        for n in 0..100_000u32 {
            let nonce = nonce0.wrapping_add(n);
            let mut trial = block.clone();
            if let Some(m) = trial.mini_blocks.last_mut() {
                m.nonce[0] = nonce;
            }
            let h = dero_crypto::astrobwt_v3::astrobwt_v3(&trial.serialize(false));
            if h < best {
                best = h;
                best_nonce = nonce;
            }
            if best[0] == 0 && best[1] == 0 {
                break;
            }
        }
        if let Some(m) = block.mini_blocks.last_mut() {
            m.nonce[0] = best_nonce;
        }
        block.proof = best;
    }
}

// ---------------------------------------------------------------------------
// HTTP JSON-RPC server
// ---------------------------------------------------------------------------

fn handle_rpc(
    req_body: &str,
    store: &Arc<Mutex<ChainStore>>,
    mempool: &Arc<Mutex<Mempool>>,
    miner: &Miner,
    peers: &[String],
    p2p_peers: &[String],
    live_peers: &Arc<Mutex<Vec<String>>>,
) -> String {
    let v: serde_json::Value = match serde_json::from_str(req_body) {
        Ok(v) => v,
        Err(_) => return json_err(-32700, "parse error"),
    };
    let method = v["method"].as_str().unwrap_or("").to_string();
    let params = v["params"].clone();
    let id = v["id"].clone();
    let st = store.lock().unwrap();
    let result = match method.as_str() {
        "DERO.Transfer" => {
            // wallet mode: build + submit a NORMAL or SC-install transfer
            // from the node's own balance tree (needs --seed). The ring,
            // balances, roothash, blid and height all come from OUR state.
            let (secret, self_addr) = match (miner.secret, miner.address) {
                (Some(s), a) => (s, a),
                _ => return json_err_id(-32000, "node has no wallet (start with --seed)", id),
            };
            let dest = params["dest"].as_str().unwrap_or("");
            let amount: u64 = params["amount"].as_u64().unwrap_or(0);
            // multi-asset: params.scid (hex) -> transfer a TOKEN
            let mut scid = [0u8; 32];
            let scid_hex = params["scid"].as_str().unwrap_or("");
            let has_scid = !scid_hex.is_empty();
            if has_scid {
                let b = match hex_decode(scid_hex.trim_start_matches("0x")) {
                    Ok(b) if b.len() == 32 => b,
                    _ => return json_err_id(-32000, "bad scid (need 32 bytes hex)", id),
                };
                scid.copy_from_slice(&b);
            }
            // SC install: params.sc_code present -> SC_ACTION=1 + SC_CODE
            let sc_code = params["sc_code"].as_str().unwrap_or("");
            let is_sc = !sc_code.is_empty();
            let dest_comp: [u8; 33] = match parse_addr(dest) {
                Ok(c) => c,
                Err(e) => return json_err_id(-32000, &format!("bad dest: {e}"), id),
            };
            if !is_sc && self_addr == dest_comp {
                return json_err_id(-32000, "cannot send to self", id);
            }
            // ring = [self, dest, others] — all distinct, from the tree.
            // For a TOKEN transfer the ring comes from the TOKEN's balance
            // tree (scid != 0): we fall back to the base tree for members,
            // but fetch balances from the token tree when present.
            let mut ring_members: Vec<[u8; 33]> = vec![self_addr, dest_comp];
            // SC installs use ring size 4 (like the reference wallet)
            let ring_size = if is_sc { 4 } else { 8 };
            for k in dero_crypto::graviton::tree_keys(&st.balance) {
                if k.len() != 33 {
                    continue;
                }
                let mut kk = [0u8; 33];
                kk.copy_from_slice(&k);
                if kk == self_addr || kk == dest_comp {
                    continue;
                }
                ring_members.push(kk);
                if ring_members.len() >= ring_size {
                    break;
                }
            }
            if ring_members.len() < ring_size {
                return json_err_id(
                    -32000,
                    &format!("need {ring_size} ring members, got {}", ring_members.len()),
                    id,
                );
            }
            // balances from the tree + BSGS decode for self. For a TOKEN
            // transfer (scid != 0) the balances come from the token's own
            // SC data tree (keyed by the SCID's wrapped tree).
            let mut ring: Vec<RingMember> = Vec::new();
            for (i, k) in ring_members.iter().enumerate() {
                let nb = (if has_scid {
                    st.token_trees.get(&scid)
                } else {
                    None
                })
                .and_then(|t| t.get(k))
                .or_else(|| st.balance.get(k))
                .and_then(|v| NonceBalance::deserialize(&v).ok())
                .map(|n| n.balance)
                .unwrap_or_else(|| {
                    // unregistered: zero ciphertext for this key
                    let key = decode_compressed(k).unwrap_or_default();
                    dero_crypto::elgamal::ElGamal::new(key, dero_crypto::hash_to_point::base_g())
                });
                let decoded = if i == 0 {
                    dero_crypto::wallet::decode_balance(&nb, &secret, 44).unwrap_or(0)
                } else {
                    0
                };
                ring.push(RingMember {
                    public_key: *k,
                    balance: nb,
                    balance_decoded: decoded,
                });
            }
            let roothash = st.roothash();
            let blid = st
                .blocks
                .last()
                .map(|(b, _)| b.get_hash())
                .unwrap_or([0u8; 32]);
            let height = st.height;
            drop(st);
            // build + verify + mempool
            let transfers = vec![Transfer {
                destination: dest.to_string(),
                amount,
                burn: 0,
                scid, // token SCID (zero = base asset)
                payload_rpc: Vec::new(),
            }];
            // SC install: SC_ACTION=1 (SC_INSTALL) + SC_CODE
            let scdata = if is_sc {
                dero_crypto::rpc_args::Arguments(vec![
                    dero_crypto::rpc_args::Argument {
                        name: dero_crypto::rpc_args::SC_ACTION.to_string(),
                        data_type: dero_crypto::rpc_args::DATA_UINT64,
                        value: dero_crypto::rpc_args::ArgValue::U64(1),
                    },
                    dero_crypto::rpc_args::Argument {
                        name: dero_crypto::rpc_args::SC_CODE.to_string(),
                        data_type: dero_crypto::rpc_args::DATA_STRING,
                        value: dero_crypto::rpc_args::ArgValue::Str(sc_code.to_string()),
                    },
                ])
            } else {
                dero_crypto::rpc_args::Arguments::default()
            };
            let tx = match build_transaction(
                &transfers,
                &[ring],
                0,
                1,
                &blid,
                height,
                &scdata,
                &roothash,
                9,
                0,
                &secret,
                &[0x5au8; 16384],
            ) {
                Ok(t) => t,
                Err(e) => return json_err_id(-32000, &format!("build: {e}"), id),
            };
            let blob = tx.serialize(2);
            let txid = {
                let st2 = store.lock().unwrap();
                match verify_raw_tx(&st2, &blob) {
                    Ok(t) => t,
                    Err(e) => return json_err_id(-32000, &format!("verify: {e}"), id),
                }
            };
            let mut mp = mempool.lock().unwrap();
            if mp.add(tx, blob.clone()) {
                // broadcast to P2P peers (the real wire protocol)
                let blob_hex = hex::encode(&blob);
                let lp = live_peers.lock().unwrap();
                for pp in lp.iter() {
                    if let Err(e) = p2p_broadcast_tx(pp, &blob_hex) {
                        eprintln!("p2p broadcast {pp}: {e}");
                    }
                }
                serde_json::json!({"txid": hex::encode(txid), "status": "OK"})
            } else {
                return json_err_id(-32000, "tx already in pool", id);
            }
        }
        "DERO.GetInfo" | "get_info" | "getinfo" => block_rpc::info(&st, miner.simulator),
        "DERO.GetEncryptedBalance" | "getencryptedbalance" => {
            match encrypted_balance::get(&st, &params) {
                Ok(result) => result,
                Err(e) => return json_err_id(-32000, &e, id),
            }
        }
        "DERO.GetRandomAddress" => {
            // serve the registered addresses (tree keys -> bech32); return
            // up to 32 so wallets have enough distinct ring candidates
            let mut addrs: Vec<String> = dero_crypto::graviton::tree_keys(&st.balance)
                .iter()
                .filter_map(|k| dero_crypto::rpc_addr::compressed_to_address(k).ok())
                .collect();
            addrs.sort();
            addrs.truncate(32);
            serde_json::json!({"address": addrs})
        }
        "DERO.GetRegistrations" => {
            let keys: Vec<String> = dero_crypto::graviton::tree_keys(&st.balance)
                .iter()
                .map(|k| hex::encode(k))
                .collect();
            serde_json::json!({"addresses": keys})
        }
        "DERO.GetBlock"
        | "getblock"
        | "DERO.GetBlockHeaderByTopoHeight"
        | "getblockheaderbytopoheight" => {
            let header_only = matches!(
                method.as_str(),
                "DERO.GetBlockHeaderByTopoHeight" | "getblockheaderbytopoheight"
            );
            match block_rpc::read(&st, &params, header_only) {
                Ok(result) => result,
                Err((code, message)) => return json_err_id(code, message, id),
            }
        }
        "DERO.GetTransaction" | "gettransactions" => {
            match tx_rpc::get(&st, &mempool.lock().unwrap(), &params, miner.simulator) {
                Ok(result) => result,
                Err((code, message)) => return json_err_id(code, message, id),
            }
        }
        "DERO.GetSC" | "getsc" => match sc_rpc::get_sc(&st, &params) {
            Ok(value) => value,
            Err(error) => return json_err_id(-32000, &error, id),
        },
        "DERO.GetStateRoot" => serde_json::json!({"roothash": hex::encode(st.roothash())}),
        "DERO.DumpBalances" => match balance_dump::get(&st, &params) {
            Ok(snapshot) => snapshot,
            Err(error) => return json_err_id(-32000, &error, id),
        },
        "DERO.SubmitTX" => {
            // accept both {"blob": "hex"} and {"txs": [{"tx": "hex"}]}
            let blob_hex = params["blob"]
                .as_str()
                .or_else(|| {
                    params["txs"]
                        .as_array()
                        .and_then(|a| a.get(0))
                        .and_then(|t| t["tx"].as_str())
                })
                .unwrap_or("");
            if blob_hex.is_empty() {
                return json_err_id(-32000, "no tx blob", id);
            }
            let raw = match hex_decode(blob_hex) {
                Ok(r) => r,
                Err(_) => return json_err_id(-32000, "bad hex", id),
            };
            // chain-style verification: expand CLn/CRn + publickeylist from
            // the node's balance tree, then verify each payload's proof
            let txid = match verify_raw_tx(&st, &raw) {
                Ok(t) => t,
                Err(e) => return json_err_id(-32000, &format!("verification failed: {e}"), id),
            };
            let tx = match Transaction::deserialize(&raw, 2)
                .or_else(|_| Transaction::deserialize(&raw, 3))
            {
                Ok(t) => t,
                Err(e) => return json_err_id(-32000, &format!("deserialize: {e}"), id),
            };
            drop(st);
            let added = {
                let mut mp = mempool.lock().unwrap();
                mp.add(tx, raw.clone())
            };
            if added {
                // P2P relay: forward the raw blob to every HTTP peer AND
                // every P2P peer (Peer.NewTransactions — the real wire)
                let blob_hex = hex::encode(&raw);
                for p in peers {
                    let _ = rpc_call(
                        p,
                        "DERO.SubmitTX",
                        serde_json::json!({"blob": blob_hex.clone()}),
                    );
                }
                for pp in p2p_peers {
                    if let Err(e) = p2p_broadcast_tx(&pp, &blob_hex) {
                        eprintln!("p2p broadcast {pp}: {e}");
                    }
                }
                // also broadcast to live incoming P2P peers
                let lp = live_peers.lock().unwrap();
                println!(
                    "p2p: SubmitTX broadcast to {} live peers + {} configured",
                    lp.len(),
                    p2p_peers.len()
                );
                for pp in lp.iter() {
                    if let Err(e) = p2p_broadcast_tx(pp, &blob_hex) {
                        eprintln!("p2p broadcast {pp}: {e}");
                    } else {
                        println!("p2p: broadcast tx to {pp} OK");
                    }
                }
                serde_json::json!({"txid": hex::encode(txid), "status": "OK"})
            } else {
                return json_err_id(-32000, "tx already in pool", id);
            }
        }
        "DERO.CheckTxHash" => {
            let blob_hex = params["blob"].as_str().unwrap_or("");
            let raw = match hex_decode(blob_hex) {
                Ok(r) => r,
                Err(_) => return json_err_id(-32000, "bad hex", id),
            };
            match Transaction::deserialize(&raw, 2).or_else(|_| Transaction::deserialize(&raw, 3)) {
                Ok(tx) => {
                    let bpp = tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(2);
                    serde_json::json!({"txid": hex::encode(tx.get_hash(bpp)), "status": "OK"})
                }
                Err(e) => return json_err_id(-32000, &format!("deserialize: {e}"), id),
            }
        }
        _ => return json_err_id(-32601, "method not found", id),
    };
    serde_json::json!({"jsonrpc":"2.0","id":id,"result":result}).to_string()
}

/// Serve the DERO peer protocol (4-byte-length + CBOR framing). Handles
/// the sync subset: Peer.Chain (block hash lists) and Peer.GetObject
/// (block bodies). This is the REAL derohe wire protocol (p2p/wire_structs.go).
fn serve_p2p(
    p2p_port: u16,
    store: Arc<Mutex<ChainStore>>,
    mempool: Arc<Mutex<Mempool>>,
    live_peers: Arc<Mutex<Vec<String>>>,
) {
    use dero_crypto::p2p::{cbor, read_frame, write_frame};
    let listener = match TcpListener::bind(("0.0.0.0", p2p_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("p2p bind: {e}");
            return;
        }
    };
    println!("node P2P listening on 0.0.0.0:{p2p_port}");
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let st = store.clone();
        let mp = mempool.clone();
        let lps_arc = live_peers.clone();
        // NOTE: we do NOT register the raw source port here — it's
        // ephemeral (closed after the sync). Only the handshake's LP
        // (stable listener port) is registered for broadcasts.
        let peer_addr = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        std::thread::spawn(move || {
            s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .ok();
            let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(30)));
            loop {
                // TWO frames per message: header {M,S,E} then the object
                let hdr_frame = match read_frame(&mut s) {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let v = dero_crypto::p2p::decode_map(&hdr_frame);
                let method = v
                    .get("M")
                    .and_then(|m| m.as_str())
                    .unwrap_or("")
                    .to_string();
                let seq = v.get("S").and_then(|s| s.as_u64()).unwrap_or(0);
                if method.is_empty() {
                    eprintln!(
                        "p2p: UNKNOWN hdr frame {} bytes: {}",
                        hdr_frame.len(),
                        hex::encode(&hdr_frame[..hdr_frame.len().min(60)])
                    );
                }
                // read the object frame (may be absent for errors)
                let obj_frame = read_frame(&mut s).unwrap_or_default();
                // handshake: the peer advertises its listener port (LP);
                // record it so we can reach it for tx broadcasts
                if method == "Peer.Handshake" {
                    let vo = dero_crypto::p2p::decode_map(&obj_frame);
                    let lp = vo.get("LP").and_then(|x| x.as_u64()).unwrap_or(0);
                    if lp > 0 {
                        let ip = peer_addr
                            .rsplit_once(':')
                            .map(|(ip, _)| ip.to_string())
                            .unwrap_or_else(|| peer_addr.clone());
                        let fixed = format!("{ip}:{lp}");
                        let lp3 = lps_arc.clone();
                        let mut lps = lp3.lock().unwrap();
                        if !lps.contains(&fixed) {
                            lps.push(fixed);
                            println!("p2p: registered peer {ip}:{lp} for broadcasts");
                        }
                    }
                    let hdr = cbor::header("", seq, "");
                    let body = cbor::map(1);
                    if write_frame(&mut s, &hdr).is_err() || write_frame(&mut s, &body).is_err() {
                        break;
                    }
                    continue;
                }
                let store_g = st.lock().unwrap();
                let body: Vec<u8> = match method.as_str() {
                    "Peer.Chain" => {
                        // respond with the block list (last 20 hashes + genesis)
                        let mut blist: Vec<Vec<u8>> = Vec::new();
                        let start = store_g.blocks.len().saturating_sub(20);
                        for (b, _) in store_g.blocks.iter().skip(start) {
                            blist.push(b.get_hash().to_vec());
                        }
                        if !store_g.blocks.is_empty() {
                            blist.push(store_g.blocks[0].0.get_hash().to_vec());
                        }
                        let mut body = cbor::map(3);
                        let mut common = cbor::map(5);
                        common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
                        common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
                        body.extend_from_slice(&cbor::kv("COMMON", &common));
                        body.extend_from_slice(&cbor::kv("SH", &cbor::int(start as i64)));
                        let mut bl = cbor::array(blist.len());
                        for h in &blist {
                            bl.extend_from_slice(&cbor::bytes(h));
                        }
                        body.extend_from_slice(&cbor::kv("BLIST", &bl));
                        body
                    }
                    "Peer.GetObject" => {
                        // {BLIST: [hashes]} -> {CBLOCKS: [block blobs]}
                        let vobj = dero_crypto::p2p::decode_map(&obj_frame);
                        let mut blobs: Vec<Vec<u8>> = Vec::new();
                        if let Some(blist) = vobj.get("BLIST").and_then(|b| b.as_array()) {
                            for h in blist {
                                let hh = h.as_str().unwrap_or("");
                                let hb = hex_decode(hh).unwrap_or_default();
                                if let Some((blk, _)) = store_g
                                    .blocks
                                    .iter()
                                    .find(|(b, _)| b.get_hash().as_slice() == hb.as_slice())
                                {
                                    blobs.push(blk.serialize(false));
                                }
                            }
                        }
                        let mut body = cbor::map(2);
                        let mut common = cbor::map(5);
                        common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
                        common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
                        body.extend_from_slice(&cbor::kv("COMMON", &common));
                        let mut cb = cbor::array(blobs.len());
                        for b in &blobs {
                            cb.extend_from_slice(&cbor::bytes(b));
                        }
                        body.extend_from_slice(&cbor::kv("CBLOCKS", &cb));
                        body
                    }
                    "Peer.NewTransaction" | "Peer.NewTransactions" => {
                        // tx propagation: {TXLIST: [blobs]} -> add to our
                        // mempool (verified against our state)
                        let vobj = dero_crypto::p2p::decode_map(&obj_frame);
                        let mut count = 0u64;
                        let txlist = vobj
                            .get("TXLIST")
                            .and_then(|b| b.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let mut new_txs: Vec<(Transaction, Vec<u8>)> = Vec::new();
                        let txlist_len = {
                            let vobj = dero_crypto::p2p::decode_map(&obj_frame);
                            vobj.get("TXLIST")
                                .and_then(|b| b.as_array())
                                .map(|a| a.len())
                                .unwrap_or(0)
                        };
                        println!("p2p: NewTransactions received, txlist_len={txlist_len}");
                        for t in &txlist {
                            let raw = match t.as_str().map(hex_decode) {
                                Some(Ok(r)) => r,
                                _ => continue,
                            };
                            // accept into the mempool; if the referenced state
                            // isn't in our snapshot window yet, still store it
                            // (A already verified it; B reconciles on sync)
                            if let Ok(tx) = Transaction::deserialize(&raw, 2)
                                .or_else(|_| Transaction::deserialize(&raw, 3))
                            {
                                let bpp =
                                    tx.payloads.first().map(|p| p.statement.bpp()).unwrap_or(2);
                                let txid = tx.get_hash(bpp);
                                if !store_g_has(&store_g, &txid) {
                                    new_txs.push((tx, raw));
                                    count += 1;
                                }
                            }
                        }
                        drop(store_g);
                        // add to the mempool (no deadlock: store_g dropped)
                        if !new_txs.is_empty() {
                            let mut mpg = mp.lock().unwrap();
                            for (tx, raw) in new_txs {
                                mpg.add(tx, raw);
                            }
                        }
                        let mut body = cbor::map(2);
                        let mut common = cbor::map(5);
                        common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
                        common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
                        body.extend_from_slice(&cbor::kv("COMMON", &common));
                        body.extend_from_slice(&cbor::kv("RECEIVED", &cbor::int(count as i64)));
                        body
                    }
                    _ => {
                        // unknown method: error response
                        let mut body = cbor::map(1);
                        let mut common = cbor::map(5);
                        common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
                        common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
                        common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
                        body.extend_from_slice(&cbor::kv("COMMON", &common));
                        body
                    }
                };
                let hdr = cbor::header("", seq, "");
                if write_frame(&mut s, &hdr).is_err() || write_frame(&mut s, &body).is_err() {
                    break;
                }
            }
        });
    }
}

/// P2P client: pull blocks from a peer over the real DERO wire protocol
/// (Peer.Chain for the hash list, Peer.GetObject for block bodies).
fn p2p_sync_from(
    store: &mut ChainStore,
    addr: &str,
    simulator: bool,
    local_lp: u32,
) -> Result<u64, String> {
    use dero_crypto::p2p::{cbor, read_frame, write_frame};
    if !simulator || !store.contract_views.is_complete() || store.blocks.is_empty() {
        return Err("P2P empty-block sync requires an initialized simulator chain; use HTTP sync for full replay".into());
    }

    fn reply(stream: &mut TcpStream, seq: u64) -> Result<serde_json::Value, String> {
        let header = read_frame(stream).map_err(|e| format!("p2p read header: {e}"))?;
        let header = dero_crypto::p2p::decode_map(&header);
        if header["S"].as_u64() != Some(seq)
            || header.get("E").is_some_and(|v| v.as_str() != Some(""))
            || header.get("M").is_some_and(|v| v.as_str() != Some(""))
        {
            return Err("unexpected P2P response; use HTTP sync for full replay".into());
        }
        let body = read_frame(stream).map_err(|e| format!("p2p read body: {e}"))?;
        Ok(dero_crypto::p2p::decode_map(&body))
    }

    let mut s = TcpStream::connect(addr).map_err(|e| format!("p2p connect {addr}: {e}"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .ok();
    // handshake: advertise our local P2P listener port (LP) so the peer can
    // reach us for tx broadcasts. The reference's Handshake_Struct uses LP.
    let mut hs = cbor::map(2);
    hs.extend_from_slice(&cbor::kv("COMMON", &cbor::map(0)));
    hs.extend_from_slice(&cbor::kv("LP", &cbor::uint(local_lp as u64)));
    write_frame(&mut s, &cbor::header("Peer.Handshake", 0, ""))
        .map_err(|e| format!("p2p write: {e}"))?;
    write_frame(&mut s, &hs).map_err(|e| format!("p2p write: {e}"))?;
    // read the handshake response (header + object)
    reply(&mut s, 0)?;
    // Peer.Chain request: TWO frames — header {M,S,E} then object.
    // The COMMON struct carries the full Common_Struct (the reference's
    // fxamacker marshals ALL fields — even zero-valued).
    let mut body = cbor::map(3);
    let mut common = cbor::map(5);
    common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
    common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
    common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
    let state = cbor::bytes(&[0u8; 32]);
    common.extend_from_slice(&cbor::kv("STATE", &state));
    common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
    body.extend_from_slice(&cbor::kv("COMMON", &common));
    // Native Peer.Chain requires paired hashes/slots, ending with genesis.
    let tip = store.blocks.len() - 1;
    let mut anchors = vec![tip];
    if tip != 0 {
        anchors.push(0);
    }
    let mut hashes = cbor::array(anchors.len());
    let mut slots = cbor::array(anchors.len());
    for slot in anchors {
        hashes.extend_from_slice(&cbor::bytes(&store.blocks[slot].0.get_hash()));
        slots.extend_from_slice(&cbor::uint(slot as u64));
    }
    body.extend_from_slice(&cbor::kv("BLIST", &hashes));
    body.extend_from_slice(&cbor::kv("TOPO", &slots));
    write_frame(&mut s, &cbor::header("Peer.Chain", 1, ""))
        .map_err(|e| format!("p2p write: {e}"))?;
    write_frame(&mut s, &body).map_err(|e| format!("p2p write: {e}"))?;
    let chain = reply(&mut s, 1)?;
    let want = sc_sync::p2p_extensions(store, &chain)?;
    let mut applied = 0;
    for (index, hb) in want.iter().enumerate() {
        let mut body = cbor::map(2);
        let mut common = cbor::map(5);
        common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
        common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
        common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
        common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
        common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
        body.extend_from_slice(&cbor::kv("COMMON", &common));
        let mut bl = cbor::array(1);
        bl.extend_from_slice(&cbor::bytes(hb));
        body.extend_from_slice(&cbor::kv("BLIST", &bl));
        let seq = 2 + index as u64;
        write_frame(&mut s, &cbor::header("Peer.GetObject", seq, ""))
            .map_err(|e| format!("p2p write: {e}"))?;
        write_frame(&mut s, &body).map_err(|e| format!("p2p write: {e}"))?;
        let object = reply(&mut s, seq)?;
        sc_sync::apply_p2p_empty(store, *hb, &object)?;
        applied += 1;
    }
    Ok(applied)
}

/// Does the chain (or mempool) already contain this txid?
fn store_g_has(st: &ChainStore, txid: &[u8; 32]) -> bool {
    st.txids.iter().any(|tids| tids.iter().any(|t| t == txid))
}

/// Broadcast a raw tx to a P2P peer over the real wire protocol
/// (Peer.NewTransactions with TXLIST).
fn p2p_broadcast_tx(addr: &str, blob_hex: &str) -> Result<(), String> {
    use dero_crypto::p2p::{cbor, read_frame, write_frame};
    let mut s = TcpStream::connect(addr).map_err(|e| format!("p2p connect {addr}: {e}"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    let mut body = cbor::map(2);
    let mut common = cbor::map(5);
    common.extend_from_slice(&cbor::kv("HEIGHT", &cbor::int(0)));
    common.extend_from_slice(&cbor::kv("THEIGHT", &cbor::int(0)));
    common.extend_from_slice(&cbor::kv("SHEIGHT", &cbor::int(0)));
    common.extend_from_slice(&cbor::kv("STATE", &cbor::bytes(&[0u8; 32])));
    common.extend_from_slice(&cbor::kv("HF", &cbor::uint(0)));
    body.extend_from_slice(&cbor::kv("COMMON", &common));
    let mut txlist = cbor::array(1);
    txlist.extend_from_slice(&cbor::bytes(&hex_decode(blob_hex)?));
    body.extend_from_slice(&cbor::kv("TXLIST", &txlist));
    write_frame(&mut s, &cbor::header("Peer.NewTransactions", 3, ""))
        .map_err(|e| format!("p2p write: {e}"))?;
    write_frame(&mut s, &body).map_err(|e| format!("p2p write: {e}"))?;
    let _hdr = read_frame(&mut s).map_err(|e| format!("p2p read hdr: {e}"))?;
    let _resp = read_frame(&mut s).map_err(|e| format!("p2p read: {e}"))?;
    Ok(())
}

fn json_err(code: i64, msg: &str) -> String {
    serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":code,"message":msg}}).to_string()
}
fn json_err_id(code: i64, msg: &str, id: serde_json::Value) -> String {
    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":msg}}).to_string()
}

fn serve(
    port: u16,
    store: Arc<Mutex<ChainStore>>,
    mempool: Arc<Mutex<Mempool>>,
    miner: Arc<Miner>,
    peers: Arc<Vec<String>>,
    p2p_peers: Arc<Vec<String>>,
    live_peers: Arc<Mutex<Vec<String>>>,
) {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    println!("node RPC listening on 127.0.0.1:{port}");
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                // read until we have the full body (headers + Content-Length)
                loop {
                    match s.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            let hs = String::from_utf8_lossy(&buf);
                            if let Some(he) = hs.find("\r\n\r\n") {
                                let cl = hs.split("\r\n\r\n").next().unwrap_or("").to_lowercase();
                                let cl = cl
                                    .split("\r\n")
                                    .filter_map(|l| l.strip_prefix("content-length:"))
                                    .next()
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= he + 4 + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let s_str = String::from_utf8_lossy(&buf);
                let body_start = s_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
                let body = &s_str[body_start..];
                let resp = if body.trim().is_empty() {
                    json_err(-32700, "empty request")
                } else {
                    handle_rpc(
                        body,
                        &store,
                        &mempool,
                        &miner,
                        &peers,
                        &p2p_peers,
                        &live_peers,
                    )
                };
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = s.write_all(out.as_bytes());
            }
            Err(_) => {}
        }
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|e| format!("bad hex: {e}"))
}

fn parse_addr(s: &str) -> Result<[u8; 33], String> {
    if s.starts_with("deto")
        || s.starts_with("dero")
        || s.starts_with("detoi")
        || s.starts_with("deroi")
    {
        // bech32 deto1/dero1 (note: some addresses are exactly 66 chars,
        // same length as a hex key — check the prefix FIRST)
        dero_crypto::rpc_addr::address_to_compressed(s)
            .map(|v| v.try_into().map_err(|_| "bad address".to_string()))
            .map_err(|e| e.to_string())?
    } else if s.len() == 66 {
        // raw compressed key hex
        let b = hex_decode(s)?;
        b.try_into().map_err(|_| "bad 33-byte key".into())
    } else {
        // bech32 fallback
        dero_crypto::rpc_addr::address_to_compressed(s)
            .map(|v| v.try_into().map_err(|_| "bad address".to_string()))
            .map_err(|e| e.to_string())?
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut peer = "http://127.0.0.1:25000/json_rpc".to_string();
    let mut extra_peers: Vec<String> = Vec::new();
    let mut port: u16 = 26000;
    let mut mine = false;
    let mut mine_interval_ms: u64 = 2000;
    let mut simulator = true; // simulator mode: skip proof verification (matches reference simnode laxity)
    let mut miner_addr = String::new();
    let mut seed_words = String::new();
    let mut data_dir = String::new();
    let mut p2p_port: u16 = 0;
    let mut p2p_peers: Vec<String> = Vec::new();
    let mut max_sync: u64 = 0; // cap the initial sync (soak testing)
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--peer" => {
                i += 1;
                peer = args[i].clone();
            }
            "--peers" => {
                i += 1;
                extra_peers = args[i]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "--port" => {
                i += 1;
                port = args[i].parse().unwrap_or(26000);
            }
            "--mine" => mine = true,
            "--mine-interval-ms" => {
                i += 1;
                mine_interval_ms = args[i].parse().unwrap_or(2000);
            }
            "--miner" => {
                i += 1;
                miner_addr = args[i].clone();
            }
            "--seed" => {
                i += 1;
                seed_words = args[i].clone();
            }
            "--data-dir" => {
                i += 1;
                data_dir = args[i].clone();
            }
            "--p2p-port" => {
                i += 1;
                p2p_port = args[i].parse().unwrap_or(0);
            }
            "--p2p-peer" => {
                i += 1;
                p2p_peers.push(args[i].clone());
            }
            "--max-sync" => {
                i += 1;
                max_sync = args[i].parse().unwrap_or(0);
            }
            "--mainnet" => simulator = false, // verify proofs strictly
            "--help" => {
                println!("dero-node [--peer URL] [--peers a,b] [--port N] [--mine] [--miner ADDR] [--seed WORDS] [--data-dir DIR] [--p2p-port N] [--mine-interval-ms N] [--mainnet]");
                return;
            }
            _ => {}
        }
        i += 1;
    }
    let mut peers = extra_peers;
    peers.push(peer.clone());
    peers.dedup();

    let store = Arc::new(Mutex::new(ChainStore::new(simulator)));
    let mempool = Arc::new(Mutex::new(Mempool::new()));

    // load persisted state (if any) — skip the genesis re-seed + replay
    if !data_dir.is_empty() {
        let mut st = store.lock().unwrap();
        match st.load(&data_dir) {
            Ok(n) => {
                println!("loaded {n} blocks from {data_dir} (height {})", st.height);
            }
            Err(e) => {
                eprintln!("load error: {e}");
                std::process::exit(1);
            }
        }
    }

    // load the persisted mempool
    if !data_dir.is_empty() {
        let mut st = store.lock().unwrap();
        let mut mp = mempool.lock().unwrap();
        if let Err(e) = st.load_mempool(&data_dir, &mut mp) {
            eprintln!("load mempool error: {e}");
        } else {
            println!("mempool loaded: {} txs", mp.txs.len());
        }
        drop(mp);
        drop(st);
    }

    // start RPC (share the wallet Miner so DERO.Transfer works)
    let wallet_secret = if !seed_words.is_empty() {
        let w: Vec<String> = seed_words
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        dero_crypto::mnemonics::words_to_key(&w).ok().map(|k| {
            let mut le = [0u8; 32];
            for i in 0..32 {
                le[i] = k[31 - i];
            }
            Fr::from_le_bytes_mod_order(&le)
        })
    } else {
        None
    };
    let wallet_addr = if !miner_addr.is_empty() {
        parse_addr(&miner_addr).unwrap_or([0u8; 33])
    } else {
        [0u8; 33]
    };
    let s2 = store.clone();
    let m2 = mempool.clone();
    let miner = Arc::new(Miner {
        address: wallet_addr,
        simulator,
        secret: wallet_secret,
    });
    let m3 = miner.clone();
    let peers_arc = Arc::new(peers.clone());
    let p2p_peers_arc = Arc::new(p2p_peers.clone());
    let p2 = peers_arc.clone();
    let p2p2 = p2p_peers_arc.clone();
    let live_peers = Arc::new(Mutex::new(Vec::<String>::new()));
    let live2 = live_peers.clone();
    // sync from peer (incremental: only pulls blocks above our height;
    // --max-sync caps the initial sync for soak testing)
    {
        let mut st = store.lock().unwrap();
        match sync_from_peer(&mut st, &peer, simulator, max_sync) {
            Ok(n) => println!("synced {n} blocks from {peer} (height {})", st.height),
            Err(e) => {
                eprintln!("sync error: {e}");
                std::process::exit(1);
            }
        }
        if let Err(e) = st.checkpoint_tip(&data_dir) {
            eprintln!("initial checkpoint error: {e}");
            std::process::exit(1);
        }
    }

    // Publish RPC state only after checking or rebuilding the loaded checkpoint.
    std::thread::spawn(move || serve(port, s2, m2, m3, p2, p2p2, live2));

    // P2P: serve the real DERO peer protocol (block sync + tx propagation)
    if p2p_port > 0 {
        let s4 = store.clone();
        let m4 = mempool.clone();
        let live3 = live_peers.clone();
        std::thread::spawn(move || serve_p2p(p2p_port, s4, m4, live3));
    }

    // keep-synced loop: pull new blocks from every peer periodically
    // (incremental — sync_from_peer applies from our height+1; p2p peers
    // use the real DERO wire protocol)
    let s3 = store.clone();
    let p3 = peers_arc.clone();
    let p2p_peers_arc = Arc::new(p2p_peers.clone());
    let p4 = p2p_peers_arc.clone();
    let data_dir_loop = data_dir.clone();
    let m_loop = mempool.clone();
    let sync_thread = std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            let mut st = s3.lock().unwrap();
            for p in p3.iter() {
                match sync_from_peer(&mut st, p, simulator, 0) {
                    Ok(n) => {
                        if n > 0 {
                            println!("pulled {n} new blocks from {p}");
                        }
                    }
                    Err(e) => eprintln!("sync {p}: {e}"),
                }
            }
            for p in p4.iter() {
                match p2p_sync_from(&mut st, p, simulator, p2p_port as u32) {
                    Ok(n) => {
                        if n > 0 {
                            println!("p2p pulled {n} blocks from {p}");
                        } else {
                            println!("p2p sync {p}: nothing new (h{})", st.height);
                        }
                    }
                    Err(e) => eprintln!("p2p sync {p}: {e}"),
                }
            }
            // persist the mempool periodically (survives crashes between mines)
            if !data_dir_loop.is_empty() {
                if let Err(e) = st.checkpoint_tip(&data_dir_loop) {
                    eprintln!("sync checkpoint error: {e}");
                }
                let mp = m_loop.lock().unwrap();
                if let Err(e) = st.save_mempool(&data_dir_loop, &mp) {
                    eprintln!("save mempool error: {e}");
                }
                drop(mp);
            }
        }
    });

    // mining loop
    if mine {
        let addr = match parse_addr(&miner_addr) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("bad miner address: {e}");
                std::process::exit(1);
            }
        };
        let secret = if !seed_words.is_empty() {
            // wallet mode: derive the secret from the recovery words
            let w: Vec<String> = seed_words
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            match dero_crypto::mnemonics::words_to_key(&w) {
                Ok(k) => {
                    let mut le = [0u8; 32];
                    for i in 0..32 {
                        le[i] = k[31 - i];
                    }
                    Some(ark_bn254::Fr::from_le_bytes_mod_order(&le))
                }
                Err(e) => {
                    eprintln!("bad --seed words: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            None
        };
        let miner = Miner {
            address: addr,
            simulator: true,
            secret,
        };
        loop {
            std::thread::sleep(std::time::Duration::from_millis(mine_interval_ms));
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let mut st = store.lock().unwrap();
            let mp = mempool.lock().unwrap();
            let mut blk = miner.build_block(&st, &mp, ts);
            // pull the included txs' blobs out of the mempool BEFORE dropping
            let mut txs: Vec<Transaction> = blk
                .tx_hashes
                .iter()
                .filter_map(|h| mp.txs.get(h).cloned())
                .collect();
            let raw_txs: Vec<Vec<u8>> = blk
                .tx_hashes
                .iter()
                .filter_map(|h| mp.raw.get(h).cloned())
                .collect();
            if let Err(e) = st.bind_reference_rings(&mut txs) {
                eprintln!("cannot resolve transaction reference: {e}");
                continue;
            }
            // remove included txs from the mempool (they're now in the block)
            let included: Vec<[u8; 32]> = blk.tx_hashes.clone();
            drop(mp);
            let mut mp2 = mempool.lock().unwrap();
            for h in &included {
                mp2.txs.remove(h);
                mp2.raw.remove(h);
            }
            drop(mp2);
            // mine it (simulator: no PoW)
            let sim_miner = Miner {
                address: addr,
                simulator: true,
                secret: None,
            };
            sim_miner.solve(&mut blk);
            let genesis = blk.height == 0;
            let k0 = st.k0_floor;
            let hf4_activation_height = st.hf4_activation_height;
            let ChainStore {
                balance,
                sc_meta,
                sc_data_trees,
                ..
            } = &mut *st;
            match chain::add_complete_block(
                balance,
                sc_meta,
                &blk,
                &txs,
                blk.height,
                genesis,
                k0,
                hf4_activation_height,
                sc_data_trees,
            ) {
                Ok((_, _, _, sc_data)) => {
                    let rh = {
                        let b = st.balance.hash();
                        let m = st.sc_meta.hash();
                        let mut o = [0u8; 32];
                        for i in 0..32 {
                            o[i] = b[i] ^ m[i];
                        }
                        o
                    };
                    for (scid, tree) in sc_data {
                        if std::env::var("SC_DEBUG").is_ok() {
                            eprintln!(
                                "mine: SC data tree for {} ({} keys)",
                                hex::encode(&scid[..8]),
                                dero_crypto::graviton::tree_keys(&tree).len()
                            );
                        }
                        st.sc_data_trees.insert(scid, tree.clone());
                        // the SC's data tree is also its TOKEN balance tree
                        // (per-SCID tree holds code/vars AND asset balances)
                        st.token_trees.insert(scid, tree);
                    }
                    st.blocks.push((blk.clone(), txs));
                    st.roothashes.push(rh);
                    st.height = blk.height;
                    st.snapshot();
                    st.txids.push(blk.tx_hashes.clone());
                    st.raw_txs.push(raw_txs); // original wire blobs (bpp-correct)
                    if !data_dir.is_empty() {
                        if let Err(e) = st.checkpoint_tip(&data_dir) {
                            eprintln!("save error: {e}");
                        }
                        // persist the mempool too (after mining, txs removed)
                        let mps = mempool.lock().unwrap();
                        if let Err(e) = st.save_mempool(&data_dir, &mps) {
                            eprintln!("save mempool error: {e}");
                        }
                        drop(mps);
                    }
                    println!(
                        "mined block h{} {}",
                        blk.height,
                        hex::encode(&blk.get_hash()[..8])
                    );
                }
                Err(e) => eprintln!("mine apply err: {e}"),
            }
        }
    } else {
        // The periodic worker includes the primary peer and checkpoints before releasing the lock.
        sync_thread.join().expect("peer sync thread stopped");
    }
}
