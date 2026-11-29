// SPDX-License-Identifier: BSD-3-Clause
use super::{json_rpc, Fr, RingMember, Transfer};
use dero_crypto::balance_serdes::NonceBalance;
use dero_crypto::curve::decode_compressed;
use dero_crypto::elgamal::ElGamal;
use dero_crypto::hash_to_point::base_g;
use dero_crypto::rpc_addr::{address_to_compressed, compressed_to_address_for_network};
use dero_crypto::wallet::decode_balance;
use serde_json::{json, Value};

pub(super) const NATIVE: [u8; 32] = [0; 32];

pub(super) fn hash(value: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| "expected 64 hex digits")?;
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Snapshot {
    pub block: [u8; 32],
    pub root: [u8; 32],
    pub height: u64,
    pub topo: i64,
}

struct Account {
    snapshot: Snapshot,
    balance: ElGamal,
    bits: usize,
}

fn query(
    daemon: &str,
    address: &str,
    scid: &[u8; 32],
    topo: i64,
) -> Result<Option<Account>, String> {
    let reply = json_rpc(
        daemon,
        "DERO.GetEncryptedBalance",
        json!({"address":address,"scid":hex::encode(scid),"topoheight":topo}),
    );
    if reply["error"]["message"] == "Account Unregistered" {
        return Ok(None);
    }
    let row = reply
        .get("result")
        .filter(|r| r["status"] == "OK")
        .ok_or_else(|| format!("balance query failed: {}", reply["error"]))?;
    if hash(row["scid"].as_str().ok_or("missing asset ID")?)? != *scid {
        return Err("daemon returned another asset".into());
    }
    let snapshot = Snapshot {
        block: hash(row["blockhash"].as_str().ok_or("missing block hash")?)?,
        root: hash(row["treehash"].as_str().ok_or("missing state root")?)?,
        height: row["height"].as_u64().ok_or("missing height")?,
        topo: row["topoheight"]
            .as_i64()
            .filter(|h| *h >= 0)
            .ok_or("missing topoheight")?,
    };
    if topo >= 0 && topo != snapshot.topo {
        return Err("daemon returned a different topoheight".into());
    }
    let bits = row["bits"]
        .as_u64()
        .filter(|b| *b <= 230)
        .ok_or("invalid account pointer width")? as usize;
    let data = hex::decode(row["data"].as_str().ok_or("missing encrypted balance")?)
        .map_err(|e| e.to_string())?;
    Ok(Some(Account {
        snapshot,
        bits,
        balance: NonceBalance::deserialize(&data)?.balance,
    }))
}

fn native_account(daemon: &str, address: &str, topo: i64) -> Result<Account, String> {
    query(daemon, address, &NATIVE, topo)?.ok_or_else(|| "native account is unregistered".into())
}

fn asset_account(
    daemon: &str,
    address: &str,
    scid: &[u8; 32],
    native: Account,
) -> Result<Account, String> {
    if *scid == NATIVE {
        return Ok(native);
    }
    match query(daemon, address, scid, native.snapshot.topo)? {
        Some(mut asset) if asset.snapshot == native.snapshot => {
            asset.bits = asset.bits.max(native.bits);
            Ok(asset)
        }
        Some(_) => Err("asset and native balances came from different snapshots".into()),
        None => {
            let key: [u8; 33] = address_to_compressed(address)?
                .try_into()
                .map_err(|_| "invalid key length")?;
            Ok(Account {
                balance: ElGamal::new(decode_compressed(&key)?, base_g()),
                ..native
            })
        }
    }
}

fn sender_address(daemon: &str, sender: &[u8; 33]) -> Result<String, String> {
    let info = json_rpc(daemon, "DERO.GetInfo", json!({}));
    let testnet = info["result"]["testnet"]
        .as_bool()
        .ok_or("daemon did not identify the network")?;
    compressed_to_address_for_network(sender, !testnet)
}

pub(super) fn read_balance(
    daemon: &str,
    topo: i64,
    scid: &[u8; 32],
    sender: &[u8; 33],
    secret: &Fr,
) -> Result<Value, String> {
    let address = sender_address(daemon, sender)?;
    let account = asset_account(
        daemon,
        &address,
        scid,
        native_account(daemon, &address, topo)?,
    )?;
    let amount = decode_balance(&account.balance, secret, 44)?;
    Ok(
        json!({"address":address,"balance_atomic":amount,"scid":hex::encode(scid),
        "height":account.snapshot.height,"topoheight":account.snapshot.topo,"blockhash":hex::encode(account.snapshot.block)}),
    )
}

fn addresses(daemon: &str, scid: &[u8; 32]) -> Result<Vec<String>, String> {
    let reply = json_rpc(
        daemon,
        "DERO.GetRandomAddress",
        json!({"scid":hex::encode(scid)}),
    );
    let row = reply
        .get("result")
        .ok_or_else(|| format!("ring lookup failed: {}", reply["error"]))?;
    if row["status"] != "OK" {
        return Err(format!("ring lookup failed: {}", row["status"]));
    }
    match row.get("address") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| e.to_string()),
    }
}

pub(super) fn rings(
    daemon: &str,
    transfers: &[Transfer],
    sender: &[u8; 33],
    destination: Option<&str>,
    secret: &Fr,
    size: usize,
) -> Result<(Snapshot, usize, Vec<Vec<RingMember>>), String> {
    let address = sender_address(daemon, sender)?;
    let anchor = native_account(daemon, &address, -1)?.snapshot;
    let mut rings = Vec::new();
    let mut max_bits = 0;
    for transfer in transfers {
        let native_addresses = addresses(daemon, &NATIVE)?;
        let mut members = vec![(address.clone(), *sender)];
        if let Some(dest) = destination {
            let key: [u8; 33] = address_to_compressed(dest)?
                .try_into()
                .map_err(|_| "invalid recipient key")?;
            if key == *sender {
                return Err("recipient must differ from sender".into());
            }
            members.push((dest.to_owned(), key));
        }
        let candidates = if transfer.scid == NATIVE {
            Vec::new()
        } else {
            addresses(daemon, &transfer.scid)?
        };
        for addr in candidates.iter().chain(&native_addresses) {
            if members.len() == size {
                break;
            }
            let key: [u8; 33] = address_to_compressed(addr)?
                .try_into()
                .map_err(|_| "invalid ring key")?;
            if members.iter().all(|(_, k)| *k != key) {
                members.push((addr.clone(), key));
            }
        }
        if members.len() != size {
            return Err(format!("need {size} distinct registered members"));
        }
        let mut ring = Vec::with_capacity(size);
        for (addr, key) in members {
            let native = native_account(daemon, &addr, anchor.topo)?;
            if native.snapshot != anchor {
                return Err("ring balances came from different snapshots".into());
            }
            let acc = asset_account(daemon, &addr, &transfer.scid, native)?;
            max_bits = max_bits.max(acc.bits);
            let balance_decoded = if key == *sender {
                decode_balance(&acc.balance, secret, 44)?
            } else {
                0
            };
            ring.push(RingMember {
                public_key: key,
                balance: acc.balance,
                balance_decoded,
            });
        }
        rings.push(ring);
    }
    Ok((anchor, max_bits + 9, rings))
}
