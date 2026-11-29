// SPDX-License-Identifier: BSD-3-Clause
//
//! Rust wallet: derive keys from recovery words, build a real NORMAL
//! transfer, and broadcast it to the daemon. End-to-end proof that the
//! Rust implementation can spend on a live DERO network.

use ark_bn254::Fr;
use ark_ec::PrimeGroup;
use ark_ff::PrimeField;

use dero_crypto::curve::encode_compressed;

use dero_crypto::hash_to_point::base_g;
use dero_crypto::mnemonics::words_to_key;
use dero_crypto::rpc_addr::address_to_compressed;
use dero_crypto::rpc_args::{
    ArgValue, Argument, Arguments, DATA_HASH, DATA_STRING, DATA_UINT64, SC_ACTION, SC_CODE,
};
use dero_crypto::tx_builder::{build_transaction, RingMember, Transfer};

#[derive(Debug, Default)]
struct ScOptions {
    deposit: Option<u64>,
    ring: Option<usize>,
    args: Vec<(String, ArgValue)>,
}

fn sc_options(tokens: &[String], call: bool) -> Result<ScOptions, String> {
    let mut opts = ScOptions::default();
    let mut pairs = tokens.chunks_exact(2);
    for pair in &mut pairs {
        let value = &pair[1];
        match pair[0].as_str() {
            "--sc-deposit" if opts.deposit.is_none() => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("deposit requires unsigned atomic units".into());
                }
                opts.deposit = Some(value.parse().map_err(|_| "deposit exceeds u64")?);
            }
            "--ringsize" if opts.ring.is_none() => {
                opts.ring = Some(match value.as_str() {
                    "2" => 2,
                    "4" => 4,
                    _ => return Err("SC ring size must be 2 or 4".into()),
                });
            }
            "--arg" if call => {
                let (key, raw) = value
                    .split_once('=')
                    .filter(|(k, _)| !k.is_empty())
                    .ok_or("expected --arg name=value")?;
                let lower = key.to_ascii_lowercase();
                let text = ["token", "scid", "hash", "id", "maker", "taker", "addr"]
                    .iter()
                    .any(|s| lower.contains(s));
                let val = if text {
                    ArgValue::Str(raw.into())
                } else {
                    raw.parse::<u64>()
                        .map(ArgValue::U64)
                        .unwrap_or_else(|_| ArgValue::Str(raw.into()))
                };
                opts.args.push((key.into(), val));
            }
            _ => return Err(format!("unknown or repeated SC option {}", pair[0])),
        }
    }
    if !pairs.remainder().is_empty() {
        return Err("SC option requires a value".into());
    }
    Ok(opts)
}

fn balance_height(options: &[String]) -> Result<i64, &'static str> {
    match options {
        [] => Ok(-1),
        [flag, value] if flag == "--topoheight" => value
            .parse::<i64>()
            .ok()
            .filter(|height| *height >= 0)
            .ok_or("expected a nonnegative topoheight"),
        _ => Err("expected --balance [--topoheight N] <daemon>"),
    }
}

fn read_balance(
    daemon: &str,
    requested: i64,
    sender: &[u8; 33],
    secret: &Fr,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let info = json_rpc(daemon, "DERO.GetInfo", json!({}));
    let testnet = info["result"]["testnet"]
        .as_bool()
        .ok_or("daemon did not identify the network")?;
    let address = dero_crypto::rpc_addr::compressed_to_address_for_network(sender, !testnet)?;
    let reply = json_rpc(
        daemon,
        "DERO.GetEncryptedBalance",
        json!({
            "address": address, "scid": "0".repeat(64), "topoheight": requested,
        }),
    );
    let row = reply
        .get("result")
        .ok_or_else(|| format!("balance query failed: {}", reply["error"]))?;
    let topo = row["topoheight"]
        .as_i64()
        .filter(|h| *h >= 0)
        .ok_or("missing balance topoheight")?;
    if requested >= 0 && requested != topo {
        return Err("daemon returned a different topoheight".into());
    }
    let height = row["height"].as_u64().ok_or("missing block height")?;
    let blockhash = row["blockhash"]
        .as_str()
        .ok_or("missing balance block hash")?;
    let mut hash = [0u8; 32];
    hex::decode_to_slice(blockhash, &mut hash).map_err(|_| "invalid balance block hash")?;
    let raw = hex::decode(row["data"].as_str().ok_or("missing encrypted balance")?)
        .map_err(|e| e.to_string())?;
    let ciphertext = dero_crypto::balance_serdes::NonceBalance::deserialize(&raw)?.balance;
    let amount = dero_crypto::wallet::decode_balance(&ciphertext, secret, 44)?;
    Ok(
        json!({"address":address, "balance_atomic":amount, "height":height,
              "topoheight":topo, "blockhash":hex::encode(hash)}),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let reading = args.get(2).is_some_and(|arg| arg == "--balance");
    if args.len() < 4 || (!reading && args.len() < 5) {
        eprintln!("usage: wallet.exe <words> <dest> <amount> <daemon>");
        eprintln!("       wallet.exe <words|-> --balance [--topoheight N] <daemon>");
        eprintln!("       wallet.exe <words|-> --sc-install <code> [--ringsize 2|4] [--sc-deposit atomic] <daemon>");
        eprintln!("       wallet.exe <words|-> --sc-call <scid> <entrypoint> [--arg k=v] [--ringsize 2|4] [--sc-deposit atomic] <daemon>");
        std::process::exit(1);
    }
    // "-" keeps recovery words out of process arguments.
    let mut stdin_words = String::new();
    let words = if args[1] == "-" {
        std::io::stdin()
            .read_line(&mut stdin_words)
            .expect("read recovery words");
        stdin_words.trim()
    } else {
        &args[1]
    };
    let daemon = args.last().unwrap().clone();
    let seed = words_to_key(
        &words
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
    .expect("words_to_key");
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = seed[31 - i];
    }
    let secret = Fr::from_le_bytes_mod_order(&le);
    let sender_comp = encode_compressed(&base_g().mul_bigint(secret.into_bigint()));
    if reading {
        let balance = balance_height(&args[3..args.len() - 1])
            .map_err(str::to_owned)
            .and_then(|height| read_balance(&daemon, height, &sender_comp, &secret));
        match balance {
            Ok(value) => println!("{value}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
        return;
    }
    let sc_install = args.len() >= 5 && args[2] == "--sc-install";
    let sc_call = args.len() >= 6 && args[2] == "--sc-call";
    let burn = args.len() >= 5 && args[2] == "--burn";
    let dest = if sc_install || sc_call {
        String::new()
    } else if burn {
        args[3].clone()
    } else {
        args[2].clone()
    };
    let amount: u64 = if sc_install || sc_call {
        0
    } else if burn {
        args[4].parse().expect("amount")
    } else {
        args[3].parse().expect("amount")
    };
    // --sc-call <scid> <entrypoint> [--arg k=v ...] <daemon>
    let (sc_scid, sc_entrypoint) = if sc_call {
        (args[3].clone(), args[4].clone())
    } else {
        (String::new(), String::new())
    };
    let sc_code = if sc_install {
        args[3].clone()
    } else {
        String::new()
    };
    let options = if sc_call || sc_install {
        let start = if sc_call { 5 } else { 4 };
        sc_options(&args[start..args.len() - 1], sc_call).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        })
    } else {
        ScOptions::default()
    };
    let sc_args = options.args;
    let ring_size = options
        .ring
        .unwrap_or(if sc_install || sc_call { 4 } else { 8 });
    println!("sender:   {}", hex::encode(&sender_comp[..16]));

    // 2. fetch a ring from the daemon (GetRandomAddress)
    let ring_addrs: Vec<String> = json_rpc(
        &daemon,
        "DERO.GetRandomAddress",
        serde_json::json!({"scid":"0".repeat(64)}),
    )
    .get("result")
    .and_then(|r| r.get("address"))
    .and_then(|a| a.as_array())
    .map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    })
    .unwrap_or_default();
    let first_addr = ring_addrs
        .first()
        .expect("daemon returned no registered addresses");
    let self_addr = dero_crypto::rpc_addr::compressed_to_address_for_network(
        &sender_comp,
        !first_addr.starts_with("deto1"),
    )
    .expect("sender address");
    let dest_for_ring = if sc_install || sc_call {
        ring_addrs
            .iter()
            .find(|a| address_to_compressed(a).is_ok_and(|key| key != sender_comp))
            .expect("need a second registered ring member")
            .clone()
    } else {
        dest.clone()
    };
    let mut ring_members = vec![self_addr.clone(), dest_for_ring.clone()];
    for a in ring_addrs {
        if ring_members.len() == ring_size {
            break;
        }
        let Ok(key) = address_to_compressed(&a) else {
            continue;
        };
        if ring_members
            .iter()
            .all(|m| address_to_compressed(m).is_ok_and(|k| k != key))
        {
            ring_members.push(a);
        }
    }
    if ring_members.len() != ring_size {
        eprintln!("need {ring_size} distinct registered members");
        std::process::exit(1);
    }
    let dest = dest_for_ring; // the 0-value destination for SC installs

    // 3. fetch encrypted balances + roothash from the daemon
    //    (at the resolved topoheight, matching the roothash snapshot)
    let eb0 = json_rpc(
        &daemon,
        "DERO.GetEncryptedBalance",
        serde_json::json!({"address": ring_members[0], "scid": "0".repeat(64), "topoheight": -1}),
    );
    let snapshot = eb0
        .get("result")
        .expect("sender is not registered at this daemon");
    let topoheight = snapshot["topoheight"]
        .as_i64()
        .expect("missing account topoheight");
    let blockhash = snapshot["blockhash"]
        .as_str()
        .expect("missing snapshot block hash");
    let blid: [u8; 32] = hex::decode(blockhash)
        .expect("block hash")
        .try_into()
        .expect("block hash length");
    let height = snapshot["height"]
        .as_u64()
        .expect("missing snapshot height");
    let root = snapshot["treehash"].as_str().expect("missing balance root");
    let roothash: [u8; 32] = hex::decode(root)
        .expect("balance root")
        .try_into()
        .expect("balance root length");
    let mut max_bits = 0;
    let mut ring = Vec::new();
    for addr in &ring_members {
        let eb = json_rpc(
            &daemon,
            "DERO.GetEncryptedBalance",
            serde_json::json!({
                "address":addr, "scid":"0".repeat(64), "topoheight":topoheight
            }),
        );
        let res = eb.get("result").expect("registered member balance");
        if res["blockhash"] != blockhash
            || res["treehash"] != root
            || res["topoheight"] != topoheight
        {
            eprintln!("ring balances came from different snapshots");
            std::process::exit(1);
        }
        let bits = res["bits"]
            .as_u64()
            .filter(|b| *b > 0 && *b <= 230)
            .expect("valid balance lookup width");
        max_bits = max_bits.max(bits as usize);
        let raw = hex::decode(res["data"].as_str().expect("missing encrypted balance"))
            .expect("balance hex");
        let balance = dero_crypto::balance_serdes::NonceBalance::deserialize(&raw)
            .expect("native encrypted balance")
            .balance;
        ring.push(RingMember {
            public_key: address_to_compressed(addr)
                .expect("address")
                .try_into()
                .unwrap(),
            balance,
            balance_decoded: 0,
        });
    }

    // the sender's DECRYPTED balance — decode it locally from the encrypted
    // balance with our secret (BSGS; no daemon wallet needed)
    let self_balance = match dero_crypto::wallet::decode_balance(&ring[0].balance, &secret, 44) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("decode self balance: {e}");
            std::process::exit(1);
        }
    };
    ring[0].balance_decoded = self_balance;
    println!("self decrypted balance: {}", self_balance);
    // Native TransferPayload0 adds six spare depth bits, then three on the first build.
    let max_bits = max_bits + 9;
    let transfers = vec![Transfer {
        destination: dest.clone(),
        amount,
        burn: if burn {
            amount
        } else {
            options.deposit.unwrap_or(0)
        },
        scid: [0u8; 32],
        payload_rpc: Vec::new(),
    }];
    // SC install: SC_ACTION = 1 (SC_INSTALL), SC_CODE = the source.
    // SC call:   SC_ACTION = 0 (SC_CALL), SC_ID (hash) + entrypoint (string)
    //            + optional --arg k=v (Uint64) arguments
    let scdata = if sc_install {
        Arguments(vec![
            Argument {
                name: SC_ACTION.to_string(),
                data_type: DATA_UINT64,
                value: ArgValue::U64(1),
            },
            Argument {
                name: SC_CODE.to_string(),
                data_type: DATA_STRING,
                value: ArgValue::Str(sc_code.clone()),
            },
        ])
    } else if sc_call {
        let mut scid32 = [0u8; 32];
        let scid_hex = sc_scid.trim_start_matches("0x");
        let scid_bytes = hex::decode(scid_hex).expect("scid hex");
        if scid_bytes.len() != 32 {
            eprintln!("SCID must be 32 bytes");
            std::process::exit(1);
        }
        scid32.copy_from_slice(&scid_bytes);
        let mut args = vec![
            Argument {
                name: SC_ACTION.to_string(),
                data_type: DATA_UINT64,
                value: ArgValue::U64(0),
            },
            Argument {
                name: "SC_ID".to_string(),
                data_type: DATA_HASH,
                value: ArgValue::Hash(scid32),
            },
            Argument {
                name: "entrypoint".to_string(),
                data_type: DATA_STRING,
                value: ArgValue::Str(sc_entrypoint.clone()),
            },
        ];
        // user-supplied SC arguments (the contract's parameters)
        for (k, v) in &sc_args {
            let (dt, val) = match v {
                ArgValue::U64(u) => (DATA_UINT64, ArgValue::U64(*u)),
                ArgValue::Str(s) => (DATA_STRING, ArgValue::Str(s.clone())),
                other => (DATA_STRING, other.clone()),
            };
            args.push(Argument {
                name: k.clone(),
                data_type: dt,
                value: val,
            });
        }
        Arguments(args)
    } else {
        Arguments::default()
    };
    if burn {
        println!("BURN tx: {amount} atomic to {dest}");
    }
    if options.deposit.is_some_and(|n| n > self_balance) {
        eprintln!("SC deposit exceeds available balance");
        std::process::exit(1);
    }
    // Go restricts install IDs at both ends. Rebuild with another valid ring
    // ordering and pointer width before submission, as its wallet does.
    let rings = [ring];
    let mut attempt = 0;
    let tx = loop {
        let mut random = [0u8; 16_384];
        getrandom::getrandom(&mut random).expect("OS proof randomness");
        let sender_slot = if sc_install { attempt % 2 } else { 0 };
        let bits = max_bits + (attempt / 2) * 8;
        if bits >= 240 || attempt >= 40 {
            eprintln!("could not build a permitted install identifier");
            std::process::exit(1);
        }
        let tx = build_transaction(
            &transfers,
            &rings,
            sender_slot,
            1 - sender_slot,
            &blid,
            height,
            &scdata,
            &roothash,
            bits,
            0,
            &secret,
            &random,
        )
        .expect("build_transaction");
        let id = tx.get_hash(tx.payloads[0].statement.bpp());
        if !sc_install || (id[0] >= 0x80 && id[31] >= 0x80) {
            break tx;
        }
        attempt += 1;
    };
    let bpp = tx.payloads[0].statement.bpp();
    let txid = hex::encode(tx.get_hash(bpp));
    if !dero_crypto::tx_builder::self_verify(&tx) {
        eprintln!("local proof verification failed");
        std::process::exit(1);
    }
    let blob = hex::encode(tx.serialize(bpp));
    let mut response = json_rpc(
        &daemon,
        "DERO.SendRawTransaction",
        serde_json::json!({"tx_as_hex":blob}),
    );
    if response["error"]["code"].as_i64() == Some(-32601) {
        response = json_rpc(&daemon, "DERO.SubmitTX", serde_json::json!({"blob":blob}));
    }
    if response["result"]["status"] != "OK" || response["result"]["txid"] != txid {
        eprintln!("transaction was not accepted: {response}");
        std::process::exit(1);
    }
    println!("txid: {txid}");
}

fn json_rpc(daemon: &str, method: &str, params: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({"jsonrpc": "2.0", "id": 0, "method": method});
    if !params.as_object().is_some_and(|fields| fields.is_empty()) {
        body["params"] = params;
    }
    let body_str = body.to_string();
    use std::io::{Read, Write};
    let mut client = std::net::TcpStream::connect(daemon).expect("connect");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    // HTTP/1.0 and close delimit the complete reply, including large Go responses.
    let req = format!("POST /json_rpc HTTP/1.0\r\nHost: {daemon}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_str}", body_str.len());
    client.write_all(req.as_bytes()).expect("write request");
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .expect("read daemon response");
    let body = response
        .windows(4)
        .position(|x| x == b"\r\n\r\n")
        .expect("missing HTTP headers")
        + 4;
    serde_json::from_slice(&response[body..]).expect("daemon JSON response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_balance_requires_one_exact_nonnegative_topoheight() {
        assert_eq!(balance_height(&[]), Ok(-1));
        let args = |n: &str| vec!["--topoheight".to_string(), n.to_string()];
        assert_eq!(balance_height(&args("0")), Ok(0));
        assert_eq!(
            balance_height(&args("9007199254740993")),
            Ok(9007199254740993)
        );
        assert!(balance_height(&args("-1")).is_err());
        assert!(balance_height(&args("1.2")).is_err());
        assert!(balance_height(&["--topoheight".into()]).is_err());
    }
    fn parse(items: &[&str]) -> Result<ScOptions, String> {
        sc_options(
            &items.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            true,
        )
    }

    #[test]
    fn deposit_and_ring_options_accept_exact_units_without_changing_defaults() {
        let empty = parse(&[]).unwrap();
        assert_eq!(empty.deposit, None);
        assert_eq!(empty.ring, None);
        let options = parse(&[
            "--arg",
            "exp=8",
            "--ringsize",
            "2",
            "--sc-deposit",
            "9007199254740993",
        ])
        .unwrap();
        assert_eq!(options.deposit, Some(9_007_199_254_740_993));
        assert_eq!(options.ring, Some(2));
        assert_eq!(options.args, [("exp".to_string(), ArgValue::U64(8))]);
        for value in ["-1", "0.1", "1e6", "18446744073709551616"] {
            assert!(parse(&["--sc-deposit", value]).is_err());
        }
        assert!(parse(&["--ringsize", "3"]).is_err());
        assert!(parse(&["--sc-deposit"]).is_err());
        assert!(parse(&["--sc-deposit", "1", "--sc-deposit", "2"]).is_err());
    }
}
