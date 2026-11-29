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
#[path = "wallet/asset.rs"]
mod asset;
use dero_crypto::rpc_args::{
    ArgValue, Argument, Arguments, DATA_HASH, DATA_STRING, DATA_UINT64, SC_ACTION, SC_CODE,
};
use dero_crypto::tx_builder::{build_with_positions, RingMember, Transfer};

#[derive(Debug, Default)]
struct ScOptions {
    deposit: Option<u64>,
    fees: Option<u64>,
    assets: Vec<([u8; 32], u64)>,
    ring: Option<usize>,
    args: Vec<(String, ArgValue)>,
}

fn atomic(value: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned atomic units".into());
    }
    value.parse().map_err(|_| "amount exceeds u64".into())
}

fn sc_options(tokens: &[String]) -> Result<ScOptions, String> {
    let mut opts = ScOptions::default();
    let mut pairs = tokens.chunks_exact(2);
    for pair in &mut pairs {
        let value = &pair[1];
        match pair[0].as_str() {
            "--fees" if opts.fees.is_none() => {
                opts.fees = Some(atomic(value)?);
            }
            "--sc-deposit" if opts.deposit.is_none() => {
                opts.deposit = Some(atomic(value)?);
            }
            "--asset-deposit" => {
                let (id, n) = value.split_once('=').ok_or("expected SCID=atomic")?;
                let id = asset::hash(id)?;
                if id == asset::NATIVE || opts.assets.iter().any(|(key, _)| *key == id) {
                    return Err("asset deposit requires a distinct non-native SCID".into());
                }
                opts.assets.push((id, atomic(n)?));
            }
            "--ringsize" if opts.ring.is_none() => {
                opts.ring = Some(match value.as_str() {
                    "2" => 2,
                    "4" => 4,
                    _ => return Err("SC ring size must be 2 or 4".into()),
                });
            }
            "--arg" | "--arg-string" | "--arg-uint" => {
                let (key, raw) = value
                    .split_once('=')
                    .filter(|(k, _)| !k.is_empty())
                    .ok_or("expected --arg name=value")?;
                let lower = key.to_ascii_lowercase();
                let text = ["token", "scid", "hash", "id", "maker", "taker", "addr"]
                    .iter()
                    .any(|s| lower.contains(s));
                if [SC_ACTION, SC_CODE, "SC_ID", "entrypoint"].contains(&key)
                    || opts.args.iter().any(|(name, _)| name == key)
                {
                    return Err(format!("reserved or repeated argument: {key}"));
                }
                let val = if pair[0] == "--arg-uint" {
                    ArgValue::U64(atomic(raw)?)
                } else if pair[0] == "--arg-string" || text {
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

fn balance_options(options: &[String]) -> Result<(i64, [u8; 32]), String> {
    let mut topo = None;
    let mut asset = None;
    let mut pairs = options.chunks_exact(2);
    for pair in &mut pairs {
        match pair[0].as_str() {
            "--topoheight" if topo.is_none() => {
                topo = Some(
                    pair[1]
                        .parse::<i64>()
                        .ok()
                        .filter(|h| *h >= 0)
                        .ok_or("expected a nonnegative topoheight")?,
                );
            }
            "--scid" if asset.is_none() => asset = Some(asset::hash(&pair[1])?),
            _ => return Err(format!("unknown or repeated balance option {}", pair[0])),
        }
    }
    if !pairs.remainder().is_empty() {
        return Err("balance option requires a value".into());
    }
    Ok((topo.unwrap_or(-1), asset.unwrap_or(asset::NATIVE)))
}

fn deposits(opts: &ScOptions) -> Vec<([u8; 32], u64)> {
    let mut legs = opts.assets.clone();
    if opts.deposit.is_some() || legs.is_empty() {
        legs.insert(0, (asset::NATIVE, opts.deposit.unwrap_or(0)));
    } else {
        legs.push((asset::NATIVE, 0));
    }
    legs
}

// Ring sizes are powers of two. Sampling the two opposite-parity slots this
// way gives each permitted ordered pair the same probability.
fn witness_positions(size: usize, random: [u8; 2]) -> [usize; 2] {
    let sender = usize::from(random[0]) & (size - 1);
    let receiver = (usize::from(random[1]) & (size - 2)) | ((sender & 1) ^ 1);
    [sender, receiver]
}

fn distinct_positions(rings: &[Vec<RingMember>]) -> Result<Vec<[usize; 2]>, String> {
    let mut used = std::collections::HashSet::new();
    let mut positions = Vec::with_capacity(rings.len());
    for ring in rings {
        let size = ring.len();
        let mut seed = [0; 2];
        getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
        let [s, r] = witness_positions(size, seed);
        let start = s * (size / 2) + r / 2;
        let choices = size * (size / 2);
        // The protocol derives r from the ordered keys, state root, and sender.
        // A second payload at this root must therefore use a different key order.
        let chosen = (0..choices)
            .find_map(|offset| {
                let index = (start + offset) % choices;
                let sender = index / (size / 2);
                let recipient = 2 * (index % (size / 2)) + ((sender & 1) ^ 1);
                let mut decoys = ring[2..].iter();
                let order: Vec<_> = (0..size)
                    .map(|slot| {
                        if slot == sender {
                            ring[0].public_key
                        } else if slot == recipient {
                            ring[1].public_key
                        } else {
                            decoys.next().unwrap().public_key
                        }
                    })
                    .collect();
                used.insert(order).then_some([sender, recipient])
            })
            .ok_or("too few distinct asset rings; choose a larger ring size")?;
        positions.push(chosen);
    }
    Ok(positions)
}

fn fail<T>(error: String) -> T {
    eprintln!("{error}");
    std::process::exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let reading = args.get(2).is_some_and(|arg| arg == "--balance");
    if args.len() < 4 || (!reading && args.len() < 5) {
        eprintln!("usage: wallet.exe <words> <dest> <amount> <daemon>");
        eprintln!("       wallet.exe <words|-> --balance [--topoheight N] [--scid hex] <daemon>");
        eprintln!("       wallet.exe <words|-> --sc-install <code> [--fees atomic] [--ringsize 2|4] [--sc-deposit atomic] [--asset-deposit scid=atomic] [--arg-string k=v] [--arg-uint k=n] <daemon>");
        eprintln!("       wallet.exe <words|-> --sc-call <scid> <entrypoint> [--arg k=v] [--fees atomic] [--ringsize 2|4] [--sc-deposit atomic] [--asset-deposit scid=atomic] [--arg-string k=v] [--arg-uint k=n] <daemon>");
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
        let balance = balance_options(&args[3..args.len() - 1]).and_then(|(height, scid)| {
            asset::read_balance(&daemon, height, &scid, &sender_comp, &secret)
        });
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
        sc_options(&args[start..args.len() - 1]).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        })
    } else {
        ScOptions::default()
    };
    let ring_size = options
        .ring
        .unwrap_or(if sc_install || sc_call { 4 } else { 8 });
    let transfers: Vec<Transfer> = deposits(&options)
        .into_iter()
        .map(|(scid, deposit)| Transfer {
            destination: dest.clone(),
            amount,
            burn: if burn { amount } else { deposit },
            scid,
            payload_rpc: Vec::new(),
        })
        .collect();
    let destination = if sc_install || sc_call {
        None
    } else {
        Some(dest.as_str())
    };
    let (anchor, max_bits, rings) = asset::rings(
        &daemon,
        &transfers,
        &sender_comp,
        destination,
        &secret,
        ring_size,
    )
    .unwrap_or_else(fail);
    // SC install: SC_ACTION = 1 (SC_INSTALL), SC_CODE = the source.
    // SC call:   SC_ACTION = 0 (SC_CALL), SC_ID (hash) + entrypoint (string)
    //            + optional --arg k=v (Uint64) arguments
    let mut scdata = if sc_install {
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
        Arguments(vec![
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
        ])
    } else {
        Arguments::default()
    };
    for (name, value) in options.args {
        let data_type = match value {
            ArgValue::U64(_) => DATA_UINT64,
            _ => DATA_STRING,
        };
        scdata.0.push(Argument {
            name,
            data_type,
            value,
        });
    }
    if burn {
        println!("BURN tx: {amount} atomic to {dest}");
    }
    // Go restricts install IDs at both ends. Rebuild with another valid ring
    // ordering and pointer width before submission, as its wallet does.
    let mut attempt = 0;
    let tx = loop {
        let mut random = vec![0u8; dero_crypto::tx_builder::PROOF_RANDOM_BYTES * transfers.len()];
        getrandom::getrandom(&mut random).expect("OS proof randomness");
        let positions = distinct_positions(&rings).unwrap_or_else(fail);
        let bits = max_bits + (attempt / 2) * 8;
        if bits >= 240 || attempt >= 40 {
            eprintln!("could not build a permitted install identifier");
            std::process::exit(1);
        }
        let tx = build_with_positions(
            &transfers,
            &rings,
            &positions,
            &anchor.block,
            anchor.height,
            &scdata,
            &anchor.root,
            bits,
            options.fees.unwrap_or(0),
            &secret,
            &random,
        )
        .unwrap_or_else(fail);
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
        assert_eq!(balance_options(&[]), Ok((-1, asset::NATIVE)));
        let args = |n: &str| vec!["--topoheight".to_string(), n.to_string()];
        assert_eq!(balance_options(&args("0")), Ok((0, asset::NATIVE)));
        assert_eq!(
            balance_options(&args("9007199254740993")),
            Ok((9007199254740993, asset::NATIVE))
        );
        assert!(balance_options(&args("-1")).is_err());
        assert!(balance_options(&args("1.2")).is_err());
        assert!(balance_options(&["--topoheight".into()]).is_err());
    }
    fn parse(items: &[&str]) -> Result<ScOptions, String> {
        sc_options(&items.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn contract_fee_override_accepts_exact_unsigned_units_once() {
        assert_eq!(parse(&[]).unwrap().fees, None);
        assert_eq!(parse(&["--fees", "0"]).unwrap().fees, Some(0));
        assert_eq!(
            parse(&["--fees", "18446744073709551615"]).unwrap().fees,
            Some(u64::MAX)
        );
        for args in [
            &["--fees"][..],
            &["--fees", "-1"],
            &["--fees", "2.5"],
            &["--fees", "18446744073709551616"],
            &["--fees", "10", "--fees", "20"],
        ] {
            assert!(parse(args).is_err());
        }
    }

    #[test]
    fn every_opposite_parity_witness_pair_is_reachable() {
        for size in [2, 4, 8] {
            let pairs = (0..size as u8)
                .flat_map(|a| (0..size as u8).map(move |b| witness_positions(size, [a, b])))
                .collect::<std::collections::HashSet<_>>();
            assert_eq!(pairs.len(), size * size / 2);
            assert!(pairs.iter().all(|[a, b]| a % 2 != b % 2));
        }
    }

    #[test]
    fn two_assets_sharing_a_two_member_ring_use_distinct_orders() {
        let ring = || {
            [1, 2]
                .map(|i| RingMember {
                    public_key: [i; 33],
                    balance: dero_crypto::elgamal::ElGamal::new(base_g(), base_g()),
                    balance_decoded: 0,
                })
                .into_iter()
                .collect()
        };
        let chosen = distinct_positions(&[ring(), ring()]).unwrap();
        assert_ne!(chosen[0], chosen[1]);
        assert!(distinct_positions(&[ring(), ring(), ring()]).is_err());
    }

    #[test]
    fn asset_fee_leg_and_typed_constructor_arguments() {
        let asset = [0x11; 32];
        let deposit = format!("{}=10000", hex::encode(asset));
        let zero_string = format!("tb={}", "0".repeat(64));
        let opts = parse(&[
            "--asset-deposit",
            &deposit,
            "--arg-string",
            &zero_string,
            "--arg-uint",
            "mo=9984",
        ])
        .unwrap();
        assert_eq!(deposits(&opts), [(asset, 10000), (asset::NATIVE, 0)]);
        assert_eq!(opts.args[0].1, ArgValue::Str("0".repeat(64)));
        assert_eq!(opts.args[1].1, ArgValue::U64(9984));
        assert_eq!(
            deposits(&parse(&["--asset-deposit", &deposit, "--sc-deposit", "20000"]).unwrap()),
            [(asset::NATIVE, 20000), (asset, 10000)]
        );
        assert!(parse(&["--asset-deposit", &deposit, "--asset-deposit", &deposit]).is_err());
        assert!(parse(&["--asset-deposit", &format!("{}=1", "0".repeat(64))]).is_err());
        assert!(parse(&["--arg-uint", "mo=-1"]).is_err());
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
