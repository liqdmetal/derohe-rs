"""Replay the complete native SapWrap/SapAMM wire archive and compare Rust public RPC."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener

CLIENT = build_opener(ProxyHandler({}))


def rpc(port, method, **params):
    request = Request(f"http://127.0.0.1:{port}/json_rpc",
                      json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                      {"Content-Type":"application/json"})
    with CLIENT.open(request, timeout=10) as response:
        result = json.load(response)
    if "error" in result:
        raise ValueError(f"{method}: {result['error']}")
    return result["result"]


def run(args):
    wire_bytes = args.wire.read_bytes()
    wire = json.loads(wire_bytes)
    ref = json.loads(args.native.read_bytes())
    assert ref["pass"] and ref["input_sha256"] == hashlib.sha256(wire_bytes).hexdigest()
    rows = ref["blocks"]
    assert len(rows) == len(wire["blocks"]) >= 3 and len(wire["checks"]) >= 2
    paths = ["blockchain/hardcoded_sc/nameservice_updateable.bas", "dvm/hardcoded_sc/seamless_migration.bas"]
    codes = {format(i, "064x"): (args.go / path).read_bytes().decode() for i, path in enumerate(paths, 1)}
    miners = {r["height"]: r for r in ref["native_miner_reads"]}
    assert len(miners) == len(rows)
    tip = len(rows)-1
    class Archive(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, p = msg["method"], msg.get("params") or {}
            result = {"jsonrpc":"2.0","id":msg["id"]}
            try:
                if method == "DERO.GetInfo":
                    data = {"status":"OK","height":tip,"topoheight":tip,"network":"Simulator","testnet":True}
                elif method == "DERO.GetBlock":
                    data = wire["blocks"][p["height"]]
                elif method == "DERO.GetTransaction":
                    txid, = p["txs_hashes"]
                    data = wire["transactions"][txid]
                elif method == "DERO.GetSC" and p["topoheight"]==1:
                    data = {"status":"OK", "code":codes[p["scid"]]}
                elif method == "DERO.GetEncryptedBalance":
                    row = miners[p["topoheight"]]
                    assert p["address"] == row["address"]
                    data = row["native"]
                else:
                    raise KeyError(method)
                result["result"] = data
            except (KeyError, IndexError, ValueError) as err:
                result["error"]={"code":-32601,"message":str(err)}
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0), Archive)
    thread=threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="sap-asset-replay-") as tmp:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
            logpath=Path(tmp)/"node.log"
            with logpath.open("wb") as log:
                args_node=[str(args.node.resolve()),"--peer",f"http://127.0.0.1:{server.server_port}/json_rpc",
                           "--data-dir",str(Path(tmp)/"db"),"--port",str(port),"--p2p-port","0"]
                node=subprocess.Popen(args_node,cwd=tmp,stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                                      creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),
                                      env=dict(os.environ,NO_PROXY="localhost,127.0.0.1"))
                try:
                    end=time.monotonic()+40
                    while time.monotonic()<end and node.poll() is None:
                        try:
                            if rpc(port,"DERO.GetInfo")["topoheight"]==tip: break
                        except (OSError, ValueError): pass
                        time.sleep(.15)
                    else:
                        raise RuntimeError(logpath.read_text(errors="replace")[-1800:])
                    for row in rows:
                        h=row["height"]
                        b=rpc(port,"DERO.GetBlock",height=h)
                        assert b["blob"]==wire["blocks"][h]["blob"], h
                        assert json.loads(b["json"])["roothash"]==row["state_root"], h
                        expected = miners[h]
                        encrypted = rpc(port, "DERO.GetEncryptedBalance", address=expected["address"], topoheight=h)
                        for k in ("data","bits","registration","blockhash","treehash"):
                            assert encrypted[k] == expected["native"][k], (h,k)
                    account_reads = ref["asset_evidence"]["account_reads"]
                    assert account_reads
                    for account in account_reads:
                        expected=account["native"]
                        try:
                            actual=rpc(port, "DERO.GetEncryptedBalance", address=account["address"],
                                       scid=account["scid"], topoheight=account["height"])
                        except ValueError as err:
                            assert expected.get("error")=="Account Unregistered" and "Account Unregistered" in str(err)
                            continue
                        for k in ("status","scid","data","bits","registration","height","topoheight","blockhash","treehash"):
                            assert actual[k]==expected[k], (account["height"],account["scid"],k)
                    checked=0
                    for tid, tx in wire["transactions"].items():
                        actual=rpc(port,"DERO.GetTransaction",txs_hashes=[tid])
                        assert actual["txs_as_hex"]==tx["txs_as_hex"]
                        orig=tx["txs"][0]
                        if orig.get("ring"):
                            for k in ("ring","signer","block_height","valid_block"):
                                assert actual["txs"][0][k]==orig[k], (tid,k)
                            checked+=1
                    assert checked>=6
                    for check in wire["checks"]:
                        sc=rpc(port,"DERO.GetSC",scid=check["scid"],topoheight=check["height"],variables=True)
                        assert sc.get("balance",0)==check["balance"]
                        for asset, amount in check["balances"].items():
                            assert sc["balances"][asset] == amount, (check["height"], asset)
                        for k, v in check["stringkeys"].items():
                            assert sc["stringkeys"][k]==v, (check["height"],k)
                finally:
                    node.terminate(); node.wait(timeout=10)
    finally:
        server.shutdown(); server.server_close(); thread.join()
    report={"pass":True,"wire_sha256":ref["input_sha256"],"matched_heights":len(rows),
            "matched_miner_accounts":len(rows),"matched_wallet_account_reads":len(account_reads),
            "matched_bodies":len(wire["transactions"]),"matched_rings_and_signers":checked,
            "matched_contract_snapshots":len(wire["checks"]),"tip_hash":rows[-1]["block_hash"],
            "tip_state_root":rows[-1]["state_root"]}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    print(json.dumps(report))


if __name__=="__main__":
    if not __debug__: raise SystemExit("Run with Python assertions enabled")
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("wire","native","node","go","out"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())
