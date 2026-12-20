import argparse
import json
import logging
import os
import select
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ledger import FREE_PUBLICATION_VERSION, EMPTY, GENESIS, HEX, LOCK, NET, Ledger, digest, encode, require, signed, validate_header

NODE_VERSION = "1.0.0"
LIMIT = 300_000
PAGE = 128
MAX_PREKEY_ACCOUNTS = 1024
MAX_OPKS_PER_ACCOUNT = 100


def wallet(directory):
    file = directory / "miner.key"
    if not file.exists():
        key = Ed25519PrivateKey.generate()
        with open(file, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            stream.write(key.private_bytes_raw())
    return Ed25519PrivateKey.from_private_bytes(file.read_bytes())


def fetch(peer, path):
    with urlopen(peer + path, timeout=8) as response:
        data = response.read(LIMIT+1)
        require(len(data) <= LIMIT, "oversize response")
        return json.loads(data)


def sync(chain, peer):
    height = fetch(peer, "/info")["height"]
    with LOCK:
        ours = chain.headers.copy()
    if height <= len(ours):
        return
    # Find the last shared header, then page the competing suffix.
    lo, hi = 0, len(ours)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fetch(peer, f"/headers/{mid}")[0] == ours[mid-1]:
            lo = mid
        else:
            hi = mid-1
    common = lo
    parent = digest(ours[lo-1]) if lo else GENESIS
    # Bound memory per attempt. A deep reorganisation is staged on disk.
    import tempfile
    with tempfile.TemporaryFile() as staging:
        for i in range(common+1, height+1):
            block = fetch(peer, f"/block/{i}")
            validate_header(block[0], i, parent)
            require(block[0][3] == digest(block[1]), "body mismatch")
            parent = digest(block[0])
            require(staging.tell() + len(encode(block)) <= chain.limit, "fork exceeds disk budget")
            staging.write(encode(block) + b"\n")
        staging.seek(0)
        class Suffix:
            def __len__(self):
                return height - common
            def __iter__(self):
                return (json.loads(row) for row in staging)
        chain.adopt(common, Suffix())


class Archive(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, chain, mib_hour):
        self.chain = chain
        self.budget = mib_hour * 1024**2
        self.started = time.monotonic()
        self.sent = 0
        self.relay = {}
        self.prekeys = {}
        super().__init__(address, API)


class API(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def log_message(self, fmt, *args):
        pass  # Avoid a persistent log of clients and requested records.

    def response(self, value, status=200):
        body = encode(value)
        with LOCK:
            server = self.server
            if time.monotonic() - server.started >= 3600:
                server.started, server.sent = time.monotonic(), 0
            if server.budget and server.sent + len(body) > server.budget:
                status, body = 429, b'{"error":"hourly bandwidth budget reached"}'
            else:
                server.sent += len(body)
        return status, body

    def reply(self, value, status=200):
        status, body = self.response(value, status)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_route(self, path):
        route = path.strip("/").split("/")
        if route and route[0] == "v1":
            route = route[1:]
        chain = self.server.chain
        with LOCK:
            if route == ["info"]:
                result = {
                    "network": NET,
                    "nodeVersion": NODE_VERSION,
                    "apiVersion": 1,
                    "blockVersion": FREE_PUBLICATION_VERSION,
                    "features": ["ws", "prekeys-v1", "mls-v1", "signal-v1"],
                    "height": len(chain.headers),
                    "miner": chain.miner,
                    "rewardAddress": chain.reward_address,
                    "tip": chain.tip,
                }
            elif len(route) == 2 and route[0] == "headers":
                start = int(route[1])
                require(start >= 1, "invalid height")
                result = chain.headers[start-1:start-1+PAGE]
            elif len(route) == 2 and route[0] == "block":
                result = chain.block(int(route[1]))
            elif len(route)==2 and route[0]=="relay" and HEX.fullmatch(route[1]):
                now = time.monotonic()
                result = [tx for expires,tx in self.server.relay.values()
                          if expires>now and tx[4]==route[1] and digest(tx) not in chain.state.seen][-4:]
            elif len(route) == 2 and route[0] == "balance" and HEX.fullmatch(route[1]):
                result = chain.state.balances[route[1]]
            elif len(route) == 2 and route[0] == "prekeys" and HEX.fullmatch(route[1]):
                entry = self.server.prekeys.get(route[1])
                require(entry is not None, "prekey bundle not found")
                opk = entry["opks"].pop(0) if entry["opks"] else None
                result = {
                    "address": route[1],
                    "bundle": entry["bundle"],
                    "oneTimePreKey": opk,
                    "remainingOpks": len(entry["opks"]),
                    "timestamp": entry["timestamp"],
                    "signature": entry["signature"],
                }
            else:
                raise ValueError("unknown route")
        return result

    def write_route(self, path, tx):
        clean_path = path[3:] if path.startswith("/v1/") else path
        require(clean_path in {"/submit", "/relay", "/prekeys"}, "unknown route")
        if clean_path == "/prekeys":
            require(isinstance(tx, dict), "invalid prekey payload")
            addr = tx.get("address")
            bundle = tx.get("bundle")
            opks = tx.get("oneTimePreKeys", [])
            ts = tx.get("timestamp")
            sig = tx.get("signature")
            require(isinstance(addr, str) and HEX.fullmatch(addr), "invalid address")
            require(isinstance(bundle, dict) and len(encode(bundle)) <= 8192, "invalid prekey bundle")
            require(isinstance(opks, list) and len(opks) <= MAX_OPKS_PER_ACCOUNT, "invalid oneTimePreKeys")
            require(type(ts) is int and ts > 0, "invalid timestamp")
            require(isinstance(sig, str) and len(sig) == 128, "invalid signature")
            try:
                sig_bytes = bytes.fromhex(sig)
                pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr))
                pub.verify(sig_bytes, encode([NET, "prekeys", addr, ts, bundle, opks]))
            except (ValueError, InvalidSignature) as exc:
                raise ValueError("prekey signature verification failed") from exc
            with LOCK:
                while len(self.server.prekeys) >= MAX_PREKEY_ACCOUNTS and addr not in self.server.prekeys:
                    self.server.prekeys.pop(next(iter(self.server.prekeys)))
                self.server.prekeys[addr] = {
                    "bundle": bundle,
                    "opks": list(opks),
                    "timestamp": ts,
                    "signature": sig,
                }
            return {"ok": True, "address": addr, "opkCount": len(opks)}
        require(tx != EMPTY, "local mining only")
        if clean_path == "/relay":
            require(len(encode(tx))<60000 and isinstance(tx,list) and len(tx)==7 and tx[1]=="put","invalid relay envelope")
            with LOCK:
                chain=self.server.chain
                chain.state.effects(tx,chain.reward_address)
                while len(self.server.relay)>=256:
                    self.server.relay.pop(next(iter(self.server.relay)))
                self.server.relay[digest(tx)]=(time.monotonic()+120,tx)
            return {"id":digest(tx)}
        else:
            return {"id": self.server.chain.mine(tx)}

    def do_GET(self):
        if self.path == "/ws":
            self.websocket()
            return
        try:
            self.reply(self.read_route(self.path))
        except (ValueError, TypeError) as exc:
            self.reply({"error": str(exc)}, 400)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            require(0 < length <= LIMIT, "bad request size")
            self.reply(self.write_route(self.path, json.loads(self.rfile.read(length))))
        except (ValueError, TypeError, RecursionError, IndexError, KeyError) as exc:
            self.reply({"error": str(exc)}, 400)

    def websocket(self):
        from wsproto import WSConnection, ConnectionType
        from wsproto.events import AcceptConnection, CloseConnection, Ping, TextMessage, BytesMessage
        from wsproto.utilities import LocalProtocolError, RemoteProtocolError
        if self.headers.get("Origin"):
            self.reply({"error": "Native archive client required"}, 403)
            return
        ws = WSConnection(ConnectionType.SERVER)
        self.close_connection = True
        try:
            headers = [(k.encode("ascii"), v.encode("latin-1")) for k, v in self.headers.items()]
            ws.initiate_upgrade_connection(headers, "/ws")
            list(ws.events())
            self.wfile.write(ws.send(AcceptConnection()))
        except (ValueError, LocalProtocolError, RemoteProtocolError):
            self.reply({"error": "WebSocket upgrade required"}, 400)
            return
        self.connection.settimeout(45)
        parts = bytearray()
        last_read = time.monotonic()
        tip = self.server.chain.tip
        try:
            while time.monotonic() - last_read < 45:
                with LOCK:
                    current = self.server.chain.tip
                if current != tip:
                    tip = current
                    status, notice = self.response({"event": "tip", "tip": tip})
                    if status != 200:
                        self.wfile.write(ws.send(CloseConnection(code=1008, reason="Bandwidth budget reached")))
                        return
                    self.wfile.write(ws.send(TextMessage(data=notice.decode())))
                if not select.select([self.connection], [], [], 0.5)[0]:
                    continue
                data = self.rfile.read1(16384)
                if not data:
                    return
                last_read = time.monotonic()
                ws.receive_data(data)
                for event in ws.events():
                    if isinstance(event, CloseConnection):
                        self.wfile.write(ws.send(event.response()))
                        return
                    if isinstance(event, Ping):
                        self.wfile.write(ws.send(event.response()))
                    if isinstance(event, BytesMessage):
                        self.wfile.write(ws.send(CloseConnection(code=1003, reason="JSON text required")))
                        return
                    if isinstance(event, TextMessage):
                        parts.extend(event.data.encode("utf-8"))
                        if len(parts) > LIMIT + 256:
                            self.wfile.write(ws.send(CloseConnection(code=1009, reason="Request too large")))
                            return
                        if event.message_finished:
                            request_id = None
                            try:
                                req = json.loads(parts)
                                require(isinstance(req, dict) and type(req.get("id")) is int, "invalid request")
                                request_id = req["id"]
                                path = req["path"]
                                require(isinstance(path, str) and len(path) <= 128, "invalid path")
                                value = self.write_route(path, req["body"]) if "body" in req else self.read_route(path)
                                status, body = self.response(value)
                            except (ValueError, TypeError, RecursionError, IndexError, KeyError) as exc:
                                status, body = self.response({"error": str(exc)}, 400)
                            parts.clear()
                            reply = encode({"id": request_id, "status": status, "data": json.loads(body)})
                            self.wfile.write(ws.send(TextMessage(data=reply.decode())))
        except (OSError, LocalProtocolError, RemoteProtocolError):
            return


def main():
    parser = argparse.ArgumentParser(description="Aegis archive and test coin miner")
    parser.add_argument("--data", type=Path, default=Path(".aegis-node"))
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--peer", action="append", default=[])
    parser.add_argument("--mine", type=int, default=0, help="empty PoW blocks at startup")
    parser.add_argument("--reward-address", default=os.environ.get("AEGIS_REWARD_ADDRESS") or None,
                        help="Aegis account that receives new block rewards (default: local miner)")
    parser.add_argument("--fund", metavar="PUBLIC_KEY", help="send test coins from this miner at startup")
    parser.add_argument("--amount", type=int, default=5000)
    parser.add_argument("--disk-mb", type=int, default=1024)
    parser.add_argument("--upload-mib-hour", type=int, default=1024)
    parser.add_argument("--store", action="store_true", help="seal archival replicas and answer testnet challenges")
    parser.add_argument("--mine-seconds", type=float, default=0, help="interval for periodic empty PoW blocks")
    args = parser.parse_args()
    if args.reward_address is not None and not HEX.fullmatch(args.reward_address):
        parser.error("reward address must be a 64-character lowercase hex public key")
    args.data.mkdir(parents=True, exist_ok=True)
    key = wallet(args.data)
    chain = Ledger(args.data / "chain.sqlite", key.public_key().public_bytes_raw().hex(), args.disk_mb,
                   reward_address=args.reward_address)
    for _ in range(args.mine):
        chain.mine(EMPTY)
    if args.fund:
        chain.mine(signed(key, "pay", args.fund, str(args.amount)))
    server = Archive((args.listen, args.port), chain, args.upload_mib_hour)
    peers = [p.rstrip("/") for p in args.peer]
    for peer in peers:
        require(urlparse(peer).scheme in {"http", "https"} and urlparse(peer).hostname, "invalid peer")
    def follow():
        while True:
            for peer in peers:
                try:
                    sync(chain, peer)
                except (ValueError, KeyError, IndexError, TypeError, OSError) as exc:
                    logging.warning("peer unavailable or invalid: %s", exc)
            time.sleep(2)
    def operate():
        from .storage import operate as prove
        next_block = time.monotonic() + args.mine_seconds
        while True:
            try:
                if args.mine_seconds>0 and time.monotonic()>=next_block:
                    chain.mine(EMPTY)
                    next_block = time.monotonic()+args.mine_seconds
                if args.store:
                    prove(chain,key,args.data)
            except (ValueError,OSError) as exc:
                logging.warning("mining: %s",exc)
            time.sleep(2)
    if args.store or args.mine_seconds>0:
        threading.Thread(target=operate,daemon=True).start()
    if peers:
        threading.Thread(target=follow, daemon=True).start()
    print(f"Aegis testnet {server.server_address}, miner {chain.miner}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
