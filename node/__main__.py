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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .auth import AuthStore
from .ledger import FREE_PUBLICATION_VERSION, EMPTY, GENESIS, HEX, LOCK, NET, Ledger, digest, encode, require, signed, validate_header
from .prekeys import PreKeyStore
from .ratelimit import RateLimiter

NODE_VERSION = "1.0.0"
LIMIT = 300_000
PAGE = 128
DEFAULT_MAX_REORG = 64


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


def sync(chain, peer, max_reorg=DEFAULT_MAX_REORG):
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
    if max_reorg > 0 and len(ours) - common > max_reorg:
        raise ValueError(f"reorg depth {len(ours) - common} exceeds max_reorg {max_reorg}")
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

    def __init__(self, address, chain, mib_hour, prekeys_path=None, rate_limit_minute=120, signer=None):
        self.chain = chain
        self.budget = mib_hour * 1024**2
        self.started = time.monotonic()
        self.boot_time = time.monotonic()
        self.sent = 0
        self.relay = {}
        self.relay_seq = 0
        self.prekeys = PreKeyStore(prekeys_path or (chain.path.parent / "prekeys.sqlite"))
        self.auth = AuthStore(chain.path.parent / "auth.sqlite", signer or Ed25519PrivateKey.generate())
        self.limiter = RateLimiter(rate_limit_minute)
        super().__init__(address, API)

    def server_close(self):
        super().server_close()
        self.prekeys.close()
        self.auth.close()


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
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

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
                result = [tx for expires,_seq,tx in self.server.relay.values()
                          if expires>now and tx[4]==route[1] and digest(tx) not in chain.state.seen][-4:]
            elif len(route) == 2 and route[0] == "balance" and HEX.fullmatch(route[1]):
                result = chain.state.balances[route[1]]
            elif route == ["health"]:
                result = {
                    "ok": True,
                    "nodeVersion": NODE_VERSION,
                    "uptimeSeconds": int(time.monotonic() - self.server.boot_time),
                    "height": len(chain.headers),
                    "tip": chain.tip,
                    "prekeyAccounts": self.server.prekeys.count(),
                    "relayQueue": len(self.server.relay),
                }
            elif len(route) == 2 and route[0] == "prekeys" and HEX.fullmatch(route[1]):
                result = self.server.prekeys.fetch(route[1])
            elif len(route) == 3 and route[0] == "auth" and route[1] == "status" and HEX.fullmatch(route[2]):
                result = self.server.auth.status(route[2])
            else:
                raise ValueError("unknown route")
        return result

    def write_route(self, path, tx):
        clean_path = path[3:] if path.startswith("/v1/") else path
        require(clean_path in {"/submit", "/relay", "/prekeys", "/auth/request", "/auth/verify"}, "unknown route")
        if clean_path == "/auth/request":
            return self.server.auth.request_code(tx)
        if clean_path == "/auth/verify":
            return self.server.auth.verify_code(tx)
        if clean_path == "/prekeys":
            return self.server.prekeys.publish(tx)
        require(tx != EMPTY, "local mining only")
        if clean_path == "/relay":
            require(len(encode(tx))<60000 and isinstance(tx,list) and len(tx)==7 and tx[1]=="put","invalid relay envelope")
            with LOCK:
                chain=self.server.chain
                chain.state.effects(tx,chain.reward_address)
                while len(self.server.relay)>=256:
                    self.server.relay.pop(next(iter(self.server.relay)))
                self.server.relay_seq += 1
                self.server.relay[digest(tx)]=(time.monotonic()+120, self.server.relay_seq, tx)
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
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if not self.server.limiter.allow(client_ip):
            self.reply({"error": "rate limit exceeded"}, 429)
            return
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
        subscribed_topics: set[str] = set()
        last_relay_seq = self.server.relay_seq
        try:
            while time.monotonic() - last_read < 45:
                with LOCK:
                    current = self.server.chain.tip
                    new_relays = []
                    if subscribed_topics and self.server.relay_seq > last_relay_seq:
                        now = time.monotonic()
                        for expires, seq, tx in self.server.relay.values():
                            if seq > last_relay_seq and expires > now and tx[4] in subscribed_topics:
                                new_relays.append((seq, tx))
                        new_relays.sort(key=lambda item: item[0])
                        last_relay_seq = self.server.relay_seq
                if current != tip:
                    tip = current
                    status, notice = self.response({"event": "tip", "tip": tip})
                    if status != 200:
                        self.wfile.write(ws.send(CloseConnection(code=1008, reason="Bandwidth budget reached")))
                        return
                    self.wfile.write(ws.send(TextMessage(data=notice.decode())))
                for _seq, tx in new_relays:
                    status, notice = self.response({"event": "relay", "topic": tx[4], "tx": tx})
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
                                if "subscribe" in req:
                                    topics = req["subscribe"]
                                    require(isinstance(topics, list) and len(topics) <= 64, "invalid subscribe list")
                                    require(all(isinstance(t, str) and HEX.fullmatch(t) for t in topics), "invalid topic")
                                    subscribed_topics = set(topics)
                                    status, body = self.response({"subscribed": len(subscribed_topics)})
                                else:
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
    parser.add_argument("--max-reorg", type=int, default=DEFAULT_MAX_REORG, help="maximum allowed fork reorg depth")
    parser.add_argument("--rate-limit-minute", type=int, default=120, help="max POST requests per IP per minute (0 disables)")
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
    server = Archive(
        (args.listen, args.port),
        chain,
        args.upload_mib_hour,
        prekeys_path=args.data / "prekeys.sqlite",
        rate_limit_minute=args.rate_limit_minute,
        signer=key,
    )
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
