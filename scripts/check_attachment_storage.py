"""Measure hash-only attachment blocks against inline blocks using two local archives."""
import base64
import functools
import hashlib
import json
import os
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from node.ledger import Ledger, signed


def main():
    key = Ed25519PrivateKey.generate()
    miner = key.public_key().public_bytes_raw().hex()
    topic = hashlib.sha256(b"attachment experiment").hexdigest()
    cipher = AESGCM(AESGCM.generate_key(256))
    nonce = os.urandom(12)
    plain = os.urandom(1_700_000)
    sealed = nonce + cipher.encrypt(nonce, plain, None)
    reference = hashlib.sha256(sealed).hexdigest()

    with tempfile.TemporaryDirectory() as temp, ExitStack() as cleanup:
        root = Path(temp)
        def ledger(name):
            chain = Ledger(root / name, miner)
            cleanup.callback(chain.db.close)
            return chain

        def serve(folder):
            handler = functools.partial(SimpleHTTPRequestHandler, directory=folder)
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            cleanup.callback(server.server_close)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            cleanup.callback(server.shutdown)
            return server

        def fetch(server, digest):
            with urlopen(f"http://127.0.0.1:{server.server_port}/{digest}", timeout=5) as response:
                data = response.read(len(sealed) + 1)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("attachment digest mismatch")
            return data

        inline = ledger("inline.sqlite")
        baseline = inline.path.stat().st_size
        for offset in range(0, len(sealed), 96 * 1024):
            chunk = sealed[offset:offset + 96 * 1024]
            inline.mine(signed(key, "put", topic, base64.b64encode(chunk).decode()))

        origin = ledger("origin.sqlite")
        mirror = ledger("mirror.sqlite")
        origin.mine(signed(key, "put", topic, base64.b64encode(bytes.fromhex(reference)).decode()))
        mirror.adopt(0, [origin.block(1)])
        folders = [root / "origin-blobs", root / "mirror-blobs"]
        for folder in folders:
            folder.mkdir()
        (folders[0] / reference).write_bytes(sealed)
        primary, replica = map(serve, folders)
        (folders[1] / reference).write_bytes(fetch(primary, reference))
        primary.shutdown()
        primary.server_close()
        recovered_ref = base64.b64decode(mirror.block(1)[1][5]).hex()
        recovered = fetch(replica, recovered_ref)
        assert cipher.decrypt(recovered[:12], recovered[12:], None) == plain
        (folders[1] / reference).write_bytes(b"corrupt")
        try:
            fetch(replica, recovered_ref)
        except ValueError:
            pass
        else:
            raise AssertionError("corrupt attachment accepted")
        times = {}
        for chain in [inline, mirror]:
            start = time.perf_counter()
            reopened = Ledger(chain.path, miner)
            assert reopened.tip == chain.tip
            reopened.db.close()
            times[chain.path.name] = round(1000 * (time.perf_counter() - start), 2)
        print(json.dumps({"experiment": "two local HTTP blob stores, origin offline",
                          "inlineLedgerGrowthBytes": inline.path.stat().st_size - baseline,
                          "referenceLedgerGrowthBytes": mirror.path.stat().st_size - baseline,
                          "blobBytesPerReplica": len(sealed), "ledgerReplayMs": times}))


if __name__ == "__main__":
    main()
