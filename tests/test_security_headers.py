import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from node.__main__ import Archive
from node.ledger import EMPTY, Ledger


class SecurityHeadersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        miner = Ed25519PrivateKey.generate()
        self.chain = Ledger(
            Path(self.tmp.name) / "chain.sqlite",
            miner.public_key().public_bytes_raw().hex(),
            64,
        )
        self.chain.mine(EMPTY)
        self.server = Archive(("127.0.0.1", 0), self.chain, 1024, signer=miner)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.chain.db.close()
        self.tmp.cleanup()

    def test_hardened_http_security_headers_present(self):
        with urlopen(f"http://127.0.0.1:{self.port}/v1/health", timeout=5) as r:
            self.assertEqual(r.headers.get("Cache-Control"), "no-store")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(r.headers.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(r.headers.get("Content-Security-Policy"), "default-src 'none'")
            self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")


if __name__ == "__main__":
    unittest.main()
