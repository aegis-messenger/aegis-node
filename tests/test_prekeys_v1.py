import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from node.__main__ import Archive
from node.ledger import EMPTY, NET, Ledger, encode


class NodeApiV1Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        miner = Ed25519PrivateKey.generate()
        self.chain = Ledger(
            Path(self.tmp.name) / "chain.sqlite",
            miner.public_key().public_bytes_raw().hex(),
            64,
        )
        self.chain.mine(EMPTY)
        self.server = Archive(("127.0.0.1", 0), self.chain, 1024)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.chain.db.close()
        self.tmp.cleanup()

    def _get(self, path):
        with urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return json.loads(r.read())

    def _post(self, path, payload):
        req = Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=encode(payload),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def test_v1_info_exposes_version_and_features(self):
        info = self._get("/v1/info")
        self.assertEqual(info["nodeVersion"], "1.1.0")
        self.assertEqual(info["apiVersion"], 1)
        self.assertIn("ws", info["features"])
        self.assertIn("prekeys-v1", info["features"])
        self.assertIn("signal-v1", info["features"])
        self.assertEqual(info["height"], 1)

    def test_prekey_bundle_publish_fetch_opk_pop_and_signature_check(self):
        key = Ed25519PrivateKey.generate()
        addr = key.public_key().public_bytes_raw().hex()
        bundle = {
            "identityKey": "ab" * 32,
            "signedPreKeyId": 1,
            "signedPreKey": "cd" * 32,
            "signedPreKeySig": "ef" * 64,
        }
        opks = [{"id": 10, "pub": "11" * 32}, {"id": 11, "pub": "22" * 32}]
        ts = 1766220000
        sig = key.sign(encode([NET, "prekeys", addr, ts, bundle, opks])).hex()

        res = self._post(
            "/v1/prekeys",
            {
                "address": addr,
                "bundle": bundle,
                "oneTimePreKeys": opks,
                "timestamp": ts,
                "signature": sig,
            },
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["opkCount"], 2)

        first = self._get(f"/v1/prekeys/{addr}")
        self.assertEqual(first["oneTimePreKey"]["id"], 10)
        self.assertEqual(first["remainingOpks"], 1)

        second = self._get(f"/v1/prekeys/{addr}")
        self.assertEqual(second["oneTimePreKey"]["id"], 11)
        self.assertEqual(second["remainingOpks"], 0)

        third = self._get(f"/v1/prekeys/{addr}")
        self.assertIsNone(third["oneTimePreKey"])

        # Tampered signature must be rejected
        with self.assertRaises(HTTPError) as ctx:
            self._post(
                "/v1/prekeys",
                {
                    "address": addr,
                    "bundle": bundle,
                    "oneTimePreKeys": opks,
                    "timestamp": ts + 1,
                    "signature": sig,
                },
            )
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

    def test_health_and_sqlite_prekey_persistence_across_restart(self):
        key = Ed25519PrivateKey.generate()
        addr = key.public_key().public_bytes_raw().hex()
        bundle = {"identityKey": "aa" * 32, "signedPreKeyId": 7}
        opks = [{"id": 1, "pub": "bb" * 32}]
        ts = 1766220100
        sig = key.sign(encode([NET, "prekeys", addr, ts, bundle, opks])).hex()
        self._post(
            "/v1/prekeys",
            {
                "address": addr,
                "bundle": bundle,
                "oneTimePreKeys": opks,
                "timestamp": ts,
                "signature": sig,
            },
        )
        health = self._get("/v1/health")
        self.assertTrue(health["ok"])
        self.assertEqual(health["nodeVersion"], "1.1.0")
        self.assertEqual(health["prekeyAccounts"], 1)

        # Restart Archive on the same data directory and confirm SQLite prekeys survived
        self.server.shutdown()
        self.server.server_close()
        self.server = Archive(("127.0.0.1", 0), self.chain, 1024)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        fetched = self._get(f"/v1/prekeys/{addr}")
        self.assertEqual(fetched["bundle"]["signedPreKeyId"], 7)
        self.assertEqual(fetched["oneTimePreKey"]["id"], 1)

    def test_rate_limiter_enforces_429(self):
        self.server.limiter.max_per_minute = 2
        for _ in range(2):
            with self.assertRaises(HTTPError) as ctx:
                self._post("/v1/prekeys", {})
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
        with self.assertRaises(HTTPError) as ctx:
            self._post("/v1/prekeys", {})
        self.assertEqual(ctx.exception.code, 429)
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
