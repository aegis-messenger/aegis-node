import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from node.__main__ import Archive
from node.ledger import EMPTY, Ledger, encode


class AuthOtpTests(unittest.TestCase):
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

    def test_email_and_phone_otp_prevents_duplicate_sybil_accounts(self):
        alice = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        bob = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()

        req = self._post(
            "/v1/auth/request",
            {"channel": "phone", "contact": "+1 415 555 0199", "address": alice},
        )
        self.assertTrue(req["ok"])
        code = req["devCode"]

        # Wrong code fails
        with self.assertRaises(HTTPError) as ctx:
            self._post(
                "/v1/auth/verify",
                {"channel": "phone", "contact": "+14155550199", "address": alice, "code": "000000" if code != "000000" else "111111"},
            )
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

        # Correct code verifies and issues Ed25519 attestation
        res = self._post(
            "/v1/auth/verify",
            {"channel": "phone", "contact": "+14155550199", "address": alice, "code": code},
        )
        self.assertTrue(res["verified"])
        self.assertEqual(len(res["attestation"]), 128)

        st = self._get(f"/v1/auth/status/{alice}")
        self.assertTrue(st["verified"])
        self.assertIn("phone", st["channels"])

        # Second account cannot reuse the same phone number (anti-Sybil)
        with self.assertRaises(HTTPError) as ctx2:
            self._post(
                "/v1/auth/request",
                {"channel": "phone", "contact": "+14155550199", "address": bob},
            )
        self.assertEqual(ctx2.exception.code, 400)
        ctx2.exception.close()


if __name__ == "__main__":
    unittest.main()
