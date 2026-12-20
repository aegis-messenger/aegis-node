"""Persistent SQLite storage for Ed25519-signed X3DH/PQXDH PreKeyBundles."""
import json
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .ledger import HEX, NET, encode, require

MAX_PREKEY_ACCOUNTS = 2048
MAX_OPKS_PER_ACCOUNT = 100


class PreKeyStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS prekeys (
                address TEXT PRIMARY KEY,
                bundle TEXT NOT NULL,
                opks TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                signature TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        self.db.commit()

    def close(self):
        with self.lock:
            self.db.close()

    def count(self) -> int:
        with self.lock:
            row = self.db.execute("SELECT COUNT(*) FROM prekeys").fetchone()
            return int(row[0]) if row else 0

    def publish(self, payload: dict) -> dict:
        require(isinstance(payload, dict), "invalid prekey payload")
        addr = payload.get("address")
        bundle = payload.get("bundle")
        opks = payload.get("oneTimePreKeys", [])
        ts = payload.get("timestamp")
        sig = payload.get("signature")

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

        now = time.time()
        with self.lock:
            existing = self.db.execute(
                "SELECT timestamp FROM prekeys WHERE address = ?", (addr,)
            ).fetchone()
            if existing is not None:
                require(ts >= int(existing[0]), "stale prekey bundle timestamp")
            elif self.count() >= MAX_PREKEY_ACCOUNTS:
                self.db.execute(
                    "DELETE FROM prekeys WHERE address = ("
                    "SELECT address FROM prekeys ORDER BY updated_at ASC LIMIT 1)"
                )
            self.db.execute(
                """
                INSERT INTO prekeys(address, bundle, opks, timestamp, signature, updated_at)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    bundle=excluded.bundle,
                    opks=excluded.opks,
                    timestamp=excluded.timestamp,
                    signature=excluded.signature,
                    updated_at=excluded.updated_at
                """,
                (addr, json.dumps(bundle), json.dumps(opks), ts, sig, now),
            )
            self.db.commit()
        return {"ok": True, "address": addr, "opkCount": len(opks)}

    def fetch(self, addr: str) -> dict:
        require(isinstance(addr, str) and HEX.fullmatch(addr), "invalid address")
        with self.lock:
            row = self.db.execute(
                "SELECT bundle, opks, timestamp, signature FROM prekeys WHERE address = ?",
                (addr,),
            ).fetchone()
            require(row is not None, "prekey bundle not found")
            bundle = json.loads(row[0])
            opks = json.loads(row[1])
            opk = opks.pop(0) if opks else None
            if opk is not None:
                self.db.execute(
                    "UPDATE prekeys SET opks = ? WHERE address = ?",
                    (json.dumps(opks), addr),
                )
                self.db.commit()
            return {
                "address": addr,
                "bundle": bundle,
                "oneTimePreKey": opk,
                "remainingOpks": len(opks),
                "timestamp": int(row[2]),
                "signature": row[3],
            }
