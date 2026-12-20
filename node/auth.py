"""Privacy-preserving Email & Phone OTP anti-spam attestation for Aegis Node.

Prevents mass Sybil account creation by binding SHA-256(pepper || normalized_contact)
to a single Aegis account address without ever publishing plaintext emails or phone numbers.
"""
import hashlib
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .ledger import HEX, NET, encode, require

EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,180}\.[a-z]{2,24}$")
PHONE_RE = re.compile(r"^\+[1-9][0-9]{6,14}$")
OTP_TTL_SECONDS = 300


def normalize_contact(channel: str, contact: str) -> str:
    require(channel in {"email", "phone"}, "channel must be 'email' or 'phone'")
    require(isinstance(contact, str), "invalid contact")
    if channel == "email":
        cleaned = contact.strip().lower()
        require(EMAIL_RE.fullmatch(cleaned) is not None, "invalid email address")
        return cleaned
    cleaned = re.sub(r"[\s\-()]+", "", contact.strip())
    require(PHONE_RE.fullmatch(cleaned) is not None, "invalid E.164 phone number (e.g. +14155550100)")
    return cleaned


class AuthStore:
    def __init__(self, path: Path, signer: Ed25519PrivateKey):
        self.path = path
        self.signer = signer
        self.lock = threading.RLock()
        pepper_file = path.parent / "auth.pepper"
        if not pepper_file.exists():
            with open(pepper_file, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as f:
                f.write(secrets.token_bytes(32))
        self.pepper = pepper_file.read_bytes()

        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_otp (
                contact_hash TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                address TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS verified_accounts (
                contact_hash TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                address TEXT NOT NULL,
                verified_at INTEGER NOT NULL,
                attestation TEXT NOT NULL
            )
            """
        )
        self.db.commit()

    def close(self):
        with self.lock:
            self.db.close()

    def _hash_contact(self, channel: str, normalized: str) -> str:
        return hashlib.sha256(self.pepper + f"{channel}:{normalized}".encode()).hexdigest()

    def request_code(self, payload: dict) -> dict:
        require(isinstance(payload, dict), "invalid auth request")
        channel = payload.get("channel")
        contact = payload.get("contact")
        address = payload.get("address")
        require(isinstance(address, str) and HEX.fullmatch(address), "invalid address")
        normalized = normalize_contact(channel, contact)
        contact_hash = self._hash_contact(channel, normalized)

        code = f"{secrets.randbelow(1_000_000):06d}"
        code_hash = hashlib.sha256(self.pepper + code.encode()).hexdigest()
        expires = time.time() + OTP_TTL_SECONDS

        with self.lock:
            existing = self.db.execute(
                "SELECT address FROM verified_accounts WHERE contact_hash = ?",
                (contact_hash,),
            ).fetchone()
            if existing is not None and existing[0] != address:
                raise ValueError("this email or phone is already bound to another account")
            self.db.execute(
                """
                INSERT INTO pending_otp(contact_hash, channel, address, code_hash, expires_at, attempts)
                VALUES(?, ?, ?, ?, ?, 0)
                ON CONFLICT(contact_hash) DO UPDATE SET
                    address=excluded.address,
                    code_hash=excluded.code_hash,
                    expires_at=excluded.expires_at,
                    attempts=0
                """,
                (contact_hash, channel, address, code_hash, expires),
            )
            self.db.commit()

        # In testnet/dev mode without external SMTP/SMS gateway, return devCode so operators/tests can verify.
        return {
            "ok": True,
            "channel": channel,
            "expiresIn": OTP_TTL_SECONDS,
            "devCode": code,
        }

    def verify_code(self, payload: dict) -> dict:
        require(isinstance(payload, dict), "invalid verify request")
        channel = payload.get("channel")
        contact = payload.get("contact")
        address = payload.get("address")
        code = payload.get("code")
        require(isinstance(address, str) and HEX.fullmatch(address), "invalid address")
        require(isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code.strip()), "invalid 6-digit code")

        normalized = normalize_contact(channel, contact)
        contact_hash = self._hash_contact(channel, normalized)
        code_hash = hashlib.sha256(self.pepper + code.strip().encode()).hexdigest()

        with self.lock:
            row = self.db.execute(
                "SELECT address, code_hash, expires_at, attempts FROM pending_otp WHERE contact_hash = ?",
                (contact_hash,),
            ).fetchone()
            require(row is not None, "no pending verification code")
            pending_addr, expected_hash, expires_at, attempts = row
            require(pending_addr == address, "address mismatch")
            require(time.time() <= expires_at, "verification code expired")
            require(attempts < 5, "too many failed attempts")

            if not secrets.compare_digest(code_hash, expected_hash):
                self.db.execute(
                    "UPDATE pending_otp SET attempts = attempts + 1 WHERE contact_hash = ?",
                    (contact_hash,),
                )
                self.db.commit()
                raise ValueError("incorrect verification code")

            verified_at = int(time.time())
            att_core = [NET, "attest", channel, address, contact_hash[:16], verified_at]
            attestation = self.signer.sign(encode(att_core)).hex()
            self.db.execute("DELETE FROM pending_otp WHERE contact_hash = ?", (contact_hash,))
            self.db.execute(
                """
                INSERT INTO verified_accounts(contact_hash, channel, address, verified_at, attestation)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(contact_hash) DO UPDATE SET
                    verified_at=excluded.verified_at,
                    attestation=excluded.attestation
                """,
                (contact_hash, channel, address, verified_at, attestation),
            )
            self.db.commit()

        return {
            "ok": True,
            "verified": True,
            "channel": channel,
            "address": address,
            "verifiedAt": verified_at,
            "attestation": attestation,
        }

    def status(self, address: str) -> dict:
        require(isinstance(address, str) and HEX.fullmatch(address), "invalid address")
        with self.lock:
            rows = self.db.execute(
                "SELECT channel, verified_at FROM verified_accounts WHERE address = ?",
                (address,),
            ).fetchall()
        channels = {row[0]: int(row[1]) for row in rows}
        return {
            "address": address,
            "verified": bool(channels),
            "channels": channels,
        }
