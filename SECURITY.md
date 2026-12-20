# Security Policy & Responsible Disclosure

## Supported Versions
- `aegis-client` `1.0.x` (GNU AGPLv3)
- `aegis-node` `1.0.x` (GNU AGPLv3)

## Cryptographic & Hardening Guarantees
1. **1:1 Direct Messaging:** `libsignal-protocol v0.99.4` (PQXDH: X25519 + ML-KEM-1024 + Double Ratchet + 60-digit symmetric Safety Numbers) via Rust FFI.
2. **Group Messaging:** OpenMLS (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`).
3. **Metadata Resistance:** Fixed-bucket traffic padding (`256B–64KiB`), sealed-sender ephemeral X25519 envelopes, Tor/SOCKS5/obfs4 routing, zero access logging on archive nodes.
4. **Anti-Sybil & Anti-DoS:** Hashed Email/Phone OTP attestation (`SHA-256(pepper || contact)`), per-IP sliding-window rate limiter, bounded deep-reorg protection (`--max-reorg`).
5. **Plugin Isolation:** Capability-based Dart Plugin SDK with zero access to private keys, recovery phrases, or encrypted stores.

## Audit Status
Aegis 1.0.0 is an open-source testnet release (`aegis-lab-1`) awaiting an independent third-party cryptographic audit. Do not rely on it for life-safety or nation-state threat models prior to completion of a public audit.

## Reporting a Vulnerability
Please open a private GitHub Security Advisory on `aegis-messenger/aegis-client` or `aegis-messenger/aegis-node` with reproduction steps and impact assessment.
