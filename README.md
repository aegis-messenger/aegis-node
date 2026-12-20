# Aegis Node 1.0.0

Decentralized proof-of-work archive node, WebSocket `/ws` relay, and Ed25519-verified X3DH/PQXDH PreKey directory for the [Aegis Messenger](https://aegis-messenger.github.io/) ecosystem.

- **Client repository:** https://github.com/aegis-messenger/aegis-client
- **Official Nodes Directory:** https://github.com/aegis-messenger/official-nodes
- **Bots & plugin ecosystem:** https://github.com/aegis-messenger/aegis-bots
- **License:** GNU AGPLv3 ([LICENSE](LICENSE))

> **Security notice:** Aegis 1.0.0 is an open-source decentralized prototype pending an independent third-party security audit.

## Quick start (local 2-node network)

```bash
python3 -m venv .aegis-venv
. .aegis-venv/bin/activate
pip install -r requirements.txt
python -m node --data .aegis-a --port 8787 --mine 2 --peer http://127.0.0.1:8788
```

In a second terminal:
```bash
.aegis-venv/bin/python -m node --data .aegis-b --port 8788 --peer http://127.0.0.1:8787 --disk-mb 1024 --upload-mib-hour 256
```

## API v1

All HTTP routes are also available over WebSocket `/ws` and under `/v1/*`:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/v1/info` | Node version (`1.0.0`), features (`ws`, `prekeys-v1`, `mls-v1`, `signal-v1`), height, tip |
| `GET` | `/v1/headers/{start}` | Paginated block headers |
| `GET` | `/v1/block/{height}` | Full block with encrypted payload |
| `GET` | `/v1/balance/{addr}` | Testnet coin balance |
| `GET` / `POST` | `/v1/relay[/{topic}]` | Ephemeral encrypted relay envelopes |
| `POST` | `/v1/submit` | Mine and publish signed transaction |
| `POST` | `/v1/prekeys` | Publish Ed25519-signed X3DH/PQXDH PreKeyBundle + OPKs |
| `GET` | `/v1/prekeys/{addr}` | Fetch signed PreKeyBundle and pop 1 OPK |
| `GET` | `/ws` | Persistent WebSocket transport + live `tip` push notifications |

## Test

```bash
python3 -m unittest discover -s tests -v
```
