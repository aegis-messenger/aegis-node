"""Pay a test wallet from the local miner. The private key stays on this machine."""
import argparse
import json
from pathlib import Path
from urllib.request import Request, urlopen
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .ledger import HEX, encode, require, signed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recipient")
    parser.add_argument("--amount", type=int, default=5000)
    parser.add_argument("--data", type=Path, default=Path(".aegis-node"))
    parser.add_argument("--node", default="http://127.0.0.1:8787")
    args = parser.parse_args()
    require(bool(HEX.fullmatch(args.recipient)) and args.amount>0, "invalid recipient or amount")
    key=Ed25519PrivateKey.from_private_bytes((args.data / "miner.key").read_bytes())
    tx=signed(key,"pay",args.recipient,str(args.amount))
    req=Request(args.node.rstrip("/")+"/submit",data=encode(tx),headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=12) as res:
        print(json.load(res)["id"])


if __name__=="__main__":
    main()
