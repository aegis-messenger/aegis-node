"""Small testnet replica challenge. Parameters are intentionally affordable on a laptop."""
import base64
import hashlib
import json
from pathlib import Path

PIECE = 1024
MIN_SOURCE = 16 * PIECE
PERIOD = 8


def sha(data):
    return hashlib.sha256(data).digest()


def pieces(data):
    parts = [data[i:i+PIECE].ljust(PIECE, b'\0') for i in range(0, len(data), PIECE)]
    return parts + [bytes(PIECE)] * ((1 << (len(parts)-1).bit_length()) - len(parts))


def tree(parts):
    levels = [[sha(b'L' + part) for part in parts]]
    while len(levels[-1]) > 1:
        row = levels[-1]
        levels.append([sha(b'N' + row[i] + row[i+1]) for i in range(0,len(row),2)])
    return levels


def label(owner, source, index, previous, plain):
    salt = sha(bytes.fromhex(owner + source) + index.to_bytes(4, 'big'))
    key = hashlib.scrypt(previous, salt=salt, n=1024, r=8, p=1, dklen=32)
    mask = hashlib.shake_256(key).digest(PIECE)
    return bytes(a ^ b for a,b in zip(plain,mask))


def replica(owner, source, raw):
    result = []
    previous = bytes(32)
    for i, plain in enumerate(pieces(raw)):
        part = label(owner, source, i, previous, plain)
        previous = sha(part)
        result.append(part)
    return result


def indices(anchor, owner, source, count):
    seed = sha(bytes.fromhex(anchor + owner + source))
    # Sample without replacement, including pairs of adjacent committed pieces.
    return sorted(range(count), key=lambda i: sha(seed + i.to_bytes(4,'big')))[:4]


def opening(parts, levels, i):
    path = []
    k = i
    for level in levels[:-1]:
        path.append(level[k ^ 1].hex())
        k //= 2
    return [base64.b64encode(parts[i]).decode(), path]


def make_proof(owner, source, anchor, raw, sealed):
    plain = pieces(raw)
    levels = tree(sealed)
    return [[base64.b64encode(plain[i]).decode(), opening(sealed,levels,i),
             opening(sealed,levels,i-1) if i else None] for i in indices(anchor,owner,source,len(plain))]


def unpack(proof, index, depth, root):
    data, path = proof
    if len(path) != depth:
        raise ValueError('bad Merkle path')
    part = base64.b64decode(data, validate=True)
    if len(part) != PIECE:
        raise ValueError('bad replica piece')
    node = sha(b'L'+part)
    for sibling in path:
        other = bytes.fromhex(sibling)
        if len(other) != 32:
            raise ValueError('bad sibling')
        node = sha(b'N' + (other+node if index & 1 else node+other))
        index //= 2
    if node.hex() != root:
        raise ValueError('replica commitment mismatch')
    return part


def verify(owner, source, anchor, root, hashes, proof):
    expected = indices(anchor,owner,source,len(hashes))
    if not isinstance(proof,list) or len(proof)!=len(expected):
        raise ValueError('bad storage challenge')
    for i,(plain,cur,prev) in zip(expected,proof):
        raw = base64.b64decode(plain,validate=True)
        if sha(raw)!=hashes[i]:
            raise ValueError('source block mismatch')
        depth = len(hashes).bit_length()-1
        previous = sha(unpack(prev,i-1,depth,root)) if i else bytes(32)
        sealed = unpack(cur,i,depth,root)
        if sealed!=label(owner,source,i,previous,raw):
            raise ValueError('replica does not belong to claimant')


def operate(chain, key, directory:Path):
    from .ledger import LOCK, signed
    owner = chain.miner
    with LOCK:
        sources = list(chain.state.sources)
    for source in sources:
        with LOCK:
            native_height, _, _ = chain.state.sources[source]
            entry = chain.state.pledges.get((owner,source))
            if entry is not None and chain.state.challenge(owner,source) is None:
                continue
            raw = base64.b64decode(chain.block(native_height)[1][5])
        path = directory / (source + '.replica')
        if not path.exists():
            used = sum(p.stat().st_size for p in directory.glob('*.replica'))
            if used + len(pieces(raw))*PIECE + chain.path.stat().st_size > chain.limit:
                return
            sealed = replica(owner,source,raw)
            tmp = path.with_suffix('.next')
            tmp.write_bytes(b''.join(sealed))
            tmp.replace(path)
        else:
            data = path.read_bytes()
            sealed = [data[i:i+PIECE] for i in range(0,len(data),PIECE)]
        with LOCK:
            if entry is None:
                chain.mine(signed(key,'pledge',source,tree(sealed)[-1][0].hex()))
            else:
                challenge = chain.state.challenge(owner,source)
                if challenge is None:
                    continue
                epoch, anchor = challenge
                proof = make_proof(owner,source,anchor,raw,sealed)
                chain.mine(signed(key,'prove',source,json.dumps([epoch,proof],separators=(',',':'))))
        return
