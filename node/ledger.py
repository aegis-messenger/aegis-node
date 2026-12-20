"""Consensus and durable archive for the Aegis local test network."""
import base64
import hashlib
import json
import re
import secrets
import sqlite3
import threading
from collections import Counter
from pathlib import Path
from . import storage

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NET = "aegis-lab-1"
GENESIS = hashlib.sha256(NET.encode()).hexdigest()
FREE_PUBLICATION_VERSION = 2
REWARD = 10000
MAX_BYTES = 192 * 1024
HEX = re.compile(r"[a-f0-9]{64}\Z")
EMPTY = ["1", "mine"]
LOCK = threading.RLock()


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


PROFILE_TOPIC = digest(["profiles", NET])
HANDLE = re.compile(r"[a-z][a-z0-9_]{2,31}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fee(size):
    return max(1, (size + 1023) // 1024)


def signed(key, kind, topic, data):
    core = [NET, kind, key.public_key().public_bytes_raw().hex(),
            secrets.token_hex(16), topic, data]
    return core + [key.sign(encode(core)).hex()]


def profile_fields(data):
    require(len(data) <= 2048, "profile too large")
    fields = json.loads(base64.b64decode(data, validate=True).decode("utf-8"))
    require(isinstance(fields, list) and len(fields) in (2, 4), "invalid profile")
    handle, name = fields[:2]
    bot = fields[2] if len(fields) == 4 else False
    archive = fields[3] if len(fields) == 4 else ""
    require(isinstance(handle, str) and (handle == "" or HANDLE.fullmatch(handle)), "invalid username")
    require(isinstance(name, str) and 1 <= len(name) <= 80 and name == name.strip()
            and not re.search(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]", name), "invalid display name")
    require(type(bot) is bool, "invalid bot flag")
    require(isinstance(archive, str) and (not bot or bool(HEX.fullmatch(archive))), "invalid bot archive")
    return handle, name


class State:
    def __init__(self):
        self.version = 1
        self.balances = Counter()
        self.seen = set()
        self.blocks = []
        self.sources = {}
        self.pledges = {}
        self.handles = {}
        self.account_handles = {}

    def challenge(self, owner, source):
        pledge = self.pledges.get((owner,source))
        if not pledge:
            return None
        height, _, last = pledge
        start = height + 2
        if len(self.blocks) < start:
            return None
        epoch = (len(self.blocks)-start) // storage.PERIOD
        if epoch <= last:
            return None
        return epoch, self.blocks[start + epoch*storage.PERIOD - 1]

    def effects(self, tx, miner, version=FREE_PUBLICATION_VERSION):
        require(bool(HEX.fullmatch(miner)), "invalid miner")
        delta = Counter({miner: REWARD})
        if tx == EMPTY:
            return delta
        require(isinstance(tx, list) and len(tx) == 7 and all(type(x) is str for x in tx), "bad transaction")
        net, kind, author, ticket, topic, data, sig = tx
        require(net == NET and bool(HEX.fullmatch(author)) and bool(HEX.fullmatch(topic)), "bad network or address")
        require(bool(re.fullmatch("[a-f0-9]{32}", ticket)), "bad transaction nonce")
        txid = digest(tx)
        require(txid not in self.seen, "already recorded")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(author)).verify(bytes.fromhex(sig), encode(tx[:-1]))
        except Exception as exc:
            raise ValueError("invalid signature") from exc
        if kind == "put":
            payload = base64.b64decode(data, validate=True)
            require(0 < len(payload) <= MAX_BYTES, "invalid payload size")
            cost = 0 if version == FREE_PUBLICATION_VERSION else fee(len(payload))
            delta[miner] += cost
        elif kind == "profile":
            require(topic == PROFILE_TOPIC, "invalid profile topic")
            handle, _ = profile_fields(data)
            require(not handle or self.handles.get(handle, author) == author, "username already taken")
            cost = 0 if version == FREE_PUBLICATION_VERSION else fee(len(base64.b64decode(data)))
            delta[miner] += cost
        elif kind == "pay":
            require(bool(re.fullmatch("[1-9][0-9]{0,14}", data)), "invalid payment")
            cost = int(data)
            delta[topic] += cost
        elif kind == "pledge":
            require(topic in self.sources and bool(HEX.fullmatch(data)), "unknown archive source or commitment")
            require((author,topic) not in self.pledges, "replica already registered")
            cost = 1
        elif kind == "prove":
            challenge = self.challenge(author,topic)
            require(challenge is not None, "no pending storage challenge")
            epoch, proof = json.loads(data)
            require(type(epoch) is int and epoch == challenge[0], "stale storage proof")
            _, size, hashes = self.sources[topic]
            storage.verify(author,topic,challenge[1],self.pledges[(author,topic)][1],hashes,proof)
            delta[author] += fee(size)
            cost = 0
        else:
            raise ValueError("unknown transaction")
        require(self.balances[author] >= cost, "insufficient test coins")
        delta[author] -= cost
        return delta

    def apply(self, tx, delta, header):
        self.version = header[7] if len(header) == 8 else 1
        self.blocks.append(digest(header))
        self.balances.update(delta)
        if tx != EMPTY:
            txid = digest(tx)
            self.seen.add(txid)
            _,kind,author,_,source,data,_ = tx
            if kind=="put":
                raw = base64.b64decode(data)
                if len(raw)>=storage.MIN_SOURCE:
                    self.sources[txid] = (len(self.blocks),len(raw),[storage.sha(x) for x in storage.pieces(raw)])
            elif kind == "profile":
                handle, _ = profile_fields(data)
                previous = self.account_handles.pop(author, "")
                if previous:
                    del self.handles[previous]
                if handle:
                    self.handles[handle] = author
                    self.account_handles[author] = handle
            elif kind=="pledge":
                self.pledges[(author,source)] = (len(self.blocks),data,-1)
            elif kind=="prove":
                h,root,_ = self.pledges[(author,source)]
                self.pledges[(author,source)] = (h,root,json.loads(data)[0])


def topic_for(tx):
    return tx[4] if tx != EMPTY and tx[1] in ("put", "profile") else ""


def validate_header(header, height, parent):
    require(isinstance(header, list) and len(header) in (7, 8), "bad header")
    if len(header) == 8:
        require(type(header[7]) is int and header[7] == FREE_PUBLICATION_VERSION, "unknown block version")
    net, h, prev, root, topic, miner, nonce = header[:7]
    require(net == NET and type(h) is int and h == height and prev == parent, "broken ancestry")
    require(bool(HEX.fullmatch(root)) and (topic == "" or bool(HEX.fullmatch(topic))) and bool(HEX.fullmatch(miner)), "invalid header fields")
    require(type(nonce) is int and 0 <= nonce < 2**53 and digest(header).startswith("00"), "invalid work")


def apply_block(state, block, height, parent):
    header, tx = block
    validate_header(header, height, parent)
    require(digest(tx) == header[3] and topic_for(tx) == header[4], "body mismatch")
    version = header[7] if len(header) == 8 else 1
    require(version >= state.version, "block version downgrade")
    state.apply(tx, state.effects(tx, header[5], version), header)
    return digest(header)


class Ledger:
    def __init__(self, path, miner, disk_mb=1024, *, reward_address=None):
        self.path = Path(path)
        self.miner = miner
        self.reward_address = miner if reward_address is None else reward_address
        require(bool(HEX.fullmatch(self.reward_address)), "invalid reward address")
        self.limit = disk_mb * 1024 * 1024
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, hash TEXT UNIQUE, header TEXT, body TEXT)")
        self.headers = []
        self.state = State()
        parent = GENESIS
        for height, header, body in self.db.execute("SELECT height,header,body FROM blocks ORDER BY height"):
            block = [json.loads(header), json.loads(body)]
            parent = apply_block(self.state, block, height, parent)
            self.headers.append(block[0])

    @property
    def tip(self):
        return digest(self.headers[-1]) if self.headers else GENESIS

    def block(self, height):
        row = self.db.execute("SELECT header,body FROM blocks WHERE height=?", (height,)).fetchone()
        require(row is not None, "unknown block")
        return [json.loads(x) for x in row]

    def _insert(self, block):
        h, tx = block
        self.db.execute("INSERT INTO blocks VALUES (?,?,?,?)", (h[1], digest(h), encode(h), encode(tx)))
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        size = self.db.execute("PRAGMA page_size").fetchone()[0]
        replicas = sum(p.stat().st_size for p in self.path.parent.glob("*.replica"))
        require(pages * size + replicas <= self.limit, "archive disk budget reached")

    def mine(self, tx):
        with LOCK:
            if tx != EMPTY and digest(tx) in self.state.seen:
                return digest(tx)
            delta = self.state.effects(tx, self.reward_address)
            header = [NET, len(self.headers)+1, self.tip, digest(tx), topic_for(tx), self.reward_address, 0, FREE_PUBLICATION_VERSION]
            while not digest(header).startswith("00"):
                header[6] += 1
            with self.db:
                self._insert([header, tx])
            self.headers.append(header)
            self.state.apply(tx, delta, header)
            return header[3]

    def adopt(self, common, blocks):
        # Fixed difficulty: strictly more blocks implies strictly more work.
        with LOCK:
            if common + len(blocks) <= len(self.headers):
                return False
            headers = self.headers[:common]
            state = State()
            parent = GENESIS
            for height in range(1, common+1):
                parent = apply_block(state, self.block(height), height, parent)
            with self.db:
                self.db.execute("DELETE FROM blocks WHERE height>?", (common,))
                for block in blocks:
                    parent = apply_block(state, block, len(headers)+1, parent)
                    self._insert(block)
                    headers.append(block[0])
            self.headers, self.state = headers, state
            return True
