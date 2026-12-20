import base64
import copy
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from node import storage
from node.ledger import GENESIS, topic_for, EMPTY, PROFILE_TOPIC, REWARD, Ledger, digest, fee, signed


class LedgerChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.addresses = [key.public_key().public_bytes_raw().hex() for key in self.keys]
        self.a, self.b, self.c = self.addresses
        self.chain=self.make("chain",self.a)

    def make(self,name,miner,limit=32):
        ledger=Ledger(self.root/name,miner,limit)
        self.addCleanup(ledger.db.close)
        return ledger

    def test_signatures_conservation_and_replay(self):
        chain=self.chain
        chain.mine(EMPTY)
        tx=signed(self.keys[0],"pay",self.b,"45")
        forged=[*tx];forged[5]="500"
        with self.assertRaisesRegex(ValueError,"signature"):
            chain.mine(forged)
        chain.mine(tx)
        chain.mine(tx)
        self.assertEqual(chain.state.balances[self.b],45)
        self.assertEqual(sum(chain.state.balances.values()),2*REWARD)
        with self.assertRaisesRegex(ValueError,"insufficient"):
            chain.mine(signed(self.keys[1],"pay",self.c,"46"))

    def test_linked_reward_address_survives_replay_and_unlink(self):
        self.chain.mine(EMPTY)
        path = self.chain.path
        linked = Ledger(path, self.a, reward_address=self.b)
        self.addCleanup(linked.db.close)
        linked.mine(signed(self.keys[0], "pay", self.c, "45"))
        self.assertEqual(linked.headers[-1][5], self.b)
        unlinked = Ledger(path, self.a)
        self.addCleanup(unlinked.db.close)
        unlinked.mine(EMPTY)
        self.assertEqual(unlinked.state.balances[self.a], 2 * REWARD - 45)
        self.assertEqual(unlinked.state.balances[self.b], REWARD)
        self.assertEqual(unlinked.state.balances[self.c], 45)

    def test_atomic_reorg_and_restart(self):
        self.chain.mine(EMPTY)
        other=self.make("alternate",self.b)
        self.chain.mine(signed(self.keys[0],"pay",self.c,"100"))
        for _ in range(3):
            other.mine(EMPTY)
        valid=[other.block(i) for i in range(1,4)]
        invalid=copy.deepcopy(valid);invalid[-1][1]=["bad"]
        old=self.chain.tip
        with self.assertRaises(ValueError):
            self.chain.adopt(0,invalid)
        self.assertEqual(self.chain.tip,old)
        self.assertEqual(self.chain.block(2)[1][1],"pay")
        self.assertFalse(self.chain.adopt(0,valid[:2]))
        self.assertTrue(self.chain.adopt(0,valid))
        self.assertEqual(self.chain.state.balances[self.c],0)
        restored=self.make("chain",self.a)
        self.assertEqual(restored.tip,other.tip)
        self.assertEqual(restored.state.balances,other.state.balances)

    def test_username_ownership_restart_and_reorg(self):
        def profile(who, handle, name="Дмитрий"):
            payload = base64.b64encode(json.dumps([handle, name], ensure_ascii=False).encode()).decode()
            return signed(self.keys[who], "profile", PROFILE_TOPIC, payload)
        self.chain.mine(EMPTY)
        self.chain.mine(signed(self.keys[0], "pay", self.b, "30"))
        self.chain.mine(profile(0, "dima"))
        with self.assertRaisesRegex(ValueError, "taken"):
            self.chain.mine(profile(1, "dima"))
        for invalid in ("Dima", "@dima", "юзер", "d", "a" * 33):
            with self.assertRaisesRegex(ValueError, "username"):
                self.chain.mine(profile(1, invalid))
        with self.assertRaisesRegex(ValueError, "display name"):
            self.chain.mine(profile(1, "test", "bad\nname"))
        self.chain.mine(profile(0, "dima_new"))
        self.chain.mine(profile(1, "dima"))
        self.assertEqual(self.make("chain", self.a).state.handles, {"dima_new":self.a, "dima":self.b})
        fork=self.make("fork",self.b)
        for _ in range(len(self.chain.headers)+1):
            fork.mine(EMPTY)
        fork.mine(profile(1,"dima_new"))
        self.chain.adopt(0,[fork.block(i+1) for i in range(len(fork.headers))])
        self.assertEqual(self.chain.state.handles, {"dima_new":self.b})

    def test_bot_profiles_and_archives(self):
        def profile(who, handle, bot, archive):
            fields = [handle, "Echo bot", bot, archive]
            payload = base64.b64encode(json.dumps(fields).encode()).decode()
            return signed(self.keys[who], "profile", PROFILE_TOPIC, payload)
        self.chain.mine(profile(0, "echo_bot", True, "a" * 64))
        self.assertEqual(self.chain.state.handles, {"echo_bot": self.a})
        with self.assertRaisesRegex(ValueError, "bot archive"):
            self.chain.mine(profile(1, "other_bot", True, "not-a-key"))
        for invalid in (1, "yes", None):
            with self.assertRaisesRegex(ValueError, "bot flag"):
                self.chain.mine(profile(1, "other_bot", invalid, "b" * 64))
        self.chain.mine(profile(1, "plain", False, ""))

    def test_legacy_fees_and_free_blocks_replay_together(self):
        def legacy(height, parent, tx):
            header = [self.chain.headers[0][0], height, parent, digest(tx), topic_for(tx), self.a, 0]
            while not digest(header).startswith("00"):
                header[6] += 1
            return [header, tx]

        self.chain.mine(EMPTY)
        pay = signed(self.keys[0], "pay", self.b, "12")
        old_put = signed(self.keys[1], "put", self.b, base64.b64encode(b"x" * 1400).decode())
        parent = GENESIS
        blocks = []
        for tx in [EMPTY, pay, old_put]:
            block = legacy(len(blocks) + 1, parent, tx)
            parent = digest(block[0])
            blocks.append(block)
        self.chain.adopt(0, blocks)
        self.assertEqual(self.chain.state.balances[self.b], 10)
        profile = base64.b64encode(b'["free_name","Signed name"]').decode()
        self.chain.mine(signed(self.keys[2], "profile", PROFILE_TOPIC, profile))
        self.chain.mine(signed(self.keys[2], "put", self.c, old_put[5]))
        self.assertEqual(self.chain.state.balances[self.c], 0)
        restored = self.make("chain", self.a)
        self.assertEqual(restored.state.balances, self.chain.state.balances)
        self.assertEqual(restored.state.handles["free_name"], self.c)
        with self.assertRaisesRegex(ValueError, "downgrade"):
            restored.adopt(5, [legacy(6, restored.tip, EMPTY)])
        with self.assertRaisesRegex(ValueError, "insufficient"):
            restored.mine(signed(self.keys[2], "pay", self.b, "1"))

    def test_disk_quota_atomic(self):
        ledger=self.make("full",self.a,0)
        with self.assertRaisesRegex(ValueError,"budget"):
            ledger.mine(EMPTY)
        self.assertFalse(ledger.headers)
        self.assertEqual(0,ledger.db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0])

    def test_storage_commitment_time_identity_and_replay(self):
        c=self.chain
        raw=bytes(range(256))*80
        c.mine(EMPTY)
        for addr in [self.b,self.c]:
            c.mine(signed(self.keys[0],"pay",addr,"100"))
        source=c.mine(signed(self.keys[0],"put","a"*64,base64.b64encode(raw).decode()))
        sealed=storage.replica(self.b,source,raw)
        root=storage.tree(sealed)[-1][0].hex()
        for key in self.keys[1:]:
            c.mine(signed(key,"pledge",source,root))
        self.assertIsNone(c.state.challenge(self.b,source))
        c.mine(EMPTY);c.mine(EMPTY)
        def claim(key,owner):
            epoch,anchor=c.state.challenge(owner,source)
            proof=storage.make_proof(owner,source,anchor,raw,sealed)
            return signed(key,"prove",source,json.dumps([epoch,proof],separators=(',',':')))
        with self.assertRaisesRegex(ValueError,"claimant"):
            c.mine(claim(self.keys[2],self.c))
        genuine=claim(self.keys[1],self.b)
        before=c.state.balances[self.b]
        c.mine(genuine);c.mine(genuine)
        self.assertEqual(c.state.balances[self.b],before+fee(len(raw)))
        with self.assertRaisesRegex(ValueError,"no pending"):
            c.mine(signed(self.keys[1],"prove",source,genuine[5]))
        for _ in range(storage.PERIOD):
            c.mine(EMPTY)
        with self.assertRaisesRegex(ValueError,"stale"):
            c.mine(signed(self.keys[1],"prove",source,genuine[5]))
        bad=json.loads(claim(self.keys[1],self.b)[5])
        bad[1][0][1][1][0]="0"*64
        with self.assertRaisesRegex(ValueError,"commitment"):
            c.mine(signed(self.keys[1],"prove",source,json.dumps(bad)))
        c.mine(claim(self.keys[1],self.b))
        replica=self.make("observer",self.c)
        self.assertTrue(replica.adopt(0,[c.block(i) for i in range(1,len(c.headers)+1)]))
        self.assertEqual(replica.state.pledges,c.state.pledges)


if __name__=="__main__":
    unittest.main()
