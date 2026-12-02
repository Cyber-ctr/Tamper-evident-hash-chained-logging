"""The four loggers behind one interface: plain (control), chain, merkle, signed.
Same I/O policy for all: 64 KB buffer, flush + fsync at every checkpoint."""
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .common import (GENESIS, Frontier, chain_hash, dumps, leaf_hash,
                     sign_input)


class Plain:
    name = "plain"
    anchored = False

    def __init__(self, path, run_id="run0", sink=None, anchor_every=1000, key=None):
        self.path, self.run_id, self.sink = path, run_id, sink
        self.k, self.key, self.n = anchor_every, key, 0
        self.f = open(path, "w", buffering=65536, encoding="utf-8")

    def entry(self, i, msg):
        return {"seq": i, "msg": msg}

    def head(self):
        return ""

    def append(self, msg: str) -> None:
        self.n += 1
        self.f.write(dumps(self.entry(self.n, msg)) + "\n")
        if self.n % self.k == 0:
            self.checkpoint()

    def checkpoint(self):
        self.f.flush()
        os.fsync(self.f.fileno())
        if self.sink and self.anchored:
            self.sink.send({"run_id": self.run_id, "scheme": self.name,
                            "n": self.n, "head": self.head()})

    def close(self):
        self.f.flush()
        os.fsync(self.f.fileno())
        self.f.close()


class Chain(Plain):
    name, anchored = "chain", True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.prev = GENESIS

    def entry(self, i, msg):
        self.prev = chain_hash(i, msg, self.prev)
        return {"seq": i, "msg": msg, "hash": self.prev}

    def head(self):
        return self.prev


class Merkle(Plain):
    name, anchored = "merkle", True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.tree = Frontier()

    def entry(self, i, msg):
        leaf = leaf_hash(i, msg)
        self.tree.add(leaf)
        return {"seq": i, "msg": msg, "leaf": leaf.hex()}

    def head(self):
        return self.tree.root().hex()


class Signed(Plain):
    name, anchored = "signed", True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.last_sig = ""

    def entry(self, i, msg):
        self.last_sig = self.key.sign(sign_input(i, msg)).hex()
        return {"seq": i, "msg": msg, "sig": self.last_sig}

    def head(self):
        return self.last_sig


SCHEMES = {"plain": Plain, "chain": Chain, "merkle": Merkle, "signed": Signed}


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()
