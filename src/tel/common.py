"""Shared primitives: hashing rules, entry encoding, Merkle frontier."""
import json
import time
from hashlib import sha256

GENESIS = sha256(b"genesis").hexdigest()       # start value h_0 for the chain


def dumps(entry: dict) -> str:
    """One log line. Sorted keys + no spaces, so a line is canonical."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def chain_hash(i: int, msg: str, prev_hex: str) -> str:
    # index first, fixed-length previous hash last: the encoding is unambiguous
    return sha256(f"{i}|{msg}|{prev_hex}".encode()).hexdigest()


def leaf_hash(i: int, msg: str) -> bytes:
    return sha256(b"\x00" + f"{i}|{msg}".encode()).digest()      # 0x00 = leaf


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()                # 0x01 = node


def sign_input(i: int, msg: str) -> bytes:
    return f"{i}|{msg}".encode()


class Frontier:
    """Roots of the perfect subtrees of a Merkle tree (RFC 6962 shape).
    add() is O(1) amortised, root() is O(log n)."""

    def __init__(self):
        self.nodes, self.size = [], 0

    def add(self, leaf: bytes) -> None:
        self.size += 1
        h, n = leaf, self.size
        while n % 2 == 0:                 # merge equal-height subtrees
            h = node_hash(self.nodes.pop(), h)
            n //= 2
        self.nodes.append(h)

    def root(self) -> bytes:
        if not self.nodes:
            return sha256(b"").digest()   # empty tree
        acc = self.nodes[-1]
        for node in reversed(self.nodes[:-1]):
            acc = node_hash(node, acc)
        return acc


def merkle_root_naive(leaves: list) -> bytes:
    """Slow recursive definition, used only to test Frontier."""
    n = len(leaves)
    if n == 0:
        return sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return node_hash(merkle_root_naive(leaves[:k]), merkle_root_naive(leaves[k:]))
