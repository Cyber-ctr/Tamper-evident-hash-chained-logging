"""Shared primitives: hashing rules, entry encoding, Merkle frontier."""
# This module provides the common cryptographic and serialization helpers used by the log implementation.
import json
# Import JSON support to serialize log entries into a canonical text representation.
import time
# Import time support to generate UTC timestamps.
from hashlib import sha256
# Import SHA-256 as the single hashing primitive used throughout this module.

GENESIS = sha256(b"genesis").hexdigest()       # Hash the fixed genesis seed and use it as the initial chain value h_0.


def dumps(entry: dict) -> str:
    # This function provides canonical JSON serialization for one log entry.
    """Convert one log entry into a canonical JSON line."""
    # Serialize the dictionary with sorted keys and compact separators for deterministic output.
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def iso_now() -> str:
    # This function creates a UTC timestamp in the project's standard ISO format.
    # Format the current UTC time using ISO 8601 without offsets and with Z as UTC designator.
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def chain_hash(i: int, msg: str, prev_hex: str) -> str:
    # This function computes the hash that links one log entry to the preceding entry.
    # Prefix the entry index, separate fields with pipes, and append the previous hash.
    return sha256(f"{i}|{msg}|{prev_hex}".encode()).hexdigest()


def leaf_hash(i: int, msg: str) -> bytes:
    # This function hashes an entry as a leaf in the Merkle tree.
    # Use domain separator 0x00 so leaf hashes cannot be confused with internal node hashes.
    return sha256(b"\x00" + f"{i}|{msg}".encode()).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    # This function combines two existing digests into one internal Merkle node digest.
    # Use domain separator 0x01 so internal node hashes differ structurally from leaf hashes.
    return sha256(b"\x01" + left + right).digest()


def sign_input(i: int, msg: str) -> bytes:
    # This function formats the exact byte sequence to be signed for an entry.
    # Combine the entry index and message into the canonical input string for signing.
    return f"{i}|{msg}".encode()


class Frontier:
    # This class tracks Merkle roots compactly for append-only leaf addition.
    """Maintain the roots of perfect subtrees in an append-only Merkle frontier."""
    # add() amortizes to O(1), while root() takes O(log n) time for the stored frontier.

    def __init__(self):
        # This method initializes a Frontier with no stored nodes or leaves.
        # Initialize an empty list that stores one root for each active perfect-subtree height.
        self.nodes, self.size = [], 0

    def add(self, leaf: bytes) -> None:
        # This method appends one already-hashed leaf and performs any required carries.
        # Increment the leaf count before incorporating the new leaf into the frontier.
        self.size += 1
        # Start with the new leaf hash and the updated leaf count for carry calculations.
        h, n = leaf, self.size
        # Merge while the count is divisible by two, because that marks equal-height subtree carries.
        while n % 2 == 0:
            # Combine the left sibling from the frontier with the right-side accumulator.
            h = node_hash(self.nodes.pop(), h)
            # Move to the parent level after each completed merge.
            n //= 2
        # Store the resulting root at the height indicated by the remaining leaf count.
        self.nodes.append(h)

    def root(self) -> bytes:
        # This method folds the frontier roots into the complete Merkle tree root.
        # Return the canonical empty-tree digest when no leaves have been added.
        if not self.nodes:
            return sha256(b"").digest()
        # Start combining frontier roots from the highest stored perfect-subtree root.
        acc = self.nodes[-1]
        # Traverse the lower roots from right to left so they are folded as left children.
        for node in reversed(self.nodes[:-1]):
            # Combine each lower root with the current accumulator.
            acc = node_hash(node, acc)
        # Return the accumulator, which is the root of all leaves currently in the frontier.
        return acc


def merkle_root_naive(leaves: list) -> bytes:
    # This function provides a simple recursive reference implementation for testing.
    """Recursively calculate a Merkle root for testing the efficient Frontier implementation."""
    # Read the number of leaves once to control the recursive split.
    n = len(leaves)
    # An empty leaf list uses SHA-256 of the empty byte string as the RFC-style empty root.
    if n == 0:
        return sha256(b"").digest()
    # A single leaf is already the complete tree root, so return it unchanged.
    if n == 1:
        return leaves[0]
    # Start k at one as the largest power of two that is strictly smaller than n.
    k = 1
    # Double k until it would no longer remain strictly smaller than the leaf count.
    while k * 2 < n:
        k *= 2
    # Recursively hash the left and right subtrees and combine them as an internal node.
    return node_hash(merkle_root_naive(leaves[:k]), merkle_root_naive(leaves[k:]))
