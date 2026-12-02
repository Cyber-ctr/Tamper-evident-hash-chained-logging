"""Verifier. One pass over the log, then compare with the anchors.
first_bad_index: the entry where the log breaks; for anchor failures it is the
anchored index n (tampering happened at or before n); for TRUNCATED it is the
first missing entry."""
import json
import os
from collections import namedtuple

from cryptography.exceptions import InvalidSignature

from .common import GENESIS, Frontier, chain_hash, leaf_hash, sign_input

Result = namedtuple("Result", "ok failure_class first_bad_index")
OK = Result(True, "", 0)


class Malformed(Exception):
    def __init__(self, line_no):
        self.line_no = line_no


def load_entries(path):
    """A missing file is an empty log (the anchors then reveal it)."""
    if not path or not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            try:
                e = json.loads(line)
                assert isinstance(e, dict)
            except Exception:
                raise Malformed(no)
            out.append(e)
    return out


def anchored_values(scheme, entries, ns):
    """Value the anchor would hold at each index n (entries already checked)."""
    ns, out = set(ns), {}
    if scheme == "chain":
        for n in ns:
            out[n] = entries[n - 1].get("hash")
    elif scheme == "signed":
        for n in ns:
            out[n] = entries[n - 1].get("sig")
    elif scheme == "merkle":
        fr = Frontier()
        for i, e in enumerate(entries, 1):
            fr.add(bytes.fromhex(e["leaf"]))
            if i in ns:
                out[i] = fr.root().hex()
    return out


def verify(scheme, log_path, anchors=None, pubkey=None) -> Result:
    try:
        entries = load_entries(log_path)
    except Malformed as m:
        return Result(False, "MALFORMED", m.line_no)

    if scheme == "plain":                  # control: no integrity mechanism at all
        return OK
    for i, e in enumerate(entries, 1):                     # 1. sequence
        if e.get("seq") != i:
            return Result(False, "SEQUENCE", i)

    if scheme == "chain":                                  # 2. per-entry check
        prev = GENESIS
        for i, e in enumerate(entries, 1):
            prev = chain_hash(i, e.get("msg", ""), prev)
            if e.get("hash") != prev:
                return Result(False, "MISMATCH", i)
    elif scheme == "merkle":
        for i, e in enumerate(entries, 1):
            if e.get("leaf") != leaf_hash(i, e.get("msg", "")).hex():
                return Result(False, "MISMATCH", i)
    elif scheme == "signed":
        for i, e in enumerate(entries, 1):
            try:
                pubkey.verify(bytes.fromhex(e.get("sig", "")),
                              sign_input(i, e.get("msg", "")))
            except (InvalidSignature, ValueError):
                return Result(False, "BAD_SIGNATURE", i)

    if anchors:                                            # 3. anchors
        byn = {}
        for a in anchors:
            if byn.setdefault(a["n"], a["head"]) != a["head"]:
                return Result(False, "CONFLICTING_ANCHORS", a["n"])
        N = len(entries)
        vals = anchored_values(scheme, entries, [n for n in byn if n <= N])
        for n in sorted(byn):
            if n > N:
                return Result(False, "TRUNCATED", N + 1)
            if vals[n] != byn[n]:
                return Result(False, "ANCHOR_MISMATCH", n)
    return OK
