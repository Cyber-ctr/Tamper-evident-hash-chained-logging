"""Attacks T1..T10. They only use what root on logvm can do: read/write the
log, read the local signing key (if has_key), append to the anchor file.
They never read or change old anchors. Always work on a COPY of the log."""
import json
import os
import shutil

from .anchors import read_anchors
from .common import GENESIS, chain_hash, dumps, iso_now, leaf_hash, sign_input
from .verify import anchored_values, load_entries

CASES = ["T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9", "T10"]
ALWAYS_SMART = {"T6", "T9", "T10"}


def fixup(scheme, entries, key=None):
    """A smart attacker makes the log internally consistent as far as it can:
    renumber, recompute chain hashes and leaves, re-sign only if it has the key."""
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        e["seq"] = i
        if scheme == "chain":
            prev = chain_hash(i, e["msg"], prev)
            e["hash"] = prev
        elif scheme == "merkle":
            e["leaf"] = leaf_hash(i, e["msg"]).hex()
        elif scheme == "signed" and key is not None:
            e["sig"] = key.sign(sign_input(i, e["msg"])).hex()
    return entries


def _edit(e):
    m = e["msg"]
    e["msg"] = ("Y" if m[:1] == "X" else "X") + m[1:]


def write_log(path, entries):
    with open(path, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(dumps(e) + "\n")


def attack(case, scheme, src_log, dst_log, k, smart=False, key=None,
           src_anchors=None, dst_anchors=None, run_id="run0"):
    """Copy src_log to dst_log, tamper with it, return what changed.
    k is a 1-based entry index. key=None means the attacker cannot sign."""
    smart = smart or case in ALWAYS_SMART
    if dst_anchors and src_anchors and os.path.exists(src_anchors):
        shutil.copyfile(src_anchors, dst_anchors)
    if case == "T0":                                   # untampered control
        shutil.copyfile(src_log, dst_log)
        return {"file_changed": False}
    if case == "T7":                                   # delete the whole file
        if os.path.exists(dst_log):
            os.remove(dst_log)
        return {"file_changed": True}

    entries = load_entries(src_log)
    n = len(entries)
    if case in ("T1", "T6", "T9", "T10"):
        _edit(entries[k - 1])
    elif case == "T2":
        del entries[k - 1]
    elif case == "T3":
        j = k - 1 if k < n else k - 2                  # swap with a neighbour
        entries[j], entries[j + 1] = entries[j + 1], entries[j]
    elif case == "T4":
        entries = entries[:k]
    elif case == "T5":                                 # naive forged line copies
        forged = dict(entries[k - 1])                  # the neighbour's hash/sig
        forged["msg"] = "FORGED accepted password for admin"
        entries.insert(k, forged)
    elif case == "T8":                                 # roll back to older state
        entries = entries[: n // 3]
    else:
        raise ValueError(case)

    if smart:
        fixup(scheme, entries, key)
    write_log(dst_log, entries)

    if case == "T10" and dst_anchors:                  # forge matching anchors
        real = read_anchors(src_anchors, run_id, scheme)
        ns = sorted({a["n"] for a in real if a["n"] <= len(entries)})
        vals = anchored_values(scheme, entries, ns)
        with open(dst_anchors, "a", encoding="utf-8") as f:
            for m in ns:
                f.write(dumps({"run_id": run_id, "scheme": scheme, "n": m,
                               "head": vals[m], "ts_recv": iso_now()}) + "\n")
    return {"file_changed": True}
