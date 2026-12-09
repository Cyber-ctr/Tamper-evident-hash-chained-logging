"""Log verification and external-anchor validation.

Verification proceeds in three passes: load the log, validate entry integrity,
and compare available entries against external anchors.

``first_bad_index`` identifies the first detected break.  For anchor failures
it is the anchored entry index; for truncation it is the first missing entry.
"""

import json
import os
from typing import Iterable, NamedTuple, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .common import GENESIS, Frontier, chain_hash, leaf_hash, sign_input


class Result(NamedTuple):
    """Outcome of a verification run."""

    ok: bool
    failure_class: str
    first_bad_index: int


OK = Result(True, "", 0)


class Malformed(Exception):
    """Raised when a log line cannot be read as a JSON object."""

    def __init__(self, line_no: int) -> None:
        super().__init__(f"Malformed log entry at line {line_no}")
        self.line_no = line_no


def load_entries(path: Optional[os.PathLike | str]) -> list[dict]:
    """Load JSON entries from a log file.

    A missing or empty path represents an empty log.  Its deletion or truncation
    can then be detected by the anchor pass.
    """
    if not path or not os.path.exists(path):
        return []

    entries: list[dict] = []
    with open(path, encoding="utf-8") as log_file:
        for line_no, line in enumerate(log_file, start=1):
            try:
                entry = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise Malformed(line_no)

            if not isinstance(entry, dict):
                raise Malformed(line_no)
            entries.append(entry)

    return entries


def anchored_values(
    scheme: str,
    entries: list[dict],
    indexes: Iterable[int],
) -> dict[int, str]:
    """Recalculate anchor values for the requested entry indexes."""
    indexes = set(indexes)
    values: dict[int, str] = {}

    if scheme == "chain":
        for index in indexes:
            values[index] = entries[index - 1].get("hash")
    elif scheme == "signed":
        for index in indexes:
            values[index] = entries[index - 1].get("sig")
    elif scheme == "merkle":
        frontier = Frontier()
        for index, entry in enumerate(entries, start=1):
            frontier.add(bytes.fromhex(entry["leaf"]))
            if index in indexes:
                values[index] = frontier.root().hex()

    return values


def _verify_sequence(entries: list[dict]) -> Optional[Result]:
    """Check that every entry has its expected one-based sequence number."""
    for index, entry in enumerate(entries, start=1):
        if entry.get("seq") != index:
            return Result(False, "SEQUENCE", index)
    return None


def _verify_integrity(
    scheme: str,
    entries: list[dict],
    pubkey: Optional[Ed25519PublicKey],
) -> Optional[Result]:
    """Validate the scheme-specific hash or signature in every entry."""
    if scheme == "chain":
        previous = GENESIS
        for index, entry in enumerate(entries, start=1):
            previous = chain_hash(index, entry.get("msg", ""), previous)
            if entry.get("hash") != previous:
                return Result(False, "MISMATCH", index)

    elif scheme == "merkle":
        for index, entry in enumerate(entries, start=1):
            expected = leaf_hash(index, entry.get("msg", "")).hex()
            if entry.get("leaf") != expected:
                return Result(False, "MISMATCH", index)

    elif scheme == "signed":
        if pubkey is None:
            return Result(False, "BAD_SIGNATURE", 1) if entries else OK

        for index, entry in enumerate(entries, start=1):
            try:
                signature = bytes.fromhex(entry.get("sig", ""))
                pubkey.verify(signature, sign_input(index, entry.get("msg", "")))
            except (InvalidSignature, ValueError, TypeError):
                return Result(False, "BAD_SIGNATURE", index)

    return None


def _verify_anchors(
    scheme: str,
    entries: list[dict],
    anchors: Iterable[dict],
) -> Optional[Result]:
    """Resolve conflicting anchors, truncation, and anchor mismatches."""
    heads_by_index: dict[int, str] = {}
    for anchor in anchors:
        index = anchor["n"]
        head = anchor["head"]
        if heads_by_index.setdefault(index, head) != head:
            return Result(False, "CONFLICTING_ANCHORS", index)

    entry_count = len(entries)
    available_indexes = [
        index for index in heads_by_index if index <= entry_count
    ]
    values = anchored_values(scheme, entries, available_indexes)

    for index in sorted(heads_by_index):
        if index > entry_count:
            return Result(False, "TRUNCATED", entry_count + 1)
        if values[index] != heads_by_index[index]:
            return Result(False, "ANCHOR_MISMATCH", index)

    return None


def verify(
    scheme: str,
    log_path: Optional[os.PathLike | str],
    anchors: Optional[Iterable[dict]] = None,
    pubkey: Optional[Ed25519PublicKey] = None,
) -> Result:
    """Verify a log locally and, when supplied, against external anchors."""
    try:
        entries = load_entries(log_path)
    except Malformed as malformed:
        return Result(False, "MALFORMED", malformed.line_no)

    # Plain is a control logger: it has no local integrity mechanism.
    if scheme == "plain":
        return OK

    sequence_result = _verify_sequence(entries)
    if sequence_result is not None:
        return sequence_result

    integrity_result = _verify_integrity(scheme, entries, pubkey)
    if integrity_result is not None:
        return integrity_result

    if anchors:
        anchor_result = _verify_anchors(scheme, entries, anchors)
        if anchor_result is not None:
            return anchor_result

    return OK
