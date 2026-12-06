import os
import subprocess

import pytest

from tel.anchors import LocalSink, read_anchors
from tel.attacks import attack
from tel.battery import build_base
from tel.common import Frontier, GENESIS, chain_hash, leaf_hash, merkle_root_naive
from tel.gen_logs import make_messages
from tel.schemes import new_key
from tel.verify import verify


def test_merkle_frontier_matches_naive():
    for n in range(1, 65):
        leaves = [leaf_hash(i, f"m{i}") for i in range(1, n + 1)]
        fr = Frontier()
        for leaf in leaves:
            fr.add(leaf)
        assert fr.root() == merkle_root_naive(leaves), n


def test_chain_matches_shell_reference(tmp_path):
    lines = ["alpha", "beta gamma", "delta"]
    sh = ("prev=$(printf 'genesis' | sha256sum | cut -d' ' -f1); i=0; "
          "while IFS= read -r line; do i=$((i+1)); "
          "prev=$(printf '%s|%s|%s' \"$i\" \"$line\" \"$prev\" | sha256sum | cut -d' ' -f1); "
          "echo \"$prev\"; done")
    out = subprocess.run(["bash", "-c", sh], input="\n".join(lines) + "\n",
                         capture_output=True, text=True).stdout.split()
    prev, mine = GENESIS, []
    for i, m in enumerate(lines, 1):
        prev = chain_hash(i, m, prev)
        mine.append(prev)
    assert mine == out


@pytest.mark.parametrize("scheme", ["plain", "chain", "merkle", "signed"])
def test_clean_log_verifies(tmp_path, scheme):
    key = new_key()
    log, anc = build_base(scheme, str(tmp_path), "r", 600, 200, 30, 1, key)
    res = verify(scheme, log, read_anchors(anc, "r", scheme), key.public_key())
    assert res.ok


@pytest.mark.parametrize("scheme", ["chain", "merkle", "signed"])
def test_naive_edit_detected_without_anchor(tmp_path, scheme):
    key = new_key()
    log, anc = build_base(scheme, str(tmp_path), "r", 600, 200, 30, 1, key)
    out = str(tmp_path / "t.log")
    attack("T1", scheme, log, out, 100)
    assert not verify(scheme, out, None, key.public_key()).ok


@pytest.mark.parametrize("scheme", ["chain", "merkle"])
def test_smart_edit_needs_anchor(tmp_path, scheme):
    key = new_key()
    log, anc = build_base(scheme, str(tmp_path), "r", 600, 200, 30, 1, key)
    out, oanc = str(tmp_path / "t.log"), str(tmp_path / "t.anc")
    attack("T6", scheme, log, out, 100, src_anchors=anc, dst_anchors=oanc, run_id="r")
    assert verify(scheme, out, None, key.public_key()).ok            # missed
    res = verify(scheme, out, read_anchors(oanc, "r", scheme), key.public_key())
    assert res.failure_class == "ANCHOR_MISMATCH" and res.first_bad_index == 200


def test_edit_after_last_anchor_is_missed(tmp_path):
    key = new_key()
    log, anc = build_base("chain", str(tmp_path), "r", 600, 200, 30, 1, key)
    out, oanc = str(tmp_path / "t.log"), str(tmp_path / "t.anc")
    attack("T9", "chain", log, out, 615, src_anchors=anc, dst_anchors=oanc, run_id="r")
    assert verify("chain", out, read_anchors(oanc, "r", "chain"), key.public_key()).ok


def test_whole_file_delete_seen_only_via_anchor(tmp_path):
    key = new_key()
    log, anc = build_base("merkle", str(tmp_path), "r", 600, 200, 30, 1, key)
    out, oanc = str(tmp_path / "t.log"), str(tmp_path / "t.anc")
    attack("T7", "merkle", log, out, 1, src_anchors=anc, dst_anchors=oanc, run_id="r")
    assert verify("merkle", out, None, key.public_key()).ok
    assert verify("merkle", out, read_anchors(oanc, "r", "merkle"), key.public_key()).failure_class == "TRUNCATED"


def test_forged_anchor_gives_conflict(tmp_path):
    key = new_key()
    log, anc = build_base("chain", str(tmp_path), "r", 600, 200, 30, 1, key)
    out, oanc = str(tmp_path / "t.log"), str(tmp_path / "t.anc")
    attack("T10", "chain", log, out, 100, src_anchors=anc, dst_anchors=oanc, run_id="r")
    res = verify("chain", out, read_anchors(oanc, "r", "chain"), key.public_key())
    assert res.failure_class == "CONFLICTING_ANCHORS"
