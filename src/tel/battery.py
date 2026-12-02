"""S3's detection harness: for every scheme x case x position x attacker variant
x trial, tamper with a copy of a clean log, verify it with and without the
anchors, and append one row to detection.csv."""
import argparse
import csv
import os
import random
import shutil
import time

from .anchors import LocalSink, read_anchors
from .attacks import ALWAYS_SMART, attack
from .gen_logs import make_messages
from .schemes import SCHEMES, new_key
from .verify import verify

COLS = ["scheme", "case", "position", "smart", "attacker_has_key", "anchored",
        "trial", "n_entries", "detected", "first_bad_index", "failure_class",
        "verify_time_ms", "run_id", "seed"]


def build_base(scheme, workdir, run_id, n, k, tail, seed, key):
    log = os.path.join(workdir, f"{run_id}.log")
    anc = os.path.join(workdir, f"{run_id}.anchors")
    sink = LocalSink(anc)
    s = SCHEMES[scheme](log, run_id, sink, k, key)
    for m in make_messages(n + tail, seed):
        s.append(m)
    s.close()
    sink.close()
    return log, anc


def variants(scheme, n_anch, k_anchor, n_tail_idx):
    """Yield (case, position_label, k, smart, has_key).
    middle sits in the MIDDLE of an anchor interval, not on an anchored entry;
    last is the final anchored entry."""
    pos = {"first": 1, "middle": n_anch // 2 + k_anchor // 2, "last": n_anch}
    yield ("T0", "", 1, False, False)
    yield ("T7", "", 1, False, False)
    yield ("T8", "", 1, False, False)
    for case in ("T1", "T2", "T3", "T4", "T5", "T6", "T10"):
        for label, k in pos.items():
            for smart in (False, True):
                if case == "T1" and smart:
                    continue                       # smart T1 is T6
                if case in ("T6", "T10") and not smart:
                    continue
                for has_key in ((False, True) if (scheme == "signed" and smart) else (False,)):
                    yield (case, label, k, smart, has_key)
    for has_key in ((False, True) if scheme == "signed" else (False,)):
        yield ("T9", "tail", n_tail_idx, True, has_key)


def run(args):
    os.makedirs(args.workdir, exist_ok=True)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    key = new_key()
    pub = key.public_key()
    n_anch = args.n
    rows = []
    for scheme in args.schemes:
        for trial in range(1, args.trials + 1):
            seed = args.seed + trial
            run_id = f"{scheme}_t{trial}"
            log, anc = build_base(scheme, args.workdir, run_id, args.n, args.k,
                                  args.tail, seed, key)
            tamper_log = os.path.join(args.workdir, "tampered.log")
            tamper_anc = os.path.join(args.workdir, "tampered.anchors")
            for case, label, k, smart, has_key in variants(scheme, n_anch, args.k, n_anch + max(args.tail // 2, 1)):
                info = attack(case, scheme, log, tamper_log, k, smart,
                              key if has_key else None, anc, tamper_anc, run_id)
                for anchored in (0, 1):
                    anchors = read_anchors(tamper_anc, run_id, scheme) if anchored else None
                    t0 = time.perf_counter()
                    res = verify(scheme, tamper_log, anchors, pub)
                    ms = (time.perf_counter() - t0) * 1e3
                    rows.append([scheme, case, label, int(smart or case in ALWAYS_SMART),
                                 int(has_key), anchored, trial, args.n + args.tail,
                                 int(not res.ok), res.first_bad_index,
                                 res.failure_class, round(ms, 3), run_id, seed])
            for p in (log, anc):
                os.remove(p)
    new = not os.path.exists(args.out)
    with open(args.out, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(COLS)
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {args.out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10000, help="entries covered by anchors")
    ap.add_argument("--k", type=int, default=1000, help="anchor every K entries")
    ap.add_argument("--tail", type=int, default=500, help="entries after the last anchor")
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--schemes", nargs="+", default=list(SCHEMES))
    ap.add_argument("--seed", type=int, default=1000)
    ap.add_argument("--workdir", default="data/work")
    ap.add_argument("--out", default="data/results/detection.csv")
    run(ap.parse_args())


if __name__ == "__main__":
    main()
