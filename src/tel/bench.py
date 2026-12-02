"""Open-loop benchmark harness. Entries are DUE at fixed times; latency is
measured from the due time, so a slow append cannot hide a backlog
(no coordinated omission). Runs are interleaved: for each trial and rate every
scheme runs once, in a shuffled order, so machine drift hits all schemes alike."""
import argparse
import csv
import os
import random
import time

import numpy as np
import psutil

from .anchors import LocalSink
from .gen_logs import make_messages
from .schemes import SCHEMES, new_key
from .verify import verify
from .anchors import read_anchors

COLS = ["scheme", "log_rate", "achieved_rate", "entry_size_b", "trial",
        "throughput_eps", "svc_mean_us", "lat_p50_us", "lat_p95_us",
        "lat_p99_us", "cpu_pct", "mem_mb", "bytes_per_entry",
        "verify_time_ms", "overhead_pct", "run_id", "seed", "warmup_s"]


def run_one(scheme, rate, seconds, size, trial, seed, workdir, anchor_every, key, warmup):
    total = int(rate * seconds)
    msgs = make_messages(total, seed, size)            # generated BEFORE timing
    run_id = f"bench_{scheme}_{rate}_{trial}"
    log = os.path.join(workdir, run_id + ".log")
    anc = os.path.join(workdir, run_id + ".anchors")
    sink = LocalSink(anc)
    s = SCHEMES[scheme](log, run_id, sink, anchor_every, key)
    proc = psutil.Process()
    cpu0, w0 = proc.cpu_times(), time.perf_counter()
    period = 1e9 / rate
    t0 = time.perf_counter_ns()
    lat, svc = [], []
    skip = int(rate * warmup)
    for i, m in enumerate(msgs):
        due = t0 + int(i * period)
        while True:                                    # sleep, then spin the last bit
            rem = due - time.perf_counter_ns()
            if rem <= 0:
                break
            if rem > 200_000:
                time.sleep((rem - 100_000) / 1e9)
        a = time.perf_counter_ns()
        s.append(m)
        b = time.perf_counter_ns()
        if i >= skip:
            svc.append((b - a) / 1e3)
            lat.append((b - due) / 1e3)
    s.close()
    sink.close()
    wall = time.perf_counter() - w0
    cpu1 = proc.cpu_times()
    cpu = 100 * ((cpu1.user + cpu1.system) - (cpu0.user + cpu0.system)) / wall
    ach = len(svc) / (wall * (1 - skip / total)) if total else 0
    t1 = time.perf_counter()
    anchors = read_anchors(anc, run_id, scheme) if SCHEMES[scheme].anchored else None
    res = verify(scheme, log, anchors, key.public_key())
    vms = (time.perf_counter() - t1) * 1e3
    assert res.ok, f"clean log failed verification: {res}"
    row = dict(scheme=scheme, log_rate=rate, achieved_rate=round(ach, 1),
               entry_size_b=size, trial=trial, throughput_eps=round(ach, 1),
               svc_mean_us=round(float(np.mean(svc)), 3),
               lat_p50_us=round(float(np.percentile(lat, 50)), 3),
               lat_p95_us=round(float(np.percentile(lat, 95)), 3),
               lat_p99_us=round(float(np.percentile(lat, 99)), 3),
               cpu_pct=round(cpu, 2), mem_mb=round(proc.memory_info().rss / 2**20, 1),
               bytes_per_entry=round(os.path.getsize(log) / total, 2),
               verify_time_ms=round(vms, 2), overhead_pct="",
               run_id=run_id, seed=seed, warmup_s=warmup)
    for p in (log, anc):
        os.remove(p)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rates", type=int, nargs="+", default=[100, 1000, 5000, 10000])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--warmup", type=float, default=10)
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--size", type=int, default=160)
    ap.add_argument("--anchor-every", type=int, default=1000)
    ap.add_argument("--schemes", nargs="+", default=list(SCHEMES))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workdir", default="data/work")
    ap.add_argument("--out", default="data/results/overhead.csv")
    a = ap.parse_args()
    os.makedirs(a.workdir, exist_ok=True)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    key, rng = new_key(), random.Random(a.seed)
    new = not os.path.exists(a.out)
    with open(a.out, "a", newline="") as f:
        w = csv.DictWriter(f, COLS)
        if new:
            w.writeheader()
        for trial in range(1, a.trials + 1):
            for rate in a.rates:
                order = a.schemes[:]
                rng.shuffle(order)                      # interleave, shuffled
                group = [run_one(s, rate, a.seconds, a.size, trial, a.seed + trial,
                                 a.workdir, a.anchor_every, key, a.warmup) for s in order]
                plain = next((g for g in group if g["scheme"] == "plain"), None)
                for g in group:                          # paired overhead vs plain
                    if plain and g["scheme"] != "plain":
                        g["overhead_pct"] = round(
                            100 * (g["svc_mean_us"] - plain["svc_mean_us"]) / plain["svc_mean_us"], 2)
                    elif plain:
                        g["overhead_pct"] = 0.0
                    w.writerow(g)
                f.flush()
                print(f"trial {trial} rate {rate}: " + ", ".join(
                    f"{g['scheme']}={g['svc_mean_us']}us" for g in group), flush=True)


if __name__ == "__main__":
    main()
