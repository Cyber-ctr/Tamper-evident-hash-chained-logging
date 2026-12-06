"""S3+'s validator. Exits 1 and prints every problem with its row number."""
import argparse
import sys

import pandas as pd

CLASSES = {"", "MALFORMED", "SEQUENCE", "MISMATCH", "BAD_SIGNATURE", "TRUNCATED",
           "ANCHOR_MISMATCH", "CONFLICTING_ANCHORS"}


def check_overhead(df, trials, errs):
    need = ["scheme", "log_rate", "trial", "throughput_eps", "svc_mean_us",
            "lat_p50_us", "lat_p95_us", "lat_p99_us", "cpu_pct", "overhead_pct"]
    miss = [c for c in need if c not in df.columns]
    if miss:
        errs.append(f"missing columns: {miss}")
        return
    for i, r in df.iterrows():
        row = i + 2
        if r.throughput_eps <= 0:
            errs.append(f"row {row}: throughput must be > 0")
        if not (r.lat_p50_us <= r.lat_p95_us <= r.lat_p99_us):
            errs.append(f"row {row}: need p50 <= p95 <= p99")
        if r.cpu_pct < 0:
            errs.append(f"row {row}: negative CPU")
    cnt = df.groupby(["scheme", "log_rate"]).trial.nunique()
    for (s, rate), n in cnt.items():
        if n != trials:
            errs.append(f"{s} @ {rate}/s has {n} trials, expected {trials}")
    if df.duplicated(["scheme", "log_rate", "trial"]).any():
        errs.append("duplicate (scheme, log_rate, trial) rows")
    plain = df[df.scheme == "plain"].set_index(["log_rate", "trial"]).svc_mean_us
    for i, r in df[df.scheme != "plain"].iterrows():
        p = plain.get((r.log_rate, r.trial))
        if p is None:
            errs.append(f"row {i + 2}: no plain control for rate {r.log_rate} trial {r.trial}")
        elif abs(100 * (r.svc_mean_us - p) / p - float(r.overhead_pct)) > 0.05:
            errs.append(f"row {i + 2}: overhead_pct does not match the formula")


def check_detection(df, errs):
    for i, r in df.iterrows():
        row = i + 2
        if r.detected not in (0, 1):
            errs.append(f"row {row}: detected must be 0 or 1")
        fc = "" if pd.isna(r.failure_class) else r.failure_class
        if fc not in CLASSES:
            errs.append(f"row {row}: unknown failure_class {fc!r}")
        if (r.detected == 1) != (fc != ""):
            errs.append(f"row {row}: detected and failure_class disagree")
        if r.first_bad_index > r.n_entries + 1:
            errs.append(f"row {row}: first_bad_index beyond the log")
    fp = df[(df["case"] == "T0") & (df.detected == 1)]
    for i, r in fp.iterrows():
        errs.append(f"row {i + 2}: FALSE POSITIVE on untampered log ({r.scheme})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--overhead")
    ap.add_argument("--detection")
    ap.add_argument("--trials", type=int, default=10)
    a = ap.parse_args()
    errs = []
    if a.overhead:
        check_overhead(pd.read_csv(a.overhead), a.trials, errs)
    if a.detection:
        check_detection(pd.read_csv(a.detection), errs)
    for e in errs:
        print("FAIL", e)
    print("OK: all checks passed" if not errs else f"{len(errs)} problem(s)")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
