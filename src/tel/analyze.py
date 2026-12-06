"""S4's analysis: tables with confidence intervals and the figures.
Reads data/results/*.csv, writes tables to data/results/ and figures to figures/."""
import argparse
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# two-sided 95% t critical values by degrees of freedom (n - 1)
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
       8: 2.306, 9: 2.262, 10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160,
       14: 2.145, 15: 2.131, 19: 2.093, 29: 2.045}
COLORS = {"plain": "#7f7f7f", "chain": "#1f77b4", "merkle": "#2ca02c", "signed": "#d62728"}


def t95(df_):
    k = max(x for x in T95 if x <= df_) if df_ >= 1 else 1
    return T95[k] if df_ <= 15 or df_ in T95 else 1.96


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def overhead_table(df):
    g = df.groupby(["scheme", "log_rate"])
    rows = []
    for (s, r), x in g:
        n = len(x)
        o = pd.to_numeric(x.overhead_pct, errors="coerce")
        sd = o.std(ddof=1) if n > 1 else float("nan")
        ci = t95(n - 1) * sd / math.sqrt(n) if n > 1 else float("nan")
        rows.append(dict(scheme=s, log_rate=r, n=n,
                         svc_mean_us=x.svc_mean_us.mean(), overhead_mean=o.mean(),
                         overhead_ci95=ci, p99_us=x.lat_p99_us.mean(),
                         cpu_pct=x.cpu_pct.mean(), bytes_per_entry=x.bytes_per_entry.mean(),
                         verify_ms=x.verify_time_ms.mean(),
                         achieved_over_target=(x.achieved_rate / x.log_rate).mean()))
    return pd.DataFrame(rows)


def coverage_table(df):
    keys = ["scheme", "case", "smart", "attacker_has_key", "anchored"]
    rows = []
    for k, x in df.groupby(keys):
        n, d = len(x), int(x.detected.sum())
        lo, hi = wilson(d, n)
        rows.append(dict(zip(keys, k), detected=d, total=n, rate=d / n, wilson_lo=lo, wilson_hi=hi))
    return pd.DataFrame(rows)


def fig_overhead(tab, path):
    fig, ax = plt.subplots(figsize=(6.5, 4))
    for s in ("chain", "merkle", "signed"):
        t = tab[tab.scheme == s].sort_values("log_rate")
        if t.empty:
            continue
        ax.errorbar(t.log_rate, t.overhead_mean, yerr=t.overhead_ci95, marker="o",
                    capsize=3, label=s, color=COLORS[s])
    ax.axhline(0, color=COLORS["plain"], lw=1, ls="--", label="plain (control)")
    ax.set_xscale("log")
    ax.set_xlabel("target log rate (entries/s)")
    ax.set_ylabel("overhead vs plain (% of mean time per append)")
    ax.set_title("Overhead of tamper evidence vs log rate (mean, 95% CI)")
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=300)
    plt.close(fig)


def fig_heatmap(cov, path):
    """Rows = scheme x attacker level x anchoring; columns = tamper cases.
    Blank cells are combinations that do not exist (e.g. a naive attacker has
    no use for a key)."""
    cov = cov[(cov.case != "T0") & ~((cov.scheme == "plain") & (cov.anchored == 1))].copy()
    cov["attacker"] = np.where(cov.smart == 1, "smart", "naive") + np.where(cov.attacker_has_key == 1, " + key", "")
    cov["row"] = cov.scheme + " | " + cov.attacker + " | " + np.where(cov.anchored == 1, "anchored", "no anchor")
    order = {"plain": 0, "chain": 1, "merkle": 2, "signed": 3}
    cov["o"] = cov.scheme.map(order)
    pv = cov.pivot_table(index=["o", "row"], columns="case", values="rate")
    cols = sorted(pv.columns, key=lambda c: int(c[1:]))
    pv = pv[cols].sort_index(ascending=[True, True])
    labels = [r for _, r in pv.index]
    fig, ax = plt.subplots(figsize=(8, 0.3 * len(pv) + 1.6))
    cmap = plt.get_cmap("RdYlGn").copy()
    cmap.set_bad("#f2f2f2")
    im = ax.imshow(np.ma.masked_invalid(pv.values), vmin=0, vmax=1, cmap=cmap, aspect="auto")
    ax.set_xticks(range(len(cols)), cols)
    ax.set_yticks(range(len(pv)), labels, fontsize=8)
    for i in range(pv.shape[0]):
        for j in range(pv.shape[1]):
            if not np.isnan(pv.values[i, j]):
                ax.text(j, i, f"{pv.values[i, j]:.0%}", ha="center", va="center", fontsize=7)
    ax.set_title("Detection rate by scheme, attacker and tamper case")
    fig.colorbar(im, ax=ax, label="share of runs detected")
    fig.tight_layout()
    fig.savefig(path, dpi=300)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--overhead", default="data/results/overhead.csv")
    ap.add_argument("--detection", default="data/results/detection.csv")
    ap.add_argument("--figures", default="figures")
    ap.add_argument("--results", default="data/results")
    a = ap.parse_args()
    os.makedirs(a.figures, exist_ok=True)
    if os.path.exists(a.overhead):
        tab = overhead_table(pd.read_csv(a.overhead))
        tab.round(3).to_csv(os.path.join(a.results, "overhead_table.csv"), index=False)
        fig_overhead(tab, os.path.join(a.figures, "F1_overhead_vs_rate.png"))
        print(tab.round(2).to_string(index=False))
    if os.path.exists(a.detection):
        cov = coverage_table(pd.read_csv(a.detection))
        cov.round(3).to_csv(os.path.join(a.results, "coverage_table.csv"), index=False)
        fig_heatmap(cov, os.path.join(a.figures, "F3_detection_heatmap.png"))
        print(f"coverage table: {len(cov)} rows")


if __name__ == "__main__":
    main()
