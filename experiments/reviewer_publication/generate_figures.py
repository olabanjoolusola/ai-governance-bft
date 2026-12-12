"""Re-use the archived measurements with typography sized for a 6.5-in column."""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np


COLORS = {"issuer-only": "#426b95", "equal-quorum": "#ad701f", "mandatory-quorum": "#08786c", "proxy-local": "#426b95", "national": "#ad701f", "international": "#08786c"}
MARKERS = ["o", "s", "^"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.3, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.alpha": .21, "axes.axisbelow": True, "axes.labelsize": 8.4, "axes.titlesize": 9, "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.frameon": False, "pdf.fonttype": 42, "ps.fonttype": 42})


def save(fig, out, name):
    fig.savefig(out / f"{name}.pdf", facecolor="white")
    fig.savefig(out / f"{name}.png", dpi=300, facecolor="white")
    plt.close(fig)


def line_panels(rows, family, series, out, name, clients):
    fig, axes = plt.subplots(1, 2, figsize=(6.45, 2.8))
    fig.subplots_adjust(left=.10, right=.98, bottom=.19, top=.79, wspace=.4)
    for ax, metric, label, title in zip(axes, ["committed_requests_per_second", "p95_latency_ms"], ["Committed requests/s", "P95 client latency (ms)"], ["(a) Successful throughput", "(b) Tail latency"]):
        for index, (key, text) in enumerate(series):
            selected = sorted([r for r in rows if r["family"] == family and (r["profile"] == key if family == "matched-baseline" else r["name"].rsplit("-c", 1)[0] == key)], key=lambda r: r["concurrency"])
            means = np.array([r[metric + "_mean"] for r in selected])
            bounds = [means - [r[metric + "_ci95_lower"] for r in selected], [r[metric + "_ci95_upper"] for r in selected] - means]
            ax.errorbar([r["concurrency"] for r in selected], means, yerr=bounds, marker=MARKERS[index], label=text, color=COLORS[key], linewidth=1.5, markersize=4.5, capsize=2.6)
        ax.set(xlabel="Concurrent clients", ylabel=label, xticks=clients, ylim=(0, None))
        ax.set_title(title, loc="left", fontweight="bold", pad=6)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=3, fontsize=8, bbox_to_anchor=(.5, .99), handlelength=2.2, columnspacing=1.4)
    save(fig, out, name)


def availability(rows, out):
    mapping = [("direct-equal-quorum-c1", "Equal: all available"), ("equal-one-down-c1", "Equal: federal down"), ("equal-two-down-c1", "Equal: two down"), ("international-c10", "Mandatory: all available"), ("international-optional-down-c10", "Mandatory: optional down"), ("international-mandatory-down-c10", "Mandatory: federal down"), ("international-two-down-c10", "Mandatory: two down"), ("international-loss-20pct-c10", "Mandatory: 20% response loss")]
    lookup = {r["name"]: r for r in rows}
    values = [100 * lookup[k]["total_committed"] / lookup[k]["total_requests"] for k, _ in mapping]
    fig, ax = plt.subplots(figsize=(6.45, 3.0))
    fig.subplots_adjust(left=.39, right=.98, bottom=.18, top=.97)
    bars = ax.barh(np.arange(len(mapping)), values, height=.59, color=[COLORS["equal-quorum"]] * 3 + [COLORS["mandatory-quorum"]] * 5)
    ax.set_yticks(np.arange(len(mapping)), [label for _, label in mapping]); ax.invert_yaxis(); ax.set_xlim(0, 120); ax.set_xlabel("Committed requests (%)"); ax.set_xticks([0, 20, 40, 60, 80, 100]); ax.grid(False, axis="y")
    for bar, (key, _) in zip(bars, mapping):
        row = lookup[key]
        ax.text(bar.get_width() + 1.8, bar.get_y() + bar.get_height()/2, f'{row["total_committed"]}/{row["total_requests"]}', va="center", fontsize=8)
    save(fig, out, "revision_policy_availability")


def verification(rows, out):
    lookup = {r["profile"]: r for r in rows}
    modes = ["issuer-only", "equal-quorum", "mandatory-quorum"]
    fig, axes = plt.subplots(1, 2, figsize=(6.45, 2.65)); fig.subplots_adjust(left=.103, right=.98, top=.91, bottom=.22, wspace=.35)
    for ax, metric, label, title in zip(axes, ["throughput_per_second", "mean_latency_ms"], ["Verified credentials/s", "Mean latency (ms)"], ["(a) Verification throughput", "(b) Verification latency"]):
        x = np.arange(3); means = np.array([lookup[p][metric + "_mean"] for p in modes]); hi = np.array([lookup[p][metric + "_ci95_upper"] for p in modes]); lo = np.array([lookup[p][metric + "_ci95_lower"] for p in modes])
        ax.bar(x, means, yerr=[means-lo, hi-means], capsize=3, width=.62, color=[COLORS[p] for p in modes]); ax.set_xticks(x, ["Issuer\nonly", "Equal\nquorum", "Mandatory\nquorum"]); ax.set_ylabel(label); ax.set_ylim(0, hi.max()*1.18); ax.grid(False, axis="x"); ax.set_title(title, loc="left", fontweight="bold", pad=5)
        for i, v in enumerate(means):
            ax.annotate(f"{v:,.0f}" if metric.startswith("throughput") else f"{v:.2f}", (i, hi[i]), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)
    save(fig, out, "revision_offline_verification")


def architecture(out):
    fig, ax = plt.subplots(figsize=(6.45, 4.85)); fig.subplots_adjust(0, 0, 1, 1)
    ax.set(xlim=(0, 6.45), ylim=(0, 4.85)); ax.axis("off")
    boxes = {}
    def box(key, x, y, w, h, title, lines, fill="#f1f5f9", edge="#52677b", title_size=8.4, body_size=7.6):
        boxes[key] = (x, y, w, h)
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.065", linewidth=.9, edgecolor=edge, facecolor=fill, zorder=3))
        ax.text(x+w/2, y+h/2+.10, title, ha="center", va="center", weight="bold", fontsize=title_size, color="#13263a", zorder=4)
        ax.text(x+w/2, y+h/2-.13, "\n".join(lines), ha="center", va="center", fontsize=body_size, color="#1e3649", linespacing=1.27, zorder=4)
    def end(key, side, fraction=.5):
        x,y,w,h=boxes[key]
        return {"top":(x+w*fraction,y+h),"bottom":(x+w*fraction,y),"left":(x,y+h*fraction),"right":(x+w,y+h*fraction)}[side]
    def arrow(a,b, both=False, text=None, at=None, ls="-", path=None):
        if path:
            from matplotlib.path import Path as MPath
            p=MPath([a,*path,b],[MPath.MOVETO]+[MPath.LINETO]*(len(path)+1)); patch=FancyArrowPatch(path=p,arrowstyle="<->" if both else "-|>",mutation_scale=9,linewidth=.9,color="#566b7b",linestyle=ls,zorder=1)
        else:
            patch=FancyArrowPatch(a,b,arrowstyle="<->" if both else "-|>",mutation_scale=9,linewidth=.9,color="#566b7b",linestyle=ls,zorder=1,shrinkA=1,shrinkB=1)
        ax.add_patch(patch)
        if text:
            ax.text(*at,text,ha="center",va="center",fontsize=7.1,color="#405669",bbox=dict(facecolor="white",edgecolor="none",pad=.45),zorder=2)
    box("app",1.30,4.18,3.85,.53,"Model applicant",["Exact model bytes, evidence and metadata"],fill="#f5f7fa")
    box("coord",.92,3.25,4.61,.66,"Governance coordinator",["Validate and reserve; collect signed votes", "Apply pinned policy and issue credential"],fill="#e3eff9",edge="#426b95")
    for i,(name,title) in enumerate([("federal","Federal"),("state","State"),("industry","Industry"),("rai","Responsible AI")]):
        box(name,.33+i*1.49,2.19,1.30,.70,title,["Simulated review","Own signing key"],fill="#e4f2ed",edge="#438575",title_size=8.2,body_size=7.25)
        arrow(end("coord","bottom",.068+i*.288),end(name,"top"),both=True)
    arrow(end("app","bottom"),end("coord","top"),text="Submission",at=(3.68,4.045))
    ax.text(3.225,3.067,"Concurrent review / signed response",fontsize=7.4,ha="center",va="center",color="#435a6c",bbox=dict(facecolor="white",edgecolor="none",pad=.35))
    box("store",.30,1.05,2.78,.72,"Coordinator-local store",["Atomic credential + hash-linked block", "Persistent request status"],fill="#edf3f9",edge="#426b95")
    box("witness",3.60,1.05,2.55,.72,"Separate checkpoint witness",["Check endorsements and log extension", "Sign and retain the ledger head"],fill="#f0eafa",edge="#8063a1",body_size=7.15)
    arrow(end("coord","left"),end("store","left"),path=[(.11,3.58),(.11,1.41)])
    arrow(end("store","right"),end("witness","left"))
    ax.text(3.34,1.58,"Export",fontsize=6.8,ha="center",va="center",color="#405669")
    box("pins",.30,.13,2.30,.59,"Trusted public configuration",["Pinned keys, policy, revocation"],fill="#fcf3e4",edge="#aa793b",title_size=7.8,body_size=7.25)
    box("verify",3.10,.08,3.05,.69,"Offline relying-party verifier",["Issuer + reviewer proofs; optional bytes", "Verify retained checkpoint and membership"],fill="#e4f2ed",edge="#438575",body_size=7.25)
    arrow(end("pins","right"),end("verify","left"))
    arrow(end("witness","bottom"),end("verify","top",.73))
    arrow(end("store","bottom",.93),end("verify","top",.16),path=[(2.89,.90),(3.59,.90)])
    save(fig, out, "revision_architecture")


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument("results",type=Path); args=parser.parse_args()
    out=Path(__file__).resolve().parent/"figures"; out.mkdir(exist_ok=True)
    rows=json.loads((args.results/"benchmarks/benchmark_aggregate.json").read_bytes()); ver=json.loads((args.results/"benchmarks/verification_aggregate.json").read_bytes())
    architecture(out)
    line_panels(rows,"matched-baseline",[("issuer-only","Issuer only"),("equal-quorum","Equal 3/4"),("mandatory-quorum","Mandatory 3/4")],out,"revision_matched_baselines",[1,10,20])
    line_panels(rows,"network",[("proxy-local","No injected delay"),("national","60 ± 10 ms"),("international","220 ± 30 ms")],out,"revision_concurrent_network",[1,5,10,20])
    availability(rows,out); verification(ver,out)


if __name__ == "__main__":
    main()
