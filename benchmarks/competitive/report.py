"""Render aggregate output from run.py; no source or diagnostic text."""
import argparse
import json
from pathlib import Path
from run import metrics

def pct(x):
    return "n/a" if x is None else f"{100*x:.1f}%"

def total(data):
    return metrics(*(sum(v[k] for v in data.values()) for k in ("tp","fp","fn","tn")))

def report(data):
    lines=[]
    add=lines.append
    add("## Tool versions")
    add("")
    for k,v in data["versions"].items():
        add(f"- {k}: {v or 'unavailable'}")
    add("")
    corpus=data["projects"].get("independent")
    if corpus:
        add("## Labeled corpus — each tool's declared scope (not a leaderboard)")
        add("")
        add("| Tool | Sites | TP | FP | FN | TN | Precision | Recall | F1 | Off-anchor |")
        add("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for t,v in corpus["tools"].items():
            if v["status"]!="ok":
                add(f"| {t} | {v['status']} | — | — | — | — | — | — | — | — |")
                continue
            r=total(v["categories"])
            add(f"| {t} | {v['scored_sites']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | {pct(r['precision'])} | {pct(r['recall'])} | {pct(r['f1'])} | {v['off_anchor']} |")
        add("")
        add("### Per-category results (TP/FP/FN/TN)")
        add("")
        tools={t:v["categories"] for t,v in corpus["tools"].items() if v["status"]=="ok"}
        add("| Category | "+" | ".join(tools)+" |")
        add("|---|"+"---:|"*len(tools))
        for c in sorted({c for v in tools.values() for c in v}):
            add("| "+c+" | "+" | ".join("/".join(str(v[c][k]) for k in ("tp","fp","fn","tn")) if c in v else "—" for v in tools.values())+" |")
        add("")
        if "deadcode" in tools:
            add("### Pairwise F1 over the exact same labeled categories")
            add("")
            add("| Competitor | Common sites | DeadCode F1 | Competitor F1 |")
            add("|---|---:|---:|---:|")
            for t,v in tools.items():
                if t=="deadcode":continue
                common=set(v)&set(tools["deadcode"])
                left=total({c:tools["deadcode"][c] for c in common})
                right=total({c:v[c] for c in common})
                add(f"| {t} | {sum(right[k] for k in ('tp','fp','fn','tn'))} | {pct(left['f1'])} | {pct(right['f1'])} |")
            add("")
    add("## Process timing and RSS (not accuracy on real repositories)")
    add("")
    for name,p in data["projects"].items():
        m=p["manifest"]
        add(f"### {name}: {m['files']} Python files, {m['lines']} physical lines")
        add("")
        add("| Tool | First ms | Repeat median ms | First peak MiB | Repeat max peak MiB | Scoped diagnostic sites |")
        add("|---|---:|---:|---:|---:|---:|")
        for t,v in p["tools"].items():
            if v["status"]!="ok":
                add(f"| {t} | {v['status']} | — | — | — | — |")
                continue
            add(f"| {t} | {v['first_ms']:.2f} | {v['repeat_median_ms']:.2f} | {v['first_peak_rss_mib']:.2f} | {v['repeat_peak_rss_mib']:.2f} | {v['scoped_findings']} |")
        add("")
    return "\n".join(lines)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("result",type=Path)
    args=p.parse_args()
    print(report(json.loads(args.result.read_text(encoding="utf-8"))))
