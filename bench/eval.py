"""Run every scanner over the labeled corpus and write results.

  python bench/eval.py --run before      # writes bench/results/before.csv (+ details)
  python bench/eval.py --run after
  python bench/eval.py --report          # builds bench/RESULTS.md from the runs on disk

Tools: pqscan, regex_naive, regex_calls, pqc_posture (PyPI pqc-posture 0.4.0, library API, regex mode).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import baselines  # noqa: E402
from scoring import score  # noqa: E402

CORPUS = HERE / "corpus"
RESULTS = HERE / "results"
TOOLS = ["pqscan", "pqc_posture", "regex_naive", "regex_calls"]


def run_pqscan() -> list[dict]:
    from pqscan.scanner import scan_path
    return [{"path": f.path, "line": f.line, "severity": f.severity} for f in scan_path(CORPUS, include_context=True)]


def run_pqc_posture() -> list[dict] | None:
    try:
        import pqc_posture
    except ImportError:
        return None
    res = pqc_posture.scan_codebase(str(CORPUS))
    return [{"path": f["file"], "line": f["line"]} for f in res["findings"] if f["quantum_status"] != "SAFE"]


def collect(tool: str) -> list[dict] | None:
    if tool == "pqscan":
        return run_pqscan()
    if tool == "pqc_posture":
        return run_pqc_posture()
    return baselines.scan(CORPUS, tool)


def versions() -> dict:
    out = {}
    try:
        import pqscan
        out["pqscan"] = pqscan.__version__
    except ImportError:
        pass
    try:
        from importlib.metadata import version
        out["pqc_posture"] = version("pqc-posture")
    except Exception:
        pass
    return out


def run(name: str) -> None:
    data = json.loads((HERE / "labels.json").read_text())
    labels, nfiles = data["labels"], data["scannable_files"]
    RESULTS.mkdir(exist_ok=True)
    rows, details = [], {}
    for tool in TOOLS:
        findings = collect(tool)
        if findings is None:
            print(f"skip {tool}: not installed")
            continue
        s = score(labels, findings, nfiles)
        details[tool] = {"missed": s.pop("missed"), "false_alarms": s.pop("false_alarms")}
        rows.append({"run": name, "tool": tool, "findings": len({(f['path'], f['line']) for f in findings}), **s})
    with open(RESULTS / f"{name}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    (RESULTS / f"{name}.details.json").write_text(json.dumps({"versions": versions(), "details": details}, indent=1))
    for r in rows:
        p, rc = r["precision"], r["recall"]
        print(f"{r['tool']:12} TP {r['tp']:2} FP {r['fp']:2} FN {r['fn']:2}  precision {p if p is None else round(p, 3)}  "
              f"recall {rc if rc is None else round(rc, 3)}  decoy FP {r['decoy_fp']}")


def pct(x):
    return "n/a" if x is None else f"{100 * float(x):.0f}%"


def report() -> None:
    runs = {p.stem: list(csv.DictReader(open(p))) for p in sorted(RESULTS.glob("*.csv"))}
    data = json.loads((HERE / "labels.json").read_text())
    labs = data["labels"]
    n_tp = sum(1 for lab in labs if lab["kind"] == "tp")
    n_hard = sum(1 for lab in labs if lab["kind"] == "tp" and lab["hard"])
    n_decoy = len(labs) - n_tp
    latest = "after" if "after" in runs else next(reversed(runs))
    L = ["# Benchmark results\n",
         "> **Read this first.** This is a *synthetic* benchmark: the corpus in `bench/corpus/` was written by the author "
         "of the scanner, so the decoys favor syntax-tree analysis by construction. It shows the *kind* of error each "
         "approach makes, not how the tools rank on arbitrary real-world repositories. Real-repo numbers need real repos "
         "(see `bench/README.md`). Do not quote these figures as a real-world benchmark.\n",
         f"Corpus: {data['scannable_files']} files in 5 mini-repos, **{n_tp} labeled true uses** ({n_hard} deliberately hard: "
         f"reflection / runtime-chosen key type) and **{n_decoy} decoys** (comments, docstrings, variable names, strings, "
         "symmetric keys, a post-quantum-ready TLS config). Labels are in `labels.json`, built from inline markers.\n",
         f"## Results ({latest} run)\n",
         "| Tool | Precision | Recall | F1 | False alarms (decoy / other) | FP per file | Found / total | File-level P / R |",
         "|---|---|---|---|---|---|---|---|"]
    for r in runs[latest]:
        L.append(f"| {r['tool']} | {pct(r['precision'])} | {pct(r['recall'])} | {float(r['f1']):.2f} | "
                 f"{r['fp']} ({r['decoy_fp']} / {r['other_fp']}) | {float(r['fp_per_file']):.2f} | {r['tp']}/{n_tp} | "
                 f"{pct(r['file_precision'])} / {pct(r['file_recall'])} |")
    if "before" in runs and "after" in runs:
        b = next(r for r in runs["before"] if r["tool"] == "pqscan")
        a = next(r for r in runs["after"] if r["tool"] == "pqscan")
        L += ["", "## pqscan before and after fixing the worst misses\n",
              "| Run | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|",
              f"| before | {b['tp']} | {b['fp']} | {b['fn']} | {pct(b['precision'])} | {pct(b['recall'])} |",
              f"| after | {a['tp']} | {a['fp']} | {a['fn']} | {pct(a['precision'])} | {pct(a['recall'])} |"]
    sev = next((r for r in runs[latest] if r["tool"] == "pqscan"), None)
    if sev and sev["severity_agreement"] not in (None, ""):
        L += ["", f"Ranking check: for the {sev['severity_n']} true uses pqscan found, its severity matched the hand-assigned "
                  f"severity {pct(sev['severity_agreement'])} of the time. (Severities were assigned by the same author, so treat this "
                  "as a sanity check of the scoring rules, not independent validation.)"]
    det = json.loads((RESULTS / f"{latest}.details.json").read_text())
    L += ["", "## What each tool got wrong", ""]
    for tool, d in det["details"].items():
        miss = ", ".join(f"`{m['path']}:{m['line']}`" + (" (hard)" if m["hard"] else "") for m in d["missed"]) or "none"
        L.append(f"- **{tool}** missed: {miss}")
        fa = d["false_alarms"]
        if fa:
            L.append(f"  - false alarms ({len(fa)}): " + ", ".join(f"`{x['path']}:{x['line']}`" for x in fa[:12]) + (" ..." if len(fa) > 12 else ""))
    L += ["", f"Versions: {json.dumps(det['versions'])}. Regenerate: `python bench/build_labels.py && python bench/eval.py --run after && python bench/eval.py --report`.", ""]
    (HERE / "RESULTS.md").write_text("\n".join(L))
    print("wrote bench/RESULTS.md")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    if a.run:
        run(a.run)
    if a.report:
        report()
