"""Scoring: findings (path, line) vs hand labels.

Definitions
  TP  a labeled true use that has at least one finding inside its line span (or on one of its @alt lines).
      Several findings on the same use count once.
  FN  a labeled true use with no finding.
  FP  a finding (deduplicated by path+line) that lies in no labeled true use.
  decoy false alarms  the subset of FP that lands inside a labeled decoy span.
  file-level precision/recall  same idea per file: a flagged file counts if it contains at least one true use.
                              Fairer to tools that report one inventory entry per file instead of per call site.
"""
from __future__ import annotations

SEV = {"low": 1, "medium": 2, "high": 3}


def score(labels: list[dict], findings: list[dict], scannable_files: int) -> dict:
    tps = [lab for lab in labels if lab["kind"] == "tp"]
    decoys = [lab for lab in labels if lab["kind"] == "decoy"]
    seen = {(f["path"], f["line"]): f for f in findings}
    hits: dict[int, list[dict]] = {}
    fps: list[dict] = []
    for (path, line), f in sorted(seen.items()):
        for i, lab in enumerate(tps):
            if path == lab["path"] and (lab["line"] <= line <= lab["end_line"] or line in lab["alt_lines"]):
                hits.setdefault(i, []).append(f)
                break
        else:
            fps.append(f)
    tp, fp = len(hits), len(fps)
    fn = len(tps) - tp
    decoy_fp = sum(1 for f in fps if any(d["path"] == f["path"] and d["line"] <= f["line"] <= d["end_line"] for d in decoys))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / len(tps) if tps else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else 0.0
    sev_ok = sev_n = 0
    for i, fs in hits.items():
        got = [f["severity"] for f in fs if f.get("severity")]
        if got:
            sev_n += 1
            sev_ok += max(got, key=SEV.get) == tps[i]["severity"]
    tp_files = {lab["path"] for lab in tps}
    flagged = {f["path"] for f in findings}
    file_precision = len(flagged & tp_files) / len(flagged) if flagged else None
    file_recall = len(flagged & tp_files) / len(tp_files) if tp_files else None
    return {
        "file_precision": file_precision, "file_recall": file_recall,
        "tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
        "decoy_fp": decoy_fp, "other_fp": fp - decoy_fp, "fp_per_file": fp / scannable_files if scannable_files else 0.0,
        "severity_agreement": (sev_ok / sev_n) if sev_n else None, "severity_n": sev_n,
        "missed": [{"path": tps[i]["path"], "line": tps[i]["line"], "hard": tps[i]["hard"]} for i in range(len(tps)) if i not in hits],
        "false_alarms": [{"path": f["path"], "line": f["line"]} for f in fps],
    }
