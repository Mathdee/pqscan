"""Score tools on hand-labeled real repositories.

    python bench/real_eval.py REPOS_DIR            # REPOS_DIR/<name> are checkouts matching bench/real_labels/<name>.candidates.tsv

Labels: one row per source line, `truth` is y or n. The `pqscan`, `regex_naive`, `regex_calls` columns hold what
each tool flagged *when the labels were made* ("before" run for pqscan). The "after" pqscan result is a fresh scan.

Two units:
  line       a labeled line is found only if a finding is on exactly that line
  operation  y-lines in one file within 3 lines of each other are one use (a multi-line call is one operation);
             a finding counts if it is within 3 lines of a y line. Added after seeing the line-level results.
"""
import csv
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "src"))
from pqscan.scanner import scan_path  # noqa: E402

TOL = 3
SRC = (".py", ".js", ".ts", ".tsx", ".mjs", ".cjs", ".jsx")


def load(name):
    with open(HERE / "real_labels" / f"{name}.candidates.tsv", newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t", quoting=csv.QUOTE_NONE))


def clusters(lines):
    out, cur = [], []
    for ln in sorted(lines):
        if cur and ln - cur[-1] > TOL:
            out.append(cur)
            cur = []
        cur.append(ln)
    if cur:
        out.append(cur)
    return out


def score(rows, flagged, source_only=True):
    """rows: labeled rows; flagged: {(path,line)} a tool reported. Returns dict of counts."""
    by_file_y = defaultdict(list)
    by_file_n = defaultdict(list)
    for r in rows:
        if source_only and not r["path"].endswith(SRC):
            continue
        (by_file_y if r["truth"].strip() == "y" else by_file_n)[r["path"]].append(int(r["line"]))
    fl = defaultdict(list)
    for p, ln in flagged:
        if not source_only or p.endswith(SRC):
            fl[p].append(ln)
    c = dict(line_tp=0, line_fn=0, line_fp=0, line_tp_f=0, op_tp=0, op_fn=0, op_good=0, op_bad=0, unlabeled=[])
    for p, ys in by_file_y.items():
        for ln in ys:
            c["line_tp" if ln in fl.get(p, ()) else "line_fn"] += 1
        for cl in clusters(ys):
            hit = any(lo - TOL <= f <= hi + TOL for f in fl.get(p, ()) for lo, hi in [(cl[0], cl[-1])])
            c["op_tp" if hit else "op_fn"] += 1
    for p, fs in fl.items():
        ys, ns = by_file_y.get(p, []), by_file_n.get(p, [])
        for f in fs:
            if f in ys:
                c["line_tp_f"] += 1
            elif f in ns:
                c["line_fp"] += 1
            if any(abs(f - y) <= TOL for y in ys):
                c["op_good"] += 1
            elif any(abs(f - n) <= TOL for n in ns):
                c["op_bad"] += 1
            else:
                c["unlabeled"].append((p, f))
    return c


def main(repos_dir):
    repos_dir = Path(repos_dir)
    names = sorted(p.name[:-len(".candidates.tsv")] for p in (HERE / "real_labels").glob("*.candidates.tsv"))
    tools = {"pqscan before": {}, "pqscan after": {}, "regex_calls": {}, "regex_naive": {}}
    unl, drift, total_rows = [], 0, 0
    for n in names:
        rows = load(n)
        for r in rows:
            total_rows += 1
            f = repos_dir / n / r["path"]
            try:
                real = f.read_text(errors="ignore").splitlines()[int(r["line"]) - 1].strip()[:160]
                if real != r["source"].strip()[:160]:
                    drift += 1
            except (OSError, IndexError):
                drift += 1
        flags = {"pqscan before": {(r["path"], int(r["line"])) for r in rows if r["pqscan"].strip()},
                 "regex_calls": {(r["path"], int(r["line"])) for r in rows if r["regex_calls"].strip()},
                 "regex_naive": {(r["path"], int(r["line"])) for r in rows if r["regex_naive"].strip()},
                 "pqscan after": {(f.path, f.line) for f in scan_path(repos_dir / n)}}
        for t, fl in flags.items():
            c = score(rows, fl)
            tools[t][n] = c
            if t == "pqscan after":
                unl += [(n, p, ln) for p, ln in c["unlabeled"]]
    print(f"label/source drift: {drift} of {total_rows} rows differ from the checkout (0 means same commit)\n")
    print("| Tool | line P | line R | operation P | operation R | ops found |")
    print("|---|---|---|---|---|---|")
    for t, per in tools.items():
        tot = {k: sum(c[k] for c in per.values()) for k in
               ("line_tp", "line_fn", "line_fp", "line_tp_f", "op_tp", "op_fn", "op_good", "op_bad")}
        lp = tot["line_tp_f"] / max(tot["line_tp_f"] + tot["line_fp"], 1)
        lr = tot["line_tp"] / max(tot["line_tp"] + tot["line_fn"], 1)
        op = tot["op_good"] / max(tot["op_good"] + tot["op_bad"], 1)
        orr = tot["op_tp"] / max(tot["op_tp"] + tot["op_fn"], 1)
        print(f"| {t} | {lp:.0%} | {lr:.0%} | {op:.0%} | {orr:.0%} | {tot['op_tp']}/{tot['op_tp'] + tot['op_fn']} |")
    print(f"\nnew pqscan findings on lines that have no label within {TOL} lines: {len(unl)} (see unlabeled TSV)")
    with open(HERE / "real_labels" / "unlabeled_after.tsv", "w") as fh:
        fh.write("repo\tpath\tline\tsource\ttruth\n")
        for n, p, ln in unl:
            try:
                s = (repos_dir / n / p).read_text(errors="ignore").splitlines()[ln - 1].strip()[:160]
            except OSError:
                s = ""
            fh.write(f"{n}\t{p}\t{ln}\t{s}\t\n")
    for n in names:
        c = tools["pqscan after"][n]
        print(f"  {n}: ops {c['op_tp']}/{c['op_tp'] + c['op_fn']}, labeled-n hits {c['op_bad']}, unlabeled {len(c['unlabeled'])}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "bench/real")
