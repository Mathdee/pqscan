"""Build labels.json from inline markers in bench/corpus.

Authoring convention (a comment at the end of the line, in any language):
  @tp [sev=high|medium|low] [span=N] [hard=1]   a real use of quantum-vulnerable public-key crypto.
                                                 span = number of lines the use covers (default 1).
                                                 hard = needs data flow or reflection that pqscan does not do.
  @alt                                           another line that is an acceptable place to report the next @tp
                                                 (e.g. the constant holding "RS256" right above the call).
  @decoy [span=N]                                text that mentions crypto but is not a use (comment, docstring,
                                                 variable name, string, symmetric key generation, PQ-ready config).

Markers are an authoring convenience only: no tool reads them, and they contain none of the algorithm
names the baselines search for.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MARK = re.compile(r"@(tp|decoy|alt)\b((?:\s+\w+=\S+)*)")
CORPUS = Path(__file__).parent / "corpus"
CODE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".yaml", ".yml", ".conf", ".json", ".toml"}


def build(corpus: Path = CORPUS) -> dict:
    labels, files = [], 0
    for p in sorted(corpus.rglob("*")):
        if not p.is_file() or p.suffix not in CODE_EXT:
            continue
        files += 1
        rel = p.relative_to(corpus).as_posix()
        pending_alt: list[int] = []
        for n, line in enumerate(p.read_text().splitlines(), 1):
            m = MARK.search(line)
            if not m:
                continue
            kind, opts = m.group(1), dict(o.split("=", 1) for o in m.group(2).split())
            if kind == "alt":
                pending_alt.append(n)
                continue
            span = int(opts.get("span", 1))
            lab = {"path": rel, "line": n, "end_line": n + span - 1, "kind": kind}
            if kind == "tp":
                lab |= {"severity": opts.get("sev", "medium"), "hard": opts.get("hard") == "1", "alt_lines": pending_alt}
                pending_alt = []
            labels.append(lab)
        if pending_alt:
            sys.exit(f"{rel}: @alt with no following @tp")
    return {"corpus": "bench/corpus", "scannable_files": files, "labels": labels}


if __name__ == "__main__":
    out = build()
    (Path(__file__).parent / "labels.json").write_text(json.dumps(out, indent=1) + "\n")
    tp = sum(1 for lab in out["labels"] if lab["kind"] == "tp")
    print(f"{tp} true uses, {len(out['labels']) - tp} decoys, {out['scannable_files']} files -> bench/labels.json")
