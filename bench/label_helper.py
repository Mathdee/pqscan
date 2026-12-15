"""List every line any tool flagged in a real repo, to speed up hand labeling.

    python bench/label_helper.py bench/real/some-app > some-app.candidates.tsv

Columns: path, line, pqscan, regex_naive, regex_calls, source line. Read each in context, decide, and
label independently of which tool flagged it.
"""
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import baselines  # noqa: E402

from pqscan.scanner import scan_path  # noqa: E402


def main(repo: str) -> None:
    root = Path(repo)
    flagged: dict[tuple[str, int], set[str]] = {}
    for f in scan_path(root):
        flagged.setdefault((f.path, f.line), set()).add("pqscan")
    for kind in ("regex_naive", "regex_calls"):
        for f in baselines.scan(root, kind):
            flagged.setdefault((f["path"], f["line"]), set()).add(kind)
    print("path\tline\tpqscan\tregex_naive\tregex_calls\tsource")
    for (path, line), tools in sorted(flagged.items()):
        src = (root / path).read_text(errors="ignore").splitlines()[line - 1].strip()[:160]
        print(f"{path}\t{line}\t{'x' if 'pqscan' in tools else ''}\t{'x' if 'regex_naive' in tools else ''}"
              f"\t{'x' if 'regex_calls' in tools else ''}\t{src}")


if __name__ == "__main__":
    main(sys.argv[1])
