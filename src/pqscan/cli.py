"""Command line interface: pqscan scan <path> [--format text|json|sarif|cbom]."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cbom import to_cbom
from .models import Finding
from .sarif import to_sarif
from .scanner import SEVERITY_ORDER, scan_path

COLOR = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[2m"}


def load_baseline(path: str) -> set[str]:
    data = json.loads(Path(path).read_text("utf-8"))
    items = data["findings"] if isinstance(data, dict) else data
    return {f["fingerprint"] for f in items}


def new_findings(findings: list[Finding], baseline_fps: set[str]) -> list[Finding]:
    return [f for f in findings if f.fingerprint not in baseline_fps]


def render_text(findings: list[Finding], color: bool) -> str:
    if not findings:
        return "No quantum-vulnerable public-key crypto found.\n"
    lines = []
    for f in findings:
        tag = f"{f.severity.upper():6}"
        if color:
            tag = f"{COLOR[f.severity]}{tag}\033[0m"
        param = f" {f.parameter}" if f.parameter else ""
        lines.append(f"{tag} {f.score:3}  {f.path}:{f.line}  {f.algorithm}{param} [{f.usage}] ({f.context})  {f.id}")
        lines.append(f"            {f.snippet}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}
    lines.append(f"\n{len(findings)} findings: {counts['high']} high, {counts['medium']} medium, {counts['low']} low")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqscan", description="Find quantum-vulnerable public-key crypto in code.")
    ap.add_argument("--version", action="version", version=f"pqscan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan a directory or file")
    sc.add_argument("path", nargs="?", default=".")
    sc.add_argument("--format", choices=["text", "json", "sarif", "cbom"], default="text")
    sc.add_argument("-o", "--output", help="write to this file instead of stdout")
    sc.add_argument("--min-severity", choices=["low", "medium", "high"], default="low")
    sc.add_argument("--no-tests", action="store_true", help="skip test, example and vendored code")
    sc.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip matching paths (repeatable); .pqscanignore in the scanned root is also read")
    sc.add_argument("--baseline", help="JSON from an earlier `--format json` run; only findings not in it count")
    sc.add_argument("--fail-on", choices=["low", "medium", "high"], help="exit 1 if a (new) finding at or above this severity exists")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print(f"pqscan: no such path: {root}", file=sys.stderr)
        return 2
    findings = scan_path(root, include_context=not args.no_tests, min_severity=args.min_severity,
                          exclude=args.exclude)
    gating = findings
    if args.baseline:
        gating = new_findings(findings, load_baseline(args.baseline))

    if args.format == "text":
        out = render_text(findings, color=sys.stdout.isatty() and not args.output)
        if args.baseline:
            out += f"{len(gating)} new since baseline\n"
    elif args.format == "json":
        out = json.dumps({"tool": "pqscan", "version": __version__, "findings": [f.to_dict() for f in findings]}, indent=2)
    elif args.format == "sarif":
        out = json.dumps(to_sarif(findings), indent=2)
    else:
        out = json.dumps(to_cbom(findings, target=root.resolve().name), indent=2)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        bad = [f for f in gating if SEVERITY_ORDER[f.severity] >= floor]
        if bad:
            print(f"pqscan: {len(bad)} {'new ' if args.baseline else ''}finding(s) at or above {args.fail_on}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
