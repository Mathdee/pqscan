"""Walk a directory tree and produce ranked findings."""
from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable
from pathlib import Path

from . import __version__
from .analyze import analyze_js, analyze_python
from .context import classify_path
from .engine import Match, match_call, match_config_line, ref_names
from .models import Finding, short_hash
from .risk import HNDL_USAGES, score_finding

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build",
             "site-packages", ".tox", ".mypy_cache", ".pytest_cache", ".next", "target", ".idea", ".vscode"}
LANG_BY_EXT = {".py": ("python", "python"), ".js": ("javascript", "javascript"), ".mjs": ("javascript", "javascript"),
               ".cjs": ("javascript", "javascript"), ".jsx": ("javascript", "javascript"),
               ".ts": ("javascript", "typescript"), ".tsx": ("javascript", "tsx")}
CONFIG_EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".cnf", ".env", ".properties"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "poetry.lock", "Pipfile.lock",
              "tsconfig.json"}
MAX_BYTES = 1_000_000
GENERIC_SIG = "PY-CRYPTOGRAPHY-SIGN-OUTER"
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


def load_ignore(root: Path, extra: Iterable[str] = ()) -> list[str]:
    """Patterns from <root>/.pqscanignore (one per line, # comments) plus any extras."""
    pats = [p.strip() for p in extra if p.strip()]
    f = root / ".pqscanignore" if root.is_dir() else None
    if f is not None and f.is_file():
        pats += [ln.strip() for ln in f.read_text("utf-8", "replace").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
    return pats


def is_ignored(rel: str, patterns: list[str]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    for p in patterns:
        d = p.rstrip("/")
        if rel == d or rel.startswith(d + "/") or fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def iter_files(root: Path) -> Iterable[Path]:
    """Yield regular files under root. Symlinks are never followed out of the root."""
    root_real = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                real = p.resolve()
                if root_real != real and root_real not in real.parents:
                    continue
                if p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p


def _snippet(lines: list[str], start: int, end: int) -> str:
    chunk = [ln.strip() for ln in lines[start - 1:min(end, start + 2)] if ln.strip()]
    s = " ".join(chunk)
    return s if len(s) <= 200 else s[:197] + "..."


def _make(m: Match, language: str, rel: str, line: int, end_line: int, col: int, snippet: str,
          context: str) -> Finding:
    score, sev, reasons = score_finding(m.usage, context, m.confidence, m.algorithm, m.parameter)
    fp = short_hash(m.rule["id"], rel, " ".join(snippet.split()), n=12)
    return Finding(
        id="PQ-" + short_hash(m.rule["id"], rel, line, col), fingerprint=fp, rule_id=m.rule["id"],
        title=m.rule["title"], language=language, path=rel, line=line, end_line=end_line, column=col,
        snippet=snippet, algorithm=m.algorithm, usage=m.usage, parameter=m.parameter,
        confidence=m.confidence, context=context, score=score, severity=sev,
        hndl=m.usage in HNDL_USAGES, fix=m.fix, rationale=reasons)


def scan_file(path: Path, rel: str) -> list[Finding]:
    ext = path.suffix.lower()
    try:
        src = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in src[:4096]:
        return []
    out: list[Finding] = []
    base_ctx = classify_path(rel)
    text_lines = src.decode("utf-8", "replace").splitlines()
    if ext in LANG_BY_EXT and not path.name.endswith((".min.js", ".bundle.js")):
        family, kind = LANG_BY_EXT[ext]
        calls = analyze_python(src, ref_names()) if family == "python" else analyze_js(src, kind)
        full_text = src.decode("utf-8", "replace")
        for c in calls:
            if c.ignored:
                continue
            for m in match_call(c, family):
                rule = m.rule
                if "file_regex" in rule and not re.search(rule["file_regex"], full_text):
                    continue
                line, end_line, col = c.line, c.end_line, c.col
                if "anchor_outer" in rule:  # only meaningful as an argument of one of these calls
                    if c.outer_method not in rule["anchor_outer"]:
                        continue
                    line, end_line, col = c.outer_line, c.outer_line, c.outer_col
                elif c.outer_method in rule.get("prefer_outer", ()):  # report the sign()/verify() call itself
                    line, end_line, col = c.outer_line, c.outer_line, c.outer_col
                ctx = "dead" if c.dead and base_ctx == "production" else base_ctx
                lang = "python" if family == "python" else ("typescript" if kind in ("typescript", "tsx") else "javascript")
                out.append(_make(m, lang, rel, line, end_line, col, _snippet(text_lines, line, end_line), ctx))
        # a generic "signature, key type set elsewhere" finding is redundant where a specific one is on the same line
        specific = {(f.line) for f in out if f.rule_id != GENERIC_SIG}
        out = [f for f in out if f.rule_id != GENERIC_SIG or f.line not in specific]
    elif ext in CONFIG_EXT or path.name in {"nginx.conf"}:
        if path.name in SKIP_FILES:
            return []
        for i, line in enumerate(text_lines, 1):
            if len(line) > 500 or "pqscan: ignore" in line:
                continue
            for m in match_config_line(line, lambda globs: any(fnmatch.fnmatch(path.name, g) for g in globs)):
                out.append(_make(m, "config", rel, i, i, 1, line.strip()[:200], base_ctx))
    return out


def scan_path(root: str | Path, include_context: bool = True, min_severity: str = "low",
              exclude: Iterable[str] = ()) -> list[Finding]:
    root = Path(root)
    files = [root] if root.is_file() else list(iter_files(root))
    base = root.parent if root.is_file() else root
    ignore = load_ignore(root, exclude)
    findings: list[Finding] = []
    for p in files:
        rel = p.relative_to(base).as_posix()
        if ignore and is_ignored(rel, ignore):
            continue
        findings.extend(scan_file(p, rel))
    seen: set[str] = set()
    uniq = []
    for f in findings:
        if f.id in seen:
            continue
        seen.add(f.id)
        uniq.append(f)
    if not include_context:
        uniq = [f for f in uniq if f.context == "production"]
    floor = SEVERITY_ORDER[min_severity]
    uniq = [f for f in uniq if SEVERITY_ORDER[f.severity] >= floor]
    uniq.sort(key=lambda f: (-f.score, f.path, f.line))
    return uniq


def scanner_version() -> str:
    return __version__
