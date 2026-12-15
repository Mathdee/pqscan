"""MCP server exposing pqscan to coding agents (Claude Code, Cursor, ...).

Security defaults:
  * Every tool is read-only. generate_cbom returns the CBOM; it writes a file only when the server was
    started with PQSCAN_ALLOW_WRITE=1, and then only inside the allowed root.
  * All paths are resolved (symlinks included) and must stay inside the allowed root. The root is
    PQSCAN_ROOT or --root, defaulting to the directory the server was started in.
  * The server never executes scanned code and makes no network calls.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from mcp.types import ToolAnnotations

try:  # mcp >= 2: FastMCP was renamed MCPServer
    from mcp.server.mcpserver import MCPServer as FastMCP
    from mcp.server.mcpserver.exceptions import ToolError
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP
    from mcp.server.fastmcp.exceptions import ToolError

from .cbom import to_cbom
from .explain import explain
from .fixes import propose_fix as _propose_fix
from .models import Finding
from .scanner import scan_path

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

mcp = FastMCP(
    "pqscan",
    instructions=(
        "Finds quantum-vulnerable public-key cryptography (RSA, ECDSA, ECDH, DH, DSA, X25519, Ed25519) in a "
        "codebase using syntax-tree analysis. Call scan_repo first; findings are ranked by real risk "
        "(key exchange and encryption first). Then explain_finding and propose_fix with a finding id."),
)

_state: dict = {"root": Path(os.environ.get("PQSCAN_ROOT") or os.getcwd()).resolve(), "findings": {}}


def _allow_write() -> bool:
    return os.environ.get("PQSCAN_ALLOW_WRITE") == "1"


def safe_path(path: str) -> Path:
    """Resolve path and require it to be inside the allowed root."""
    root: Path = _state["root"]
    p = Path(path)
    p = (root / p) if not p.is_absolute() else p
    real = p.resolve()
    if real != root and root not in real.parents:
        raise ToolError(f"path is outside the allowed root ({root.name}/): refusing to read it")
    if not real.exists():
        raise ToolError(f"no such path: {path}")
    return real


def _lookup(fid: str) -> Finding:
    f = _state["findings"].get(fid)
    if f is None:
        raise ToolError(f"unknown finding id {fid!r}: run scan_repo first (ids are stable for unchanged code)")
    return f


def _brief(f: Finding) -> dict:
    return {"id": f.id, "severity": f.severity, "score": f.score, "algorithm": f.algorithm,
            "parameter": f.parameter, "usage": f.usage, "context": f.context, "confidence": f.confidence,
            "location": f"{f.path}:{f.line}", "snippet": f.snippet, "harvest_now_decrypt_later": f.hndl}


@mcp.tool(annotations=READ_ONLY)
def scan_repo(path: str = ".", include_tests: bool = False, min_severity: str = "low", limit: int = 50) -> dict:
    """Scan a directory (inside the allowed root) for quantum-vulnerable public-key crypto.

    Returns findings ranked most urgent first. Test, example and vendored code is excluded unless
    include_tests is true. min_severity is one of low, medium, high.
    """
    if min_severity not in ("low", "medium", "high"):
        raise ToolError("min_severity must be low, medium or high")
    target = safe_path(path)
    findings = scan_path(target, include_context=include_tests, min_severity=min_severity)
    for f in findings:
        _state["findings"][f.id] = f
    limit = max(1, min(int(limit), 500))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}
    return {"scanned": str(target.relative_to(_state["root"]) or "."), "total": len(findings), "by_severity": counts,
            "returned": min(limit, len(findings)), "findings": [_brief(f) for f in findings[:limit]],
            "note": "Syntax-tree analysis of Python and JavaScript/TypeScript plus a few config rules. "
                    "It does not follow data flow across files or functions."}


@mcp.tool(annotations=READ_ONLY)
def explain_finding(id: str) -> dict:
    """Plain-English explanation of why a finding breaks under a quantum computer and how soon it matters."""
    return explain(_lookup(id))


@mcp.tool(annotations=READ_ONLY)
def propose_fix(id: str) -> dict:
    """Suggest a migration to NIST post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) for a finding.

    The result says whether the template is verified (tested against the real library) or only a
    migration template to review.
    """
    return _propose_fix(_lookup(id))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=not _allow_write(), destructiveHint=False, openWorldHint=False))
def generate_cbom(path: str = ".", write_to: str | None = None) -> dict:
    """Build a CycloneDX 1.6 Cryptographic Bill of Materials for a directory.

    Read-only by default: the CBOM is returned, not written. If the server was started with
    PQSCAN_ALLOW_WRITE=1, write_to (a path inside the allowed root) saves it to disk.
    """
    target = safe_path(path)
    findings = scan_path(target, include_context=True)
    cbom = to_cbom(findings, target=target.name)
    if write_to:
        if not _allow_write():
            raise ToolError("this server is read-only (start it with PQSCAN_ALLOW_WRITE=1 to allow write_to)")
        out = Path(write_to)
        out = (_state["root"] / out) if not out.is_absolute() else out
        out_real = out.parent.resolve() / out.name
        if _state["root"] not in out_real.parents:
            raise ToolError("write_to must be inside the allowed root")
        out_real.write_text(json.dumps(cbom, indent=2), encoding="utf-8")
        return {"written": str(out_real.relative_to(_state["root"])), "components": len(cbom["components"])}
    return {"components": len(cbom["components"]), "cbom": cbom}


def main() -> None:
    ap = argparse.ArgumentParser(prog="pqscan-mcp", description="pqscan MCP server (stdio)")
    ap.add_argument("--root", help="directory the server may read (default: current directory)")
    args = ap.parse_args()
    if args.root:
        _state["root"] = Path(args.root).resolve()
    mcp.run()


if __name__ == "__main__":
    main()
