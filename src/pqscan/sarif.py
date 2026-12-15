"""SARIF 2.1.0 output (renders in the GitHub Security tab)."""
from __future__ import annotations

from . import __version__
from .engine import load_rules
from .models import Finding

LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0"}


def to_sarif(findings: list[Finding]) -> dict:
    used = {f.rule_id for f in findings}
    rules = [
        {
            "id": r["id"],
            "name": r["id"].title().replace("-", ""),
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": f"{r['title']}. Quantum-vulnerable public-key cryptography "
                                        "(NIST IR 8547: deprecated after 2030, disallowed after 2035)."},
            "helpUri": "https://csrc.nist.gov/pubs/ir/8547/final",
            "properties": {"tags": ["security", "cryptography", "post-quantum"], "precision": "high"},
        }
        for r in load_rules() if r["id"] in used
    ]
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.algorithm} ({f.usage.replace('_', ' ')}) is quantum-vulnerable. "
                                f"Risk {f.severity} ({f.score}/100), {f.context} code. Finding {f.id}."},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": f.line, "endLine": f.end_line, "startColumn": f.column,
                           "snippet": {"text": f.snippet}}}}],
            "partialFingerprints": {"pqscan/v1": f.fingerprint},
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "score": f.score,
                           "usage": f.usage, "algorithm": f.algorithm, "context": f.context,
                           "confidence": f.confidence, "harvestNowDecryptLater": f.hndl},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "pqscan", "version": __version__,
                                      "informationUri": "https://github.com/Mathdee/pqscan", "rules": rules}},
                  "results": results}],
    }
