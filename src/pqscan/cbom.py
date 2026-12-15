"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generation."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .models import Finding

_PRIMITIVE = {"key_exchange": "key-agree", "encryption": "pke", "signature": "signature", "unknown": "unknown"}
_FUNCTIONS = {"key_exchange": ["keygen"], "encryption": ["encrypt", "decrypt"], "signature": ["sign", "verify"],
              "unknown": ["keygen"]}
_RSA_LEVEL = {1024: 80, 2048: 112, 3072: 128, 4096: 152}
_EC_LEVEL = {"p-256": 128, "secp256r1": 128, "prime256v1": 128, "p-384": 192, "secp384r1": 192, "p-521": 256,
             "secp521r1": 256, "secp256k1": 128, "x25519": 128, "ed25519": 128}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def _classical_level(alg: str, param: str | None) -> int | None:
    if alg.startswith("RSA") and param and param.isdigit():
        return _RSA_LEVEL.get(int(param))
    if param and param.lower() in _EC_LEVEL:
        return _EC_LEVEL[param.lower()]
    if alg.startswith("DH") and param and param.isdigit():
        return _RSA_LEVEL.get(int(param))
    return None


def to_cbom(findings: list[Finding], target: str = "scan") -> dict:
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.algorithm, f.parameter, f.usage), []).append(f)
    components = []
    for (alg, param, usage), fs in groups.items():
        name = f"{alg}-{param}" if param else alg
        algo_props: dict = {
            "primitive": _PRIMITIVE[usage],
            "cryptoFunctions": _FUNCTIONS[usage],
            "nistQuantumSecurityLevel": 0,
        }
        if param:
            algo_props["parameterSetIdentifier"] = str(param)
        level = _classical_level(alg, param)
        if level:
            algo_props["classicalSecurityLevel"] = level
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/algorithm/{_slug(name)}/{_slug(usage)}",
            "name": name,
            "description": f"{alg} used for {usage.replace('_', ' ')}; quantum-vulnerable (Shor's algorithm).",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo_props},
            "evidence": {"occurrences": [{"location": f.path, "line": f.line, "offset": f.column,
                                          "additionalContext": f"{f.id} {f.severity} {f.context}"}
                                         for f in fs[:200]]},
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
            "component": {"type": "application", "name": target, "bom-ref": "target"},
        },
        "components": components,
    }
