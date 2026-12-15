"""Risk scoring.

Order of urgency, from highest to lowest:
  1. key exchange / public-key encryption in production code ("harvest now, decrypt later":
     traffic recorded today can be decrypted once a large quantum computer exists)
  2. key generation whose purpose is not visible at the call site
  3. signatures (forgery needs a quantum computer *at attack time*, so these are less urgent)
  4. anything in dead code, tests, examples or vendored code is capped low.
"""
from __future__ import annotations

BASE = {"key_exchange": 90, "encryption": 85, "unknown": 60, "signature": 55}
CONTEXT_CAP = {"production": 100, "dead": 25, "vendored": 30, "example": 25, "test": 20}
HNDL_USAGES = {"key_exchange", "encryption"}


def severity_for(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def score_finding(usage: str, context: str, confidence: str, algorithm: str, parameter: str | None
                  ) -> tuple[int, str, list[str]]:
    reasons: list[str] = []
    score = BASE.get(usage, 60)
    reasons.append(f"base {score} for usage '{usage}'")
    if usage in HNDL_USAGES:
        reasons.append("exposed to harvest-now-decrypt-later")
    if usage == "unknown":
        reasons.append("purpose of the key is not visible at this call site")
    if confidence == "low":
        score -= 10
        reasons.append("-10: low-confidence match")
    cap = CONTEXT_CAP.get(context, 100)
    if score > cap:
        reasons.append(f"capped at {cap}: {context} code")
        score = cap
    if algorithm.startswith("RSA") and parameter and parameter.isdigit() and int(parameter) < 2048:
        reasons.append(f"RSA-{parameter} is already weak against classical attacks")
    return score, severity_for(score), reasons
