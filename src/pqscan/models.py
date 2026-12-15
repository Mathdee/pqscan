"""Data types shared across the scanner."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

USAGES = ("key_exchange", "encryption", "signature", "unknown")


@dataclass
class Finding:
    id: str
    fingerprint: str
    rule_id: str
    title: str
    language: str
    path: str
    line: int
    end_line: int
    column: int
    snippet: str
    algorithm: str
    usage: str
    parameter: str | None
    confidence: str
    context: str
    score: int
    severity: str
    hndl: bool
    fix: str
    rationale: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def short_hash(*parts: object, n: int = 8) -> str:
    h = hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()
    return h[:n]
