"""Plain-English explanations. Deterministic templates, no model calls."""
from __future__ import annotations

from .models import Finding

_WHY = {
    "key_exchange": ("The shared secret is derived with a classical key exchange. Shor's algorithm on a large "
                     "quantum computer recovers the private value from the public one, so anyone who recorded "
                     "the handshake can later recompute the session key and decrypt the traffic."),
    "encryption": ("Data is encrypted to an RSA public key. Shor's algorithm factors the modulus, so anyone who "
                   "stored the ciphertext can decrypt it once a large quantum computer exists."),
    "signature": ("Signatures rely on the hardness of factoring or discrete logs. A large quantum computer could "
                  "forge them, but only at the moment of attack, so this is less urgent than encryption unless the "
                  "signature must stay trustworthy for many years (firmware, certificates, legal records)."),
    "unknown": ("A classical public-key pair is generated here. Whether it protects confidentiality (urgent) or "
                "only authenticity (less urgent) depends on how the key is used elsewhere; check the callers."),
}

_URGENCY = {
    "high": "Plan the migration first. Anything this protects that must stay secret past ~2035 is already exposed to recording.",
    "medium": "Schedule it after the high-severity items. Needs a decision on hybrid vs pure post-quantum signatures.",
    "low": "Unlikely to matter in production (test, example, vendored or unreachable code). Fix when convenient.",
}


def explain(f: Finding) -> dict:
    timeline = ("NIST IR 8547 sets the transition timeline: quantum-vulnerable public-key algorithms "
                "(RSA, ECDSA, ECDH, DH, DSA) are deprecated after 2030 and disallowed after 2035.")
    return {
        "id": f.id,
        "summary": f"{f.algorithm} ({f.usage.replace('_', ' ')}) at {f.path}:{f.line}"
                   + (f", parameter {f.parameter}" if f.parameter else ""),
        "why_it_breaks": _WHY[f.usage],
        "how_soon": timeline,
        "harvest_now_decrypt_later": f.hndl,
        "urgency": _URGENCY[f.severity],
        "risk": {"score": f.score, "severity": f.severity, "context": f.context, "reasons": f.rationale},
        "confidence": f.confidence,
    }
