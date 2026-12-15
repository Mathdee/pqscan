"""Migration suggestions.

Every suggestion is labeled honestly:
  verified=True   the template under pqscan/templates/ is exercised by tests/test_templates.py
                  (round-trip against the real library), so the code actually runs.
  verified=False  a migration *template* or configuration pointer. Check it against your runtime and
                  pin library versions before shipping.
"""
from __future__ import annotations

from importlib import resources

from .models import Finding

FIPS = {"kem": "FIPS 203 (ML-KEM)", "dsa": "FIPS 204 (ML-DSA)", "slh": "FIPS 205 (SLH-DSA)"}


def _tpl(name: str) -> str:
    return resources.files("pqscan").joinpath("templates", name).read_text("utf-8")


def _template(f: Finding, py_name: str, js_name: str) -> tuple[str | None, str | None]:
    if f.language == "python":
        return _tpl(py_name), "python"
    if f.language in ("javascript", "typescript"):
        return _tpl(js_name), "javascript"
    return None, None


def _py_keygen_note(f: Finding) -> dict:
    return {
        "summary": "Decide what this key protects, then use the matching replacement.",
        "steps": [
            "If the key encrypts data or establishes session keys: replace with hybrid X25519 + ML-KEM-768 (FIPS 203).",
            "If the key only signs or authenticates: replace with ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for conservative hash-based signatures.",
            "Keep the classical algorithm alongside the new one (hybrid) until every peer supports the new one.",
        ],
        "template": None, "verified": False, "template_language": None,
    }


def propose_fix(f: Finding) -> dict:
    base = {"finding": f.id, "algorithm": f.algorithm, "usage": f.usage, "location": f"{f.path}:{f.line}",
            "before": f.snippet}
    if f.fix == "kex":
        tpl, tpl_lang = _template(f, "hybrid_kex.py", "hybrid_kex.mjs")
        base |= {
            "summary": "Replace the classical key exchange with hybrid X25519 + ML-KEM-768 (FIPS 203). "
                       "Hybrid keeps today's security if the new algorithm has a flaw, and adds quantum resistance.",
            "standards": [FIPS["kem"], "draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768) for TLS"],
            "template": tpl, "template_language": tpl_lang, "verified": tpl is not None,
            "steps": ["For TLS, prefer enabling the X25519MLKEM768 group in your TLS library (OpenSSL 3.5+, Go 1.24+, "
                      "BoringSSL) over hand-rolled key exchange.",
                      "For application-level exchange, use the hybrid template and bind both public keys into the KDF input."],
        }
    elif f.fix == "pke":
        tpl, tpl_lang = _template(f, "kem_pke.py", "kem_pke.mjs")
        base |= {
            "summary": "Replace RSA public-key encryption with a KEM/DEM construction: ML-KEM-768 to agree on a key, "
                       "AES-256-GCM to encrypt the data.",
            "standards": [FIPS["kem"]],
            "template": tpl, "template_language": tpl_lang, "verified": tpl is not None,
            "steps": ["Existing ciphertexts stay readable only while the RSA private key is kept; re-encrypt long-lived data.",
                      "Run both schemes side by side during rollout (version byte in the envelope)."],
        }
    elif f.fix == "sig":
        tpl, tpl_lang = _template(f, "mldsa_sig.py", "mldsa_sig.mjs")
        base |= {
            "summary": "Replace the signature scheme with ML-DSA-65 (FIPS 204). Use SLH-DSA (FIPS 205) if you want "
                       "a hash-based fallback with conservative assumptions.",
            "standards": [FIPS["dsa"], FIPS["slh"]],
            "template": tpl, "template_language": tpl_lang, "verified": tpl is not None,
            "steps": ["ML-DSA keys and signatures are much larger (about 1.9 KB public key, 3.3 KB signature for ML-DSA-65); "
                      "check size limits in headers, databases and certificates.",
                      "Dual-sign (classical + ML-DSA) while verifiers upgrade."],
        }
    elif f.fix == "jwt":
        base |= {
            "summary": "No finalized JOSE/JWT algorithm identifier for ML-DSA exists yet, so a drop-in swap is not "
                       "possible today. Reduce exposure now and plan the switch.",
            "standards": [FIPS["dsa"], "IETF JOSE/COSE ML-DSA drafts (in progress)"],
            "template": None, "template_language": None, "verified": False,
            "steps": ["Keep RS256/ES256 for interoperability but shorten token lifetime and rotate signing keys.",
                      "Isolate token verification behind one function so the algorithm can change in one place.",
                      "Track the IETF JOSE ML-DSA draft; adopt the registered `alg` value when it is final."],
        }
    elif f.fix == "tls":
        base |= {
            "summary": "Offer a post-quantum hybrid group first in TLS, keep classical groups as fallback.",
            "standards": [FIPS["kem"], "X25519MLKEM768 (hybrid TLS key share)"],
            "template": "# nginx with OpenSSL 3.5 or newer\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n",
            "template_language": "nginx", "verified": False,
            "steps": ["Requires a TLS library with ML-KEM support (for example OpenSSL 3.5+). Verify with "
                      "`openssl s_client -groups X25519MLKEM768 -connect host:443`.",
                      "Other servers and languages use different knobs (Go 1.24+ enables X25519MLKEM768 by default)."],
        }
    else:
        base |= _py_keygen_note(f)
    base["note"] = ("Migration template: review before use." if not base["verified"]
                    else "Template is exercised by this project's tests against the real library.")
    base["diff"] = _pseudo_diff(f, base.get("template"))
    return base


def _pseudo_diff(f: Finding, template: str | None) -> str:
    head = f"--- {f.path}\n+++ {f.path} (suggested)\n@@ line {f.line} @@\n"
    removed = f"-{f.snippet}\n"
    if not template:
        return head + removed + "+# see 'steps': no mechanical replacement exists for this call site\n"
    first = next((ln for ln in template.splitlines() if ln.strip() and not ln.startswith(('"""', "#"))), "")
    return head + removed + f"+# replace with the template below (starts at: {first.strip()[:60]})\n"
