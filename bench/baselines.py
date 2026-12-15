"""Two regex scanners I control, written to be reasonable rather than strawmen.

regex_naive  keyword scanner: flags any line mentioning an asymmetric algorithm name (case-insensitive; long names
             match as substrings so camelCase API names like createECDH are caught; RSA/DSA need a word break,
             underscores count as breaks). This is how most grep-style crypto inventories work.
regex_calls  stronger: matches API call names and JWT algorithm identifiers, and skips full-line comments.
Both read exactly the same files as pqscan (code and config extensions, same skipped directories).
"""
from __future__ import annotations

import re
from pathlib import Path

EXT = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".yaml", ".yml", ".conf", ".json", ".toml", ".ini", ".cfg"}
SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}

NAIVE = re.compile(
    r"ecdsa|ecdh|diffie[-_ ]?hellman|x25519|ed25519|[rep]s256|"
    r"(?<![A-Za-z0-9])(?:rsa|dsa)(?![A-Za-z0-9])", re.I)

CALLS = re.compile(
    r"generate_private_key|generate_parameters|generateKeyPair(?:Sync)?\b|createECDH|createDiffieHellman|"
    r"publicEncrypt|privateDecrypt|createSign|createVerify|PKCS1_OAEP|\bRSA\.generate|\bECC\.generate|"
    r"padding\.(?:OAEP|PSS|PKCS1v15)|\bec\.ECDSA|\bec\.ECDH|X25519PrivateKey\.generate|Ed25519PrivateKey\.generate|"
    r"subtle\.(?:generateKey|sign)\(\s*\{?\s*(?:name:\s*)?['\"]?(?:RSA|EC|Ed25519|X25519)|"
    r"(?:algorithms?|alg)\s*[:=]\s*\[?\s*['\"](?:RS|ES|PS)\d{3}|ssl_ecdh_curve\s+(?!.*mlkem)", re.I)


def scan(corpus: Path, kind: str) -> list[dict]:
    rx = NAIVE if kind == "regex_naive" else CALLS
    out = []
    for p in sorted(corpus.rglob("*")):
        if not p.is_file() or p.suffix not in EXT or any(part in SKIP for part in p.relative_to(corpus).parts):
            continue
        rel = p.relative_to(corpus).as_posix()
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            s = line.lstrip()
            if kind == "regex_calls" and (s.startswith("#") or s.startswith("//")):
                continue
            if rx.search(line):
                out.append({"path": rel, "line": n})
    return out
