# pqscan

Find public-key cryptography that a future quantum computer could break (RSA, ECDSA, ECDH, Diffie-Hellman, DSA, X25519, Ed25519) in your code, rank each finding by how urgent it is, and get a migration suggestion based on the NIST post-quantum standards. Runs as a CLI, a GitHub Action, and an **MCP server** that coding agents such as Claude Code and Cursor can call.

NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035, so teams need an inventory of where that crypto lives. See the [NIST report](https://csrc.nist.gov/pubs/ir/8547/final).

```text
$ pqscan scan demo
HIGH    90  app/server.py:17  ECDH [key_exchange] (production)  PQ-98f3b129
            shared = private.exchange(ec.ECDH(), peer_public)
HIGH    85  app/server.py:24  RSA [encryption] (production)  PQ-88e02d63
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
MEDIUM  60  app/server.py:16  EC SECP256R1 [unknown] (production)  PQ-e5080625
            private = ec.generate_private_key(ec.SECP256R1())
MEDIUM  55  app/server.py:29  RSA (JWT) [signature] (production)  PQ-a1293ec1
            return jwt.encode(claims, private_key, algorithm="RS256")

4 findings: 2 high, 2 medium, 0 low
```

A real transcript of an agent calling the server is in [`docs/demo-transcript.txt`](docs/demo-transcript.txt).

## Install and use

```bash
# CLI (from GitHub; swap in `pqscan` once it is on PyPI)
uvx --from git+https://github.com/Mathdee/pqscan pqscan scan .
pqscan scan . --format sarif -o pqscan.sarif     # for GitHub code scanning
pqscan scan . --format cbom  -o cbom.json        # CycloneDX 1.6 CBOM
pqscan scan . --no-tests --fail-on high          # exit 1 on any high finding in production code
```

**Claude Code** (one line; the server can only read the directory it is started in):

```bash
claude mcp add pqscan -- uvx --from git+https://github.com/Mathdee/pqscan pqscan-mcp
```

Then ask: *"Is this repo quantum-safe? Rank what to fix first."* The server exposes four tools:

| Tool | What it returns |
|---|---|
| `scan_repo(path, include_tests, min_severity, limit)` | findings ranked most urgent first |
| `explain_finding(id)` | why it breaks, how soon, harvest-now-decrypt-later or not |
| `propose_fix(id)` | a migration to ML-KEM / ML-DSA / SLH-DSA, labeled **verified** or **template** |
| `generate_cbom(path)` | a CycloneDX 1.6 CBOM (returned, not written, unless writing is enabled) |

### GitHub Action

```yaml
# .github/workflows/pqscan.yml
on: pull_request
permissions: { contents: read, security-events: write }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: Mathdee/pqscan@v0.1.0
        with: { fail-on: high }
```

The pull request fails only for **new** findings at or above `fail-on` (compared with the PR base, matched by rule, file and code rather than line number, so moving code is not "new"). All findings still appear in the Security tab as SARIF. The gate logic is tested against real git histories in `tests/test_action.py`; the workflow YAML itself has not yet been run on GitHub.

## How it works

1. **Parse, don't grep.** Python, JavaScript and TypeScript are parsed with tree-sitter. Rules match *call expressions* (plus a few library constants such as `josepy.RS256`), so a comment, docstring, string, or a variable named `rsa_docs` can never be a finding. Imports and aliases are resolved (`from ... import rsa as _r`, `const { generateKeyPairSync: gk } = require('crypto')`), as are module-level string constants (`ALG = "RS256"`), literal subscripts (`crypto['generateKeyPairSync']`), and multi-line calls.
2. **Rules are data.** `src/pqscan/rules.json` has 54 rules (Python `cryptography`, PyCryptodome, python-rsa, python-ecdsa, PyJWT, josepy, paramiko, xmlsec; Node `crypto`, WebCrypto, `jsonwebtoken`, `jose`, node-forge, node-rsa; JWT algorithm and TLS key-exchange settings in config files). Every rule has a pass and a fail test, and a test fails if a rule has none.
3. **Rank by real risk.** Key exchange (90) and public-key encryption (85) come first because of *harvest now, decrypt later*: traffic recorded today can be decrypted once a quantum computer exists. Key generation whose purpose is not visible is next (60), then signatures (55), which only matter at the moment of forgery. Dead code, tests, examples and vendored code are capped low (see `src/pqscan/risk.py`).
4. **Honest fixes.** `propose_fix` returns code only where this project's tests run it against the real library: Python templates against liboqs (ML-KEM-768, ML-DSA-65), JavaScript templates against `@noble/post-quantum` 0.8.0. JWT and TLS suggestions are configuration guidance marked `verified: false`, because no final JOSE identifier for ML-DSA exists yet.

## Security model of the MCP server

- All four tools are read-only. `generate_cbom` writes a file only if the server is started with `PQSCAN_ALLOW_WRITE=1`, and then only inside the allowed root.
- Every path is resolved (symlinks included) and must stay inside the root: the directory the server was started in, or `--root` / `PQSCAN_ROOT`. Tested, including `..`, absolute paths, and a symlink pointing out.
- The server never executes scanned code, makes no network calls, and caps output (`limit`, default 50).

## Results, and what they do and don't show

On a small labeled benchmark ([`bench/RESULTS.md`](bench/RESULTS.md)) of 37 true uses and 25 decoys across 5 mini-repos:

| Tool | Precision | Recall | False alarms |
|---|---|---|---|
| pqscan | 100% | 97% | 0 |
| keyword regex (mine) | 51% | 76% | 27 |
| API-call regex (mine) | 86% | 86% | 5 |
| pqc-posture 0.4.0 (PyPI, regex mode) | 72% | 57% | 8 |

**Do not read this table as real-world performance.** I wrote the corpus, so the decoys are the kind syntax-tree analysis handles by design. It shows what *kind* of mistakes each approach makes. Replacing it with hand-labeled real repositories is the next step (`bench/README.md` has a workflow for it). pqscan went from 92% to 97% recall on this corpus after fixing two misses found by running it (line numbers for fluent method chains, and literal subscript calls); the before and after runs are both kept in `bench/results/`.

### Real repositories (hand-labeled)

I hand-labeled 7 real repositories (paramiko, sigstore-python, web-push, certbot, awesome-node-auth, clura, python-saml): 203 distinct uses of RSA, EC or DH in source files. A use is key generation, signing, verification, encryption or key exchange; loading a key is not counted. Full method, labels and error analysis: [`bench/REAL_RESULTS.md`](bench/REAL_RESULTS.md).

| Tool | Precision (per use) | Recall (per use) | Recall (per line) |
|---|---|---|---|
| pqscan v0 (first labeling run) | 90% | 36% | 28% |
| **pqscan now** | **95%** | **69%** | **64%** |
| API-call regex (mine) | 71% | 38% | 31% |
| keyword regex (mine) | 19% | 68% | 53% |

**These "now" numbers are in-sample.** I added rules after analysing the errors on these same 7 repos, so the improvement is partly fitting to them. The v0 row is the honest, untouched measurement. A held-out set (3 more repos) is prepared in `bench/holdout/` and has not been used to design any rule.

What it still misses: algorithm names passed as constants (`RS256`, `rsa-sha256` URIs), options like `key_type = "ecdsa"`, xmlsec key loading and `dsig_ctx.sign()`, and docs or template strings. It reports where keys and algorithms are created or used, not every line that mentions them.

## Limitations

- **Languages:** Python and JavaScript/TypeScript, plus three config rules. No Go, Java, Rust, C or C#.
- **No data flow.** A key type chosen at runtime (`generateKeyPairSync(kind)` with `kind` from config) is reported at low confidence as `UNKNOWN-ASYMMETRIC`. A call made through `getattr`, `eval`, a wrapper in another file, or `from x import *` is not seen. The benchmark includes one such miss on purpose.
- **Loading is not generation.** `load_pem_private_key(...)` does not say which algorithm the key uses, so it is not flagged.
- **Key purpose is guessed from the call.** `generate_private_key` alone is reported as `unknown` usage and ranked in the middle.
- **Config rules are line-based text matching**, not parsing, and cover only JWT algorithm names and TLS curve/group directives.
- **Certificates, keys and dependencies:** PEM files, X.509 certificates, and crypto inside installed packages are not scanned (`node_modules`, `site-packages` are skipped).
- **Benchmark:** synthetic and small, see above.

## How it differs from existing tools

Other tools cover this space: `pqc-posture` (regex-based, many languages, SARIF/CBOM), `@quantakrypto/mcp` (an MCP server with scan, CBOM, migration and fix tools), and `sonar-cryptography` (deep Java, Python and Go coverage inside SonarQube). If you need broad language coverage today, use them. pqscan's angle is narrower: syntax-aware matching for Python and JS/TS, risk ranking by harvest-now-decrypt-later, fixes that are tested against the real libraries, and a published, reproducible error comparison.

## Development

```bash
pip install -e ".[dev]"      # add ,pq to also run the Python template tests (builds liboqs)
pytest -q                    # 154 tests (3 need liboqs and skip without it): rules, analyzer, SARIF, CBOM schema, MCP over stdio, PR gate, templates
ruff check .
python bench/build_labels.py && python bench/eval.py --run after && python bench/eval.py --report
```

Suppress a finding with a `pqscan: ignore` comment on the line (or the line above); exclude paths with `--exclude GLOB` or a `.pqscanignore` file.

MIT licensed.
