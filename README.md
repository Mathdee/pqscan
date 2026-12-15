# pqscan

pqscan finds code that a future quantum computer could break: RSA, ECDSA, ECDH, Diffie-Hellman, DSA, X25519 and Ed25519. It ranks each finding by how urgent it is and suggests a fix using the new NIST post-quantum standards. Use it from the command line, as a GitHub Action, or as an MCP server for coding agents like Claude Code and Cursor.

Why now: NIST IR 8547 says these algorithms are deprecated after 2030 and disallowed after 2035 ([report](https://csrc.nist.gov/pubs/ir/8547/final)). You can't replace them until you know where they are.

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

A recorded session of an agent using the server is in [docs/demo-transcript.txt](docs/demo-transcript.txt).

## Use it

```bash
# Run straight from GitHub
uvx --from git+https://github.com/Mathdee/pqscan pqscan scan .

pqscan scan . --format sarif -o pqscan.sarif   # for GitHub code scanning
pqscan scan . --format cbom -o cbom.json       # CycloneDX 1.6 crypto bill of materials
pqscan scan . --no-tests --fail-on high        # exit 1 if production code has a high finding
```

With Claude Code:

```bash
claude mcp add pqscan -- uvx --from git+https://github.com/Mathdee/pqscan pqscan-mcp
```

Then ask: "Is this repo quantum-safe? Rank what to fix first." The server can only read the folder it was started in. It has four tools:

| Tool | What it does |
|---|---|
| `scan_repo` | Lists findings, most urgent first |
| `explain_finding` | Explains why it matters and how soon |
| `propose_fix` | Suggests a move to ML-KEM, ML-DSA or SLH-DSA, labeled `verified` or `template` |
| `generate_cbom` | Builds a CycloneDX CBOM |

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

A pull request fails only if it adds a new finding at or above `fail-on`. Findings already on the base branch don't count, and moving code doesn't make it new. Every finding still appears in the Security tab.

## How it works

- **It reads code, not text.** pqscan parses Python, JavaScript and TypeScript with tree-sitter and looks at function calls. A comment, a string, or a variable called `rsa_docs` never triggers it. It follows imports, aliases, constants and multi-line calls.
- **Rules are data.** `src/pqscan/rules.json` has 54 rules, and each one has a passing and a failing test. They cover the Python and Node crypto libraries, JWT libraries, and JWT and TLS settings in config files.
- **Ranking follows harvest-now-decrypt-later.** Key exchange (90) and encryption (85) rank highest, because someone can record the traffic today and decrypt it later. Signatures (55) rank lower. Tests, examples and dead code rank low (`src/pqscan/risk.py`).
- **Fixes are checked.** `propose_fix` only labels code `verified` if the tests run it against the real library: liboqs for Python, `@noble/post-quantum` for JavaScript. JWT and TLS advice is guidance only, because there is no final JOSE identifier for ML-DSA yet.

The MCP server is read-only. It writes a CBOM file only if you start it with `PQSCAN_ALLOW_WRITE=1`, and never outside its root folder. It checks every path (including symlinks), never runs the code it scans, and makes no network calls.

## How well does it work?

I labeled real code by hand. A "use" is a line that generates a key, signs, verifies, encrypts or exchanges keys with RSA, EC or DH. Loading a key doesn't count. Labels and every miss are in [bench/REAL_RESULTS.md](bench/REAL_RESULTS.md).

**Tuning set: 7 repos, 203 uses** (paramiko, sigstore-python, web-push, certbot, awesome-node-auth, clura, python-saml)

| Tool | Precision | Recall |
|---|---|---|
| pqscan, first run | 90% | 36% |
| pqscan, after fixes | 95% | 69% |
| keyword regex (mine) | 19% | 68% |

The first run missed a lot, so I added rules for what it missed. That makes the second row partly tuned to these repos.

**Held-out set: 3 repos, 48 uses** (mitmproxy, msal-python, node-saml). I froze the rules before labeling these.

| Tool | Precision | Recall |
|---|---|---|
| pqscan | 100% | 75% (36 of 48) |
| keyword regex (mine) | 12% | 54% |

With only 48 uses, treat these as accurate to about 10 points. The 12 misses are mostly in node-saml (`crypto.createVerify`, `xml-crypto`, JWT calls where the algorithm is a variable). I left them unfixed so this set stays a fair test.

There is also a small synthetic benchmark I wrote myself ([bench/RESULTS.md](bench/RESULTS.md)). pqscan scores 100% precision and 97% recall there. Since I wrote the test cases, it shows the types of mistakes each tool makes more than how good it is.

## Limits

- Python, JavaScript and TypeScript only, plus a few config rules.
- No data flow. It misses calls hidden behind `getattr`, `eval`, wrappers in other files or `import *`, and algorithm names stored in constants (`RS256`).
- It doesn't report loaded keys, because loading a key doesn't say which algorithm it is.
- It doesn't scan PEM files, certificates or installed dependencies.

## Other tools

`pqc-posture` supports more languages. `@quantakrypto/mcp` is another MCP server for this. `sonar-cryptography` covers Java, Python and Go inside SonarQube. If you need more languages, look at them. pqscan does a narrower job: Python and JS/TS, ranked by harvest-now-decrypt-later risk, with fixes tested against real libraries and results you can rerun.

## Development

```bash
pip install -e ".[dev]"     # add ",pq" to also run the liboqs template tests
pytest -q                   # 155 tests; 3 are skipped without liboqs
ruff check .
python bench/real_eval.py bench/real   # clone the repos listed in bench/REAL_RESULTS.md first
```

Silence a finding with a `pqscan: ignore` comment on that line or the line above. Skip paths with `--exclude GLOB` or a `.pqscanignore` file.

MIT licensed.
