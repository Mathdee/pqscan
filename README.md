# pqscan

pqscan scans your code for public-key cryptography that could be broken
by future quantum computers. It detects RSA, ECDSA, ECDH,
Diffie-Hellman, DSA, X25519 and Ed25519.

It ranks each finding by risk and suggests how to migrate to NIST's
post-quantum standards. You can use it as a CLI, a GitHub Action, or an
MCP server that coding agents like Claude Code and Cursor can use.

NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable
public-key algorithms after 2030 and disallows them after 2035. This
means teams need to know where they are using these algorithms before
they can replace them.

The report is available
[here](https://csrc.nist.gov/pubs/ir/8547/final).

``` text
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

A demo of an AI agent using the MCP server is available in
[`docs/demo-transcript.txt`](https://claude.ai/chat/docs/demo-transcript.txt).

## Install and use

``` bash
# Run directly from GitHub (until pqscan is on PyPI)
uvx --from git+https://github.com/Mathdee/pqscan pqscan scan .

# GitHub code scanning format
pqscan scan . --format sarif -o pqscan.sarif

# CycloneDX 1.6 CBOM
pqscan scan . --format cbom -o cbom.json

# Exit with code 1 if production code has high-risk findings
pqscan scan . --no-tests --fail-on high
```

To use pqscan with Claude Code, run:

``` bash
claude mcp add pqscan -- uvx --from git+https://github.com/Mathdee/pqscan pqscan-mcp
```

The server can only access the directory it was started in.

You can then ask Claude something like: "Is this repo quantum-safe? Rank
what to fix first."

The MCP server has four tools:

  -------------------------------------------------------------------------------------------
  Tool                                                    Purpose
  ------------------------------------------------------- -----------------------------------
  `scan_repo(path, include_tests, min_severity, limit)`   Scans the repository and lists the
                                                          most urgent findings first.

  `explain_finding(id)`                                   Explains the issue, its urgency and
                                                          whether harvest-now-decrypt-later
                                                          applies.

  `propose_fix(id)`                                       Suggests a migration to ML-KEM,
                                                          ML-DSA or SLH-DSA. Fixes are marked
                                                          `verified` or `template`.

  `generate_cbom(path)`                                   Generates a CycloneDX 1.6 CBOM. It
                                                          is only written to disk if writing
                                                          is enabled.
  -------------------------------------------------------------------------------------------

### GitHub Action

Add this file to `.github/workflows/pqscan.yml`:

``` yaml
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

The action only fails a pull request when it introduces new findings at
or above the selected severity.

It compares findings against the PR's base branch using the rule, file
and code text. Moving code around does not count as a new finding.

All findings are still uploaded as SARIF and appear in GitHub's Security
tab.

The comparison logic is tested against real Git histories in
`tests/test_action.py`.

## How it works

### 1. Finding cryptography

pqscan uses tree-sitter to parse Python, JavaScript and TypeScript.

It looks for actual function calls instead of just searching for words.
This means comments, strings and variable names like `rsa_docs` won't
trigger false findings.

It also handles imports, aliases, module-level string constants, literal
subscripts and multi-line calls.

### 2. Detection rules

`src/pqscan/rules.json` contains 54 rules covering:

-   **Python:** `cryptography`, PyCryptodome, python-rsa, python-ecdsa,
    PyJWT, josepy, paramiko and xmlsec.
-   **JavaScript:** Node `crypto`, WebCrypto, `jsonwebtoken`, `jose`,
    node-forge and node-rsa.
-   **Configuration:** JWT algorithms and TLS key-exchange settings.

Every rule has a passing and failing test. A rule without both tests
causes the test suite to fail.

### 3. Risk ranking

Findings are ranked based on how serious they are:

  ------------------------------------------------------------------------
  Finding                                      Score Reason
  --------------------- ---------------------------- ---------------------
  Key exchange                                    90 Recorded traffic
                                                     could be decrypted
                                                     later by a quantum
                                                     computer.

  Public-key encryption                           85 Encrypted data could
                                                     be collected now and
                                                     decrypted later.

  Unknown key                                     60 The algorithm is
  generation                                         known, but its
                                                     purpose isn't clear.

  Digital signatures                              55 A quantum computer
                                                     could eventually
                                                     forge signatures.
  ------------------------------------------------------------------------

Dead code, tests, examples and vendored code receive lower scores.

The ranking logic is in `src/pqscan/risk.py`.

### 4. Suggested fixes

The `propose_fix` tool suggests migrations to post-quantum algorithms.

Some fixes are tested against the actual libraries:

-   Python templates use liboqs with ML-KEM-768 and ML-DSA-65.
-   JavaScript templates use `@noble/post-quantum` 0.8.0.

JWT and TLS suggestions are currently configuration guidance and marked
`verified: false`, since there is no final JOSE identifier for ML-DSA
yet.

## Security of the MCP server

All four MCP tools are read-only by default.

`generate_cbom` can write a file, but only when the server is started
with `PQSCAN_ALLOW_WRITE=1`. Even then, it can only write inside the
allowed directory.

The server also:

-   Checks all paths, including symlinks, to prevent access outside its
    allowed directory.
-   Supports a custom root through `--root` or `PQSCAN_ROOT`.
-   Never runs the code it scans.
-   Makes no network requests.
-   Limits the number of returned findings (50 by default).

The tests cover path traversal, absolute paths and symlinks pointing
outside the allowed directory.

## Evaluation

I tested pqscan against real open-source repositories and manually
checked which cryptographic operations it should detect.

A use counts if the code generates a key, signs, verifies, encrypts or
performs a key exchange using RSA, EC or DH. Simply loading a key does
not count.

The full methodology, labels and missed findings are available in
[`bench/REAL_RESULTS.md`](https://claude.ai/chat/bench/REAL_RESULTS.md).

### Real repositories used for testing

**Tuning set: 7 repositories, 203 uses**

Repositories: paramiko, sigstore-python, web-push, certbot,
awesome-node-auth, clura and python-saml.

  Tool                  Precision   Recall
  ------------------- ----------- --------
  pqscan, first run           90%      36%
  pqscan, current             95%      69%
  API-call regex              71%      38%
  Keyword regex               19%      68%

The first results showed that pqscan was missing quite a few uses. I
went through those misses and added rules for things like paramiko,
xmlsec, josepy, Diffie-Hellman and padding arguments inside `sign()`
calls.

The current results are from the same repositories used to improve the
scanner, so they are partly tuned to this dataset.

**Held-out set: 3 repositories, 48 uses**

Repositories: mitmproxy, msal-python and node-saml.

I froze the rules before testing these repositories.

  Tool               Precision        Recall
  ---------------- ----------- -------------
  pqscan                  100%   75% (36/48)
  API-call regex           75%           40%
  Keyword regex            12%           54%

With only 48 uses, these percentages have roughly 10 percentage points
of uncertainty.

pqscan missed 12 uses, mostly in node-saml. These included
`crypto.createVerify`, `xml-crypto` calls and JWT calls where the
algorithm was stored in a variable.

I left these misses documented rather than fixing them against the
held-out set, since that would turn it into more tuning data.

### Synthetic benchmark

The synthetic benchmark uses 5 small repositories I created, with 37
real uses and 25 decoys.

  Tool                  Precision   Recall
  ------------------- ----------- --------
  pqscan                     100%      97%
  Keyword regex               51%      76%
  pqc-posture 0.4.0           72%      57%

Since I created the test repositories and decoys myself, these results
mainly show the types of mistakes each approach makes. They don't tell
us much about real-world performance.

Full results are in
[`bench/RESULTS.md`](https://claude.ai/chat/bench/RESULTS.md).

## Limitations

pqscan currently has some limitations:

-   Only supports Python, JavaScript and TypeScript, plus a few
    configuration rules. No Go, Java, Rust, C or C#.
-   Does not track data flow between files.
-   Cannot detect some indirect calls through `getattr`, `eval`,
    wrappers in other files or wildcard imports.
-   Can miss algorithm names stored in constants or variables, such as
    `RS256` or `rsa-sha256`.
-   Does not report loaded keys because loading a PEM key alone doesn't
    reveal its algorithm.
-   Infers the purpose of a key from the function call. Key generation
    without a clear purpose is ranked as unknown.
-   Configuration rules only cover single-line JWT and TLS settings.
-   Does not scan PEM files, X.509 certificates or installed
    dependencies. `node_modules` and `site-packages` are skipped.

## Other tools

There are already a few tools working on similar problems:

-   **pqc-posture:** Uses regex and supports more languages, SARIF and
    CBOM.
-   **@quantakrypto/mcp:** An MCP server with scanning, CBOM generation
    and migration tools.
-   **sonar-cryptography:** Supports Java, Python and Go through
    SonarQube.

If you need support for more languages, these are worth looking at.

pqscan focuses on a narrower problem: syntax-aware detection for Python
and JavaScript/TypeScript, risk ranking based on
harvest-now-decrypt-later, fixes tested against real libraries and
benchmarks that anyone can reproduce.

## Development

``` bash
# Install for development
pip install -e ".[dev]"

# Add ,pq to also run Python template tests (builds liboqs)
pip install -e ".[dev,pq]"

# Run tests
pytest -q

# Lint
ruff check .

# Run benchmarks
python bench/build_labels.py
python bench/eval.py --run after
python bench/eval.py --report

# Evaluate against real repositories
python bench/real_eval.py bench/real
```

There are currently 154 tests. Three tests require liboqs and are
skipped if it isn't installed.

You can also suppress individual findings with a `pqscan: ignore`
comment on the same line or the line above. To exclude entire paths, use
`--exclude GLOB` or a `.pqscanignore` file.

------------------------------------------------------------------------

MIT licensed.
