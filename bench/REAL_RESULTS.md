# Real-repo results (hand-labeled)

7 repositories: paramiko, sigstore-python, web-push, certbot, awesome-node-auth, clura, python-saml.
Labels: `bench/real_labels/*.candidates.tsv` (y/n per line). Score with `python bench/real_eval.py <dir with the checkouts>`;
the script verifies that every labeled line still matches the checkout (0 of 1481 rows drifted).

## What counts as a use
One line of source is a use if it generates a key, signs, verifies, encrypts or does a key exchange with RSA, EC or DH.
Loading a key, importing a name or mentioning an algorithm is **not** a use (I labeled it n consistently).
Only Python and JS/TS source files are scored; config files, JSON and lock files are out of scope for the call-based rules.

## Two units
- **line**: a labeled line counts as found only if a finding is on exactly that line.
- **use (operation)**: y-lines in one file within 3 lines are one use, so a 5-line `sign(...)` call is one use; a finding
  counts if it is within 3 lines of a y-line. I added this unit **after** seeing the line-level numbers, because a
  multi-line call was being scored as several misses. Both are reported.

## Results

| Tool | Precision (line) | Recall (line) | Precision (use) | Recall (use) | Uses found |
|---|---|---|---|---|---|
| pqscan v0 (before any fix) | 86% | 28% | 90% | 36% | 74/203 |
| **pqscan now** | **93%** | **64%** | **95%** | **69%** | **140/203** |
| API-call regex (mine) | 67% | 31% | 71% | 38% | 78/203 |
| keyword regex (mine) | 11% | 53% | 19% | 68% | 139/203 |

Per repository, uses found now: paramiko 46/53, sigstore-python 35/36, web-push 5/7, awesome-node-auth 6/8,
certbot 39/70, python-saml 8/23, clura 1/6.

## Read this before quoting the numbers
- **The "now" row is in-sample.** I analysed the v0 errors on these 7 repos and wrote rules for them, then re-measured
  on the same repos. The gain is partly fitting. The v0 row is untouched. A held-out set (mitmproxy,
  microsoft-authentication-library-for-python, node-saml) is prepared in `bench/holdout/` with the rules frozen;
  quote held-out numbers once those are labeled.
- 6 of the new findings are on lines nobody labeled (`bench/real_labels/unlabeled_after.tsv`). I read them and
  believe all six are real keygen or sign calls. They are excluded from precision until you confirm.
- 7 findings are on lines labeled n (test fixtures in sigstore `test_key_details.py` passing `padding.PKCS1v15()`
  to a constructor). They are real RSA evidence, but are not a sign or verify call, so by my own definition they are false alarms.
- A fix I made after the first run changed a synthetic-corpus label: pqscan now reports a multi-line `sign()` call on the
  call's first line instead of the padding argument's line, so I marked that line as an acceptable alternative (`@alt`)
  in `bench/corpus/repo_py_auth/auth/keys.py`. The synthetic numbers are unchanged (100% / 97%).
- The keyword regex finds about as many uses (68% vs 69%) but at 19% precision: it flags
  hundreds of lines (certificate configs, docs, constants) that are not uses.

## What changed (all in `src/pqscan/rules.json` and the matcher)
1. Padding and `ec.ECDSA(...)` arguments are reported on the enclosing `sign()` / `verify()` call.
2. A `hashes.SHA*` argument to `.sign()` / `.verify()` is reported as "RSA/ECDSA, key type set elsewhere" (low confidence).
3. Library rules: paramiko key generation and `sign_ssh_data` / `verify_ssh_sig`; xmlsec signature context and RSA
   transforms; josepy `RS*` / `ES*` / `JWS.sign`; the `jws` npm package.
4. Hand-written Diffie-Hellman `pow(g, x, p)`, only when the base and modulus have DH-style names **and** the file looks
   like key-exchange code (diffie / kex / hashlib / cryptography). Plain modular arithmetic is not flagged (tested).

## Still missed (63 of 203 uses)
Algorithm names as constants or defaults (`RS256`, `rsa-sha256` URIs), options such as `key_type = "ecdsa"`,
`xmlsec.Key.load()` and `dsig_ctx.sign()` (python-saml), `JWS.sign` reached through another module's alias, and code
inside docs or template strings (clura). These need either data flow or config-style rules; none is planned for v0.1.
