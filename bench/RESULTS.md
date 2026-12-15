# Benchmark results

> **Read this first.** This is a *synthetic* benchmark: the corpus in `bench/corpus/` was written by the author of the scanner, so the decoys favor syntax-tree analysis by construction. It shows the *kind* of error each approach makes, not how the tools rank on arbitrary real-world repositories. Real-repo numbers need real repos (see `bench/README.md`). Do not quote these figures as a real-world benchmark.

Corpus: 19 files in 5 mini-repos, **37 labeled true uses** (3 deliberately hard: reflection / runtime-chosen key type) and **25 decoys** (comments, docstrings, variable names, strings, symmetric keys, a post-quantum-ready TLS config). Labels are in `labels.json`, built from inline markers.

## Results (after run)

| Tool | Precision | Recall | F1 | False alarms (decoy / other) | FP per file | Found / total | File-level P / R |
|---|---|---|---|---|---|---|---|
| pqscan | 100% | 97% | 0.99 | 0 (0 / 0) | 0.00 | 36/37 | 100% / 100% |
| pqc_posture | 72% | 57% | 0.64 | 8 (5 / 3) | 0.42 | 21/37 | 87% / 87% |
| regex_naive | 51% | 76% | 0.61 | 27 (18 / 9) | 1.42 | 28/37 | 82% / 93% |
| regex_calls | 86% | 86% | 0.86 | 5 (2 / 3) | 0.26 | 32/37 | 93% / 93% |

## pqscan before and after fixing the worst misses

| Run | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| before | 34 | 1 | 3 | 97% | 92% |
| after | 36 | 0 | 1 | 100% | 97% |

Ranking check: for the 36 true uses pqscan found, its severity matched the hand-assigned severity 100% of the time. (Severities were assigned by the same author, so treat this as a sanity check of the scoring rules, not independent validation.)

## What each tool got wrong

- **pqscan** missed: `repo_py_auth/auth/keys.py:44` (hard)
- **pqc_posture** missed: `repo_js_api/src/keys.js:10`, `repo_js_api/src/keys.js:16`, `repo_js_api/src/keys.js:34`, `repo_js_api/src/keys.js:41` (hard), `repo_js_api/src/keys.js:45` (hard), `repo_js_api/test/keys.test.js:4`, `repo_js_api/vendor/sshlib/keys.js:3`, `repo_py_auth/auth/keys.py:22`, `repo_py_auth/auth/keys.py:33`, `repo_py_auth/auth/keys.py:44` (hard), `repo_py_tls/config/nginx.conf:4`, `repo_py_tls/tls/kex.py:9`, `repo_py_tls/tls/kex.py:18`, `repo_py_tls/tls/kex.py:26`, `repo_py_tls/tls/pycrypto.py:14`, `repo_ts_webcrypto/src/e2ee.ts:11`
  - false alarms (8): `repo_clean/src/hashing.py:3`, `repo_py_auth/auth/keys.py:3`, `repo_py_auth/auth/keys.py:12`, `repo_py_auth/examples/demo.py:1`, `repo_py_tls/config/nginx.conf:3`, `repo_py_tls/config/pq_ready.conf:2`, `repo_py_tls/tls/pycrypto.py:1`, `repo_ts_webcrypto/src/e2ee.ts:1`
- **regex_naive** missed: `repo_js_api/src/keys.js:41` (hard), `repo_py_auth/auth/keys.py:22`, `repo_py_auth/auth/keys.py:33`, `repo_py_auth/auth/legacy.py:8`, `repo_py_auth/examples/demo.py:5`, `repo_py_tls/tls/kex.py:9`, `repo_py_tls/tls/kex.py:22`, `repo_py_tls/tls/pycrypto.py:10`, `repo_py_tls/tls/pycrypto.py:14`
  - false alarms (27): `repo_clean/src/hashing.py:3`, `repo_clean/src/hashing.py:11`, `repo_clean/src/utils.js:4`, `repo_clean/src/utils.js:5`, `repo_clean/src/utils.js:6`, `repo_js_api/src/keys.js:5`, `repo_js_api/src/keys.js:6`, `repo_js_api/src/keys.js:7`, `repo_js_api/src/keys.js:21`, `repo_js_api/src/keys.js:22`, `repo_py_auth/auth/keys.py:3`, `repo_py_auth/auth/keys.py:8` ...
- **regex_calls** missed: `repo_js_api/src/keys.js:16`, `repo_py_tls/config/app.yaml:2`, `repo_py_tls/tls/kex.py:14`, `repo_ts_webcrypto/src/e2ee.ts:11`, `repo_ts_webcrypto/src/e2ee.ts:32`
  - false alarms (5): `repo_clean/src/hashing.py:3`, `repo_js_api/src/keys.js:3`, `repo_py_auth/auth/keys.py:3`, `repo_py_tls/tls/pycrypto.py:1`, `repo_ts_webcrypto/src/jose.ts:1`

Versions: {"pqscan": "0.1.0", "pqc_posture": "0.4.0"}. Regenerate: `python bench/build_labels.py && python bench/eval.py --run after && python bench/eval.py --report`.
