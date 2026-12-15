#!/usr/bin/env bash
# One-command check of pqscan: install, tests, demo scans, self-scan, synthetic benchmark.
# Usage (from the unzipped folder):  bash run_all.sh
# It prints one report and also saves it to run_report.txt. Paste that file back.
cd "$(dirname "$0")" || exit 1
OUT=run_report.txt
exec > >(tee "$OUT") 2>&1

section() { printf '\n=== %s ===\n' "$1"; }

section "1. Environment"
uname -a
python3 --version
git --version 2>&1 | head -1
node --version 2>&1 | head -1

section "2. Install"
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate 2>/dev/null || source .venv/Scripts/activate
pip install -q -e ".[dev]" 2>&1 | grep -v -i "warning" | tail -5
pip install -q pqc-posture 2>&1 | grep -v -i "warning" | tail -2
pqscan --version

section "3. Tests"
python -m pytest -q -p no:cacheprovider -rs 2>&1 | tail -15
echo "--- ruff"
ruff check . 2>&1 | tail -3

section "4. Demo scan (expect 4 findings: 2 high, 2 medium; none for the RSA comment/variable)"
pqscan scan demo
echo "--- SARIF and CBOM"
pqscan scan demo --format sarif -o demo.sarif && echo "sarif results: $(python -c "import json;print(len(json.load(open('demo.sarif'))['runs'][0]['results']))")"
pqscan scan demo --format cbom -o demo-cbom.json && echo "cbom components: $(python -c "import json;print(len(json.load(open('demo-cbom.json'))['components']))")"
rm -f demo.sarif demo-cbom.json

section "5. Self-scan (expect: none found, exit 0)"
pqscan scan . --fail-on low
echo "exit: $?"

section "6. PR gate against a throwaway git repo (expect: first exit 1, second exit 0)"
T=$(mktemp -d)
(
  cd "$T" && git init -q && git config user.email t@example.com && git config user.name t
  echo "print('hi')" > app.py && git add -A && git commit -qm base
  BASE=$(git rev-parse HEAD)
  printf 'from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.ECDH()\n' > kex.py
  git add -A && git commit -qm "add ecdh"
  bash "$OLDPWD/scripts/pr_gate.sh" . "$BASE" high out.sarif >/dev/null 2>"$T/err.txt"; echo "new ECDH vs base: exit $?"
  bash "$OLDPWD/scripts/pr_gate.sh" . "$(git rev-parse HEAD)" high out.sarif >/dev/null 2>&1; echo "no change vs base: exit $?"
)
rm -rf "$T"

section "7. Synthetic benchmark (expect pqscan about 100% precision / 97% recall)"
python bench/build_labels.py
python bench/eval.py --run after
python bench/eval.py --report >/dev/null
sed -n '/^## Results/,/^## What each tool got wrong/p' bench/RESULTS.md | sed '$d'

section "Done"
echo "Report saved to $OUT"
