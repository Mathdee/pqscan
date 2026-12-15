#!/usr/bin/env bash
# Scan the working tree, write SARIF, and fail only for findings that are NEW compared with BASE_SHA.
# usage: pr_gate.sh <path> <base-sha|""> <fail-on: low|medium|high> <sarif-out>
set -uo pipefail

SCAN_PATH="${1:-.}"
BASE_SHA="${2:-}"
FAIL_ON="${3:-high}"
SARIF_OUT="${4:-pqscan.sarif}"

BASELINE_ARGS=()
if [ -n "$BASE_SHA" ]; then
  WORK="$(mktemp -d)"
  trap 'git worktree remove --force "$WORK/base" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
  if git worktree add --detach "$WORK/base" "$BASE_SHA" >/dev/null 2>&1; then
    if [ -e "$WORK/base/$SCAN_PATH" ]; then
      pqscan scan "$WORK/base/$SCAN_PATH" --format json -o "$WORK/base.json" || true
    else
      echo '{"findings": []}' > "$WORK/base.json"   # path did not exist before this change
    fi
    BASELINE_ARGS=(--baseline "$WORK/base.json")
  else
    echo "pqscan: cannot check out $BASE_SHA (use actions/checkout with fetch-depth: 0); gating on all findings" >&2
  fi
fi

pqscan scan "$SCAN_PATH" --format sarif -o "$SARIF_OUT"      # SARIF always lists every finding
pqscan scan "$SCAN_PATH" --no-tests --fail-on "$FAIL_ON" "${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"}"
