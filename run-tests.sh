#!/usr/bin/env bash
# Every test suite. Offline: each external service is stubbed, so no accounts or keys are needed.
set -uo pipefail
cd "$(dirname "$0")"
export TZ=America/New_York   # the suites check local-time handling against this zone
fails=0
for t in sidecars/*/test_*.py hooks/*/test_*.py; do
  echo "== $t"
  (cd "$(dirname "$t")" && python3 -B "$(basename "$t")") || fails=$((fails + 1))
done
[ "$fails" = 0 ] && echo "all suites passed" || { echo "$fails suite(s) failed"; exit 1; }
