#!/usr/bin/env bash
# Load-tests the call path (backend POST /v1/events/start + /end) with k6 and
# writes the k6 summary to .cache/perf-summary.txt. Record the result in
# docs/perf/. Needs Docker with Compose; nothing touches a real deployment.
#
#   scripts/perf.sh                    100 calls/s for 1 minute
#   RATE=300 DURATION=2m scripts/perf.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .cache
compose() { docker compose -f compose.test.yaml --profile perf "$@"; }
export GOMODCACHE_HOST="${GOMODCACHE_HOST:-$(go env GOMODCACHE 2>/dev/null || true)}"
trap 'compose down -v --remove-orphans >/dev/null 2>&1 || true' EXIT
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --wait redis backend
compose run --rm -e RATE="${RATE:-100}" -e DURATION="${DURATION:-1m}" k6 run --quiet call-path.js 2>&1 | tee .cache/perf-summary.txt
