#!/usr/bin/env bash
# Runs the project's tests. See docs/testing.md for what each test checks.
#
#   scripts/test.sh            unit: gofmt, go vet, every Go test that needs no
#                              services (PostgreSQL/Redis tests skip), coverage
#   scripts/test.sh integration  every Go test, race detector on, against a
#                              throwaway PostgreSQL + Redis (compose.test.yaml);
#                              fails if any test is still skipped
#   scripts/test.sh e2e        dashboard build + Playwright smoke tests
#   scripts/test.sh all        unit, then integration, then e2e
#
# integration needs Docker with Compose; e2e needs Go, Node.js and pnpm.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .cache

compose() { docker compose -f compose.test.yaml "$@"; }

unit() {
  echo "== gofmt"
  unformatted=$(gofmt -l cmd internal examples)
  if [ -n "$unformatted" ]; then
    echo "not gofmt-formatted:"; echo "$unformatted"; exit 1
  fi
  echo "== go vet"
  go vet ./...
  echo "== go test (unit)"
  go test -count=1 -coverprofile=.cache/coverage.out ./...
  go tool cover -func=.cache/coverage.out | tail -1
}

integration() {
  echo "== go test (all, with PostgreSQL + Redis, -race)"
  export GOMODCACHE_HOST="${GOMODCACHE_HOST:-$(go env GOMODCACHE 2>/dev/null || true)}"
  [ -n "$GOMODCACHE_HOST" ] && go mod download
  trap 'compose --profile runner down -v --remove-orphans >/dev/null 2>&1 || true' EXIT
  compose --profile runner down -v --remove-orphans >/dev/null 2>&1 || true
  compose up -d --wait postgres redis
  log=.cache/test-integration.log
  if ! compose --profile runner run --rm go-test go test -race -count=1 -v ./... >"$log" 2>&1; then
    grep -E -- '^(--- FAIL|FAIL|panic:|\s+\S+_test\.go:[0-9]+:)' "$log" || tail -40 "$log"
    echo "integration tests failed; full log: $log"; exit 1
  fi
  if grep -q -- '--- SKIP' "$log"; then
    grep -- '--- SKIP' "$log"; echo "some tests were skipped; full log: $log"; exit 1
  fi
  grep -E '^(ok|FAIL)\s' "$log"
  echo "passed: $(grep -c -- '--- PASS' "$log") tests and subtests, none skipped"
}

e2e() {
  echo "== dashboard e2e (Playwright)"
  # On CI the runner also needs Chromium's system libraries.
  deps=""; [ -n "${CI:-}" ] && deps="--with-deps"
  (cd dashboard && pnpm install --frozen-lockfile && pnpm exec playwright install $deps chromium && pnpm e2e)
}

case "${1:-unit}" in
  unit) unit ;;
  integration) integration ;;
  e2e) e2e ;;
  all) unit; integration; e2e ;;
  *) echo "usage: $0 [unit|integration|e2e|all]"; exit 2 ;;
esac
