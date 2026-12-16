#!/usr/bin/env bash
# Builds call-telemetry-backend, asterisk-agi, dashboard-api, and the
# dashboard's static frontend, then assembles everything a target Asterisk
# VM needs into one self-contained directory — no copy of this repo, no
# Node.js, required at runtime on that VM. Run from anywhere inside the repo
# (e.g. "bash examples/asterisk-demo/package.sh"); the result is written to
# ./dist/call-telemetry-package/ at the repo root.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
demo_dir="$repo_root/examples/asterisk-demo"
out="$repo_root/dist/call-telemetry-package"

# CGO_ENABLED=0 keeps the binaries fully static, so they run unmodified on
# a target VM with a different distro/glibc than this build machine. Override
# GOOS/GOARCH (e.g. "GOARCH=arm64 bash package.sh") if the target isn't linux/amd64.
export CGO_ENABLED=0

echo "==> Building Go binaries (GOOS=${GOOS:-linux} GOARCH=${GOARCH:-amd64})"
rm -rf "$out"
mkdir -p "$out/bin" "$out/config" "$out/asterisk" "$out/scenarios" "$out/systemd"
cd "$repo_root"
go build -o "$out/bin/call-telemetry-backend" ./cmd/call-telemetry-backend
go build -o "$out/bin/call-telemetry-agi" ./cmd/asterisk-agi
go build -o "$out/bin/dashboard-api" ./cmd/dashboard-api

echo "==> Building dashboard static frontend"
(cd "$repo_root/dashboard" && pnpm install --frozen-lockfile && pnpm build)
cp -r "$repo_root/dashboard/dist" "$out/dashboard"

echo "==> Copying configuration and SIPp scenarios"
cp "$demo_dir/backend.config.json" "$out/config/backend.config.json"
cp "$demo_dir/agi-bridge.config.json" "$out/config/agi-bridge.json"
# install.sh only uses this to seed a brand-new install — it never overwrites
# a target VM's existing blacklist.json (see install.sh for why).
cp "$demo_dir/blacklist.json" "$out/config/blacklist.json"
cp "$demo_dir/pjsip.conf" "$demo_dir/extensions.conf" "$out/asterisk/"
cp "$demo_dir"/invite*.xml "$demo_dir"/scenarios/*.csv "$out/scenarios/"
cp "$demo_dir/systemd/"*.service "$out/systemd/"
cp "$demo_dir/install.sh" "$demo_dir/setup-database.sh" "$out/"
mkdir -p "$out/migrations"
cp "$repo_root/migrations/001_evaluation.sql" "$repo_root/migrations/005_screening.sql" \
  "$repo_root/migrations/006_dashboard_accounts.sql" "$repo_root/migrations/007_check_modes.sql" \
  "$repo_root/migrations/008_rate_rules.sql" "$out/migrations/"
cp "$demo_dir/DEPLOY.md" "$out/README.md"
chmod +x "$out/install.sh" "$out/setup-database.sh" "$out/bin/"*

echo "==> Package ready at $out"
echo "    Copy it to the target VM (e.g. rsync/scp the whole 'call-telemetry-package' directory), then run ./install.sh there."
