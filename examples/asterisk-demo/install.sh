#!/usr/bin/env bash
# Installs this package onto a VM that already runs Asterisk. Run as root
# from inside the extracted package directory (the one package.sh produced):
#   sudo ./install.sh
#
# This does NOT overwrite your existing Asterisk pjsip.conf/extensions.conf —
# it stages them as *.reference files next to the install directory so you
# can merge the AGI dialplan snippet into your own config by hand.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (sudo ./install.sh)" >&2
  exit 1
fi

INSTALL_DIR=/opt/call-telemetry
AGI_BIN_DIR=${AGI_BIN_DIR:-/usr/share/asterisk/agi-bin}
PACKAGE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
cp -r "$PACKAGE_DIR/bin" "$PACKAGE_DIR/config" "$PACKAGE_DIR/dashboard" "$PACKAGE_DIR/scenarios" "$INSTALL_DIR/"

id -u call-telemetry >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin call-telemetry
chown -R call-telemetry:call-telemetry "$INSTALL_DIR"

echo "==> Installing the AGI bridge's own config"
mkdir -p /etc/call-telemetry
cp "$PACKAGE_DIR/config/agi-bridge.json" /etc/call-telemetry/agi-bridge.json

echo "==> Installing the AGI bridge binary for Asterisk"
mkdir -p "$AGI_BIN_DIR"
cp "$PACKAGE_DIR/bin/call-telemetry-agi" "$AGI_BIN_DIR/call-telemetry-agi"
chmod +x "$AGI_BIN_DIR/call-telemetry-agi"
chown asterisk:asterisk "$AGI_BIN_DIR/call-telemetry-agi" 2>/dev/null || true

echo "==> Staging Asterisk config as reference (not overwriting your existing config)"
cp "$PACKAGE_DIR/asterisk/pjsip.conf" "$INSTALL_DIR/asterisk-pjsip.conf.reference"
cp "$PACKAGE_DIR/asterisk/extensions.conf" "$INSTALL_DIR/asterisk-extensions.conf.reference"

echo "==> Installing systemd services"
cp "$PACKAGE_DIR/systemd/"*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now call-telemetry-backend.service
systemctl enable --now call-telemetry-dashboard.service

echo
echo "==> Service status"
systemctl --no-pager --lines=0 status call-telemetry-backend.service call-telemetry-dashboard.service || true

cat <<'EOF'

Next steps:
1. Merge the AGI dialplan snippet into your own extensions.conf — see
   /opt/call-telemetry/asterisk-extensions.conf.reference for the exact
   context/exten lines to add (an AGI(call-telemetry-agi,start) at the start
   of your inbound context, and AGI(call-telemetry-agi,end) in its "h"
   extension). Then: asterisk -rx "dialplan reload"
2. If your endpoints/trunks need matching pjsip.conf settings, compare
   against asterisk-pjsip.conf.reference and merge what's relevant.
3. journalctl -u call-telemetry-backend -f    (and -dashboard) to watch logs.
4. Run a SIPp scenario from ./scenarios against your Asterisk, then open the
   dashboard. It only binds 127.0.0.1:8090 on this VM, so from your own
   machine: ssh -L 8090:127.0.0.1:8090 <user>@<this-vm> and browse
   http://127.0.0.1:8090/telemetry
EOF
