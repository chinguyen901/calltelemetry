# Deploying to your own Asterisk VM

This is the packaged version of the `examples/asterisk-demo/` setup, built to run on a VM
that already has Asterisk — not this repo's checkout, and not WSL. It needs **no Go or
Node.js at runtime**: the three services are statically-linked binaries and the dashboard
ships as a pre-built static site.

## What's inside

```
bin/call-telemetry-backend   the checks service (blacklist, verstat, rate-limit, duration, UA)
bin/call-telemetry-agi       the Asterisk AGI bridge (built, ready to drop into agi-bin)
bin/dashboard-api            dashboard API + (with -static) serves the UI too
dashboard/                   pre-built static dashboard (pnpm build output)
config/backend.config.json   call-telemetry-backend's config
config/agi-bridge.json       the AGI bridge's config (backend URL, trunk name, verstat header)
asterisk/pjsip.conf          reference only — this demo's minimal endpoint, not meant to
asterisk/extensions.conf     overwrite your own dialplan; merge the relevant parts by hand
scenarios/                   SIPp XML + CSV files to demo each check
systemd/*.service            unit files for both Go services
install.sh                   installs everything above onto this VM
```

## Build the package (on your dev machine, e.g. this WSL distro)

```sh
bash examples/asterisk-demo/package.sh
```

Produces `dist/call-telemetry-package/` at the repo root. Copy that whole directory to the
target VM (`rsync -av dist/call-telemetry-package/ user@vm:/tmp/call-telemetry-package/`, or
scp a tarball, or a USB drive — whatever you have access to).

The binaries are built with `CGO_ENABLED=0`, so they run on a different Linux distro/glibc
than the build machine without recompiling. If the target VM isn't `linux/amd64`, rebuild
with e.g. `GOARCH=arm64 bash examples/asterisk-demo/package.sh`.

## Install on the target VM

```sh
cd /tmp/call-telemetry-package
sudo ./install.sh
```

This:
- Copies everything to `/opt/call-telemetry`, owned by a new unprivileged `call-telemetry` system user.
- Installs `call-telemetry-agi` into Asterisk's `agi-bin` directory (default
  `/usr/share/asterisk/agi-bin`; override with `AGI_BIN_DIR=... sudo -E ./install.sh` if
  yours differs — check `grep astagidir /etc/asterisk/asterisk.conf`).
- Installs and enables two systemd services: `call-telemetry-backend` and
  `call-telemetry-dashboard`.
- **Does not touch your existing `pjsip.conf`/`extensions.conf`** — it stages the demo's
  versions as `*.reference` files so you can merge just the AGI dialplan lines into your own
  config instead of risking your real trunks/endpoints. `install.sh`'s own output lists the
  exact next steps.

## What you still need on that VM

- **Asterisk** — already there, per your setup.
- **Redis** — `call-telemetry-backend` needs one for the call-rate check. If you don't
  already run Redis on this VM, `sudo apt-get install -y redis-server` (or point
  `redis_address` in `config/backend.config.json` at an existing Redis elsewhere before
  installing).
- Nothing else — no Go, no Node.js, no Postgres (the dashboard's telemetry store here is
  in-memory, same as the WSL demo).

## Viewing the dashboard from your own machine

`dashboard-api` only binds `127.0.0.1` on that VM (a deliberate trust boundary — see
`internal/dashboard/api.go`), so reach it through an SSH tunnel rather than opening the port:

```sh
ssh -L 8090:127.0.0.1:8090 <user>@<vm-address>
```

Then open `http://127.0.0.1:8090/telemetry` in your own browser.

## Demo flow once installed

1. Merge the dialplan snippet (see `install.sh`'s printed instructions) into your real
   `extensions.conf`, reload: `sudo asterisk -rx "dialplan reload"`.
2. From the `scenarios/` directory, run SIPp against this VM's Asterisk the same way as the
   WSL demo (see the main `examples/asterisk-demo/README.md`'s step 5 and 6) — just point SIPp
   at this VM's address/port instead of `127.0.0.1:5060` if SIPp runs elsewhere.
3. Watch results land on the Telemetry page through the SSH tunnel above.

## Updating after a code change

Re-run `package.sh` on your dev machine, copy the new `dist/call-telemetry-package/` over,
and re-run `install.sh` — it's safe to run again (it overwrites `/opt/call-telemetry` and the
systemd units, then re-enables the services). For just restarting without reinstalling:

```sh
sudo systemctl restart call-telemetry-backend call-telemetry-dashboard
```
