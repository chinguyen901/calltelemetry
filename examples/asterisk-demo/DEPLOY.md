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
setup-database.sh            PostgreSQL storage, sign-in, call history, third-party blacklists
migrations/                  SQL applied by setup-database.sh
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
- **PostgreSQL** — needed for sign-in, lasting call history and the third-party blacklists (next
  section). Without it the dashboard is open to anyone who can reach it.
- Nothing else — no Go, no Node.js.

## PostgreSQL storage, sign-in and third-party blacklists

After `install.sh`, from the same package directory:

```sh
sudo apt-get install -y postgresql
sudo ./setup-database.sh
```

It creates the `call_telemetry` database and a restricted login with a random password for each
service, writes the connection strings to `/etc/call-telemetry/backend.env` and `dashboard.env` (root
only), creates the dashboard account `admin`, and restarts both services. The backend then copies the
existing `blacklist.json` entries over once. It is safe to re-run, and re-running it after an update
applies new migrations.

First sign-in:

```sh
sudo cat /etc/call-telemetry/initial-admin-password   # sign in as "admin", change it on the Account page
sudo rm /etc/call-telemetry/initial-admin-password
```
 Then import sources on
the dashboard's **Features & rules** page; the main README's step 7 describes how that works.

The VM needs outbound HTTPS to `lists.blocklist.de`, `www.spamhaus.org` and `voipbl.org`.

**Downloads fail with `certificate signed by unknown authority`:** the network re-signs HTTPS with a
company certificate authority the VM does not trust. Get that CA certificate from your IT team,
check its fingerprint with them, then:

```sh
sudo cp company-ca.crt /usr/local/share/ca-certificates/   # PEM format, .crt extension
sudo update-ca-certificates
sudo systemctl restart call-telemetry-backend
```

This makes the whole VM trust that CA. The backend always verifies certificates; there is no switch
to turn that off.

### Accounts

| Role | Can do |
| --- | --- |
| `viewer` | see calls, lists and settings |
| `operator` | also change lists, third-party sources and rules |
| `admin` | also manage accounts and see the change log |

Sessions last 12 hours. Ten failed sign-ins block that username for up to five minutes. Every change
is logged with the account that made it. To recover a lost admin password:

```sh
sudo bash -c 'set -a; . /etc/call-telemetry/dashboard.env
  read -rsp "New password (12+ characters): " p; echo
  /opt/call-telemetry/bin/dashboard-api -set-admin admin <<<"$p"'
```

Calls are deleted after 90 days; add `-history-days N` to the dashboard service's `ExecStart` to
change that. Back up with `sudo -u postgres pg_dump -Fc call_telemetry`.

**Keep both ports off public networks.** The dashboard has no TLS of its own, and the backend's
API on port 9070 has no sign-in: anyone who can reach it can change the lists.

## Viewing the dashboard from your own machine

By default `dashboard-api` only listens on `127.0.0.1` on the VM, so reach it through an SSH tunnel
(pick another local port if 8090 is taken on your machine):

```sh
ssh -L 8090:127.0.0.1:8090 <user>@<vm-address>
```

Then open `http://127.0.0.1:8090/telemetry` in your own browser.

To open it directly on an internal network instead, such as a Hyper-V internal switch, add the VM's
address on that network to `/etc/call-telemetry/dashboard.env`, point the backend at it, and allow
the port only from that network. With `192.168.56.10` on `eth0`:

```sh
echo 'DASHBOARD_BIND=192.168.56.10' | sudo tee -a /etc/call-telemetry/dashboard.env
echo 'DASHBOARD_ALLOW_HOST=192.168.56.10' | sudo tee -a /etc/call-telemetry/dashboard.env
sudo sed -i 's#"dashboard_url": "http://127.0.0.1:8090/#"dashboard_url": "http://192.168.56.10:8090/#' \
  /opt/call-telemetry/config/backend.config.json
sudo ufw allow in on eth0 from 192.168.56.0/24 to any port 8090 proto tcp
sudo systemctl restart call-telemetry-dashboard call-telemetry-backend
```

Then open `http://192.168.56.10:8090`. Passwords cross that network unencrypted, so use only a
network you trust. The dashboard then stops listening on `127.0.0.1`, so the SSH tunnel no longer
works. Both files survive reinstalling the package.

## Demo flow once installed

1. Merge the dialplan snippet (see `install.sh`'s printed instructions) into your real
   `extensions.conf`, reload: `sudo asterisk -rx "dialplan reload"`.
2. From the `scenarios/` directory, run SIPp against this VM's Asterisk the same way as the
   WSL demo (see the main `examples/asterisk-demo/README.md`'s step 5 and 6) — just point SIPp
   at this VM's address/port instead of `127.0.0.1:5060` if SIPp runs elsewhere.
3. Watch results land on the Telemetry page.

## Updating after a code change

Re-run `package.sh` on your dev machine, copy the new `dist/call-telemetry-package/` over,
and re-run `install.sh`, then `setup-database.sh` if you use PostgreSQL — both are safe to run again. `install.sh` replaces the binaries, dashboard and systemd
units, and leaves your `backend.config.json`, `agi-bridge.json` and `blacklist.json` as they are
(new defaults land in `backend.config.json.new`). `setup-database.sh` applies only the migrations
that are missing, such as `007_check_modes.sql` (check modes) or `008_rate_rules.sql` (call rate
rules) on an install from before them — without
it a backend with PostgreSQL fails to start. For just restarting without reinstalling:

```sh
sudo systemctl restart call-telemetry-backend call-telemetry-dashboard
```
