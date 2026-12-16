#!/usr/bin/env bash
# Prepares PostgreSQL on this VM for call-telemetry-backend and the dashboard:
# the database, its schema, a restricted login for each service, and the first
# dashboard admin account. Run as root after
# install.sh, from inside the extracted package directory:
#   sudo apt-get install -y postgresql && sudo ./setup-database.sh
# Safe to re-run: existing data is kept and only missing migrations apply.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (sudo ./setup-database.sh)" >&2
  exit 1
fi

DATABASE=call_telemetry
CONFIG_DIR=/etc/call-telemetry
BACKEND_ENV=$CONFIG_DIR/backend.env
DASHBOARD_ENV=$CONFIG_DIR/dashboard.env
ADMIN_PASSWORD_FILE=$CONFIG_DIR/initial-admin-password
DASHBOARD_API=/opt/call-telemetry/bin/dashboard-api
PACKAGE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The package directory may be unreadable to the postgres user, so SQL always
# arrives on stdin.
admin() { (cd / && runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "$@"); }
value() { admin -At -d "$1" -c "$2" </dev/null; }

if [ "$(value postgres "select count(*) from pg_database where datname = '$DATABASE'")" = 0 ]; then
  echo "==> Creating database $DATABASE"
  value postgres "create database $DATABASE"
fi

apply() { # apply <migration> <a table it creates>
  if [ "$(value "$DATABASE" "select to_regclass('calltelemetry.$2') is null")" = t ]; then
    echo "==> Applying $1"
    admin -d "$DATABASE" <"$PACKAGE_DIR/migrations/$1"
  fi
}
apply 001_evaluation.sql tenants
apply 005_screening.sql screening_entries
apply 006_dashboard_accounts.sql dashboard_accounts
apply 007_check_modes.sql screening_check_modes
apply 008_rate_rules.sql screening_rate_rules

random() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
install -d -m 755 "$CONFIG_DIR"
umask 077

create_login() { # create_login <login> <role>; sets database_url
  echo "==> Creating login $1"
  local password
  password="$(random)"
  admin -d "$DATABASE" <<SQL
do \$\$ begin
  if not exists (select from pg_roles where rolname = '$1') then create role $1; end if;
end \$\$;
alter role $1 login password '$password';
grant $2 to $1;
SQL
  database_url="postgres://$1:$password@127.0.0.1:5432/$DATABASE?sslmode=disable"
}

if ! grep -qs '^SCREENING_DATABASE_URL=' "$BACKEND_ENV"; then
  create_login call_telemetry_backend calltelemetry_screening
  echo "SCREENING_DATABASE_URL=$database_url" >>"$BACKEND_ENV"
fi
# Both services need the same token: the dashboard only accepts call reports
# that carry it.
if ! grep -qs '^DASHBOARD_INGEST_TOKEN=' "$BACKEND_ENV"; then
  echo "DASHBOARD_INGEST_TOKEN=$(random)" >>"$BACKEND_ENV"
fi
if [ ! -f "$DASHBOARD_ENV" ]; then
  create_login call_telemetry_dashboard calltelemetry_console
  {
    echo "DASHBOARD_CONSOLE_DATABASE_URL=\"$database_url\""
    grep '^DASHBOARD_INGEST_TOKEN=' "$BACKEND_ENV"
  } >"$DASHBOARD_ENV.tmp"
  mv "$DASHBOARD_ENV.tmp" "$DASHBOARD_ENV"
fi

if [ "$(value "$DATABASE" "select count(*) from calltelemetry.dashboard_accounts")" = 0 ]; then
  echo "==> Creating the dashboard account 'admin'"
  random >"$ADMIN_PASSWORD_FILE"
  (
    set -a
    . "$DASHBOARD_ENV"
    "$DASHBOARD_API" -set-admin admin <"$ADMIN_PASSWORD_FILE"
  )
  echo "    Its password is in $ADMIN_PASSWORD_FILE (root only)."
  echo "    Sign in, change it on the Account page, then delete that file."
fi

echo "==> Restarting both services with PostgreSQL storage"
systemctl restart call-telemetry-backend call-telemetry-dashboard
systemctl --no-pager --lines=5 status call-telemetry-backend call-telemetry-dashboard
