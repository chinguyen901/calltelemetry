begin;

-- Sign-in, change log and call history for cmd/dashboard-api.

create table calltelemetry.dashboard_accounts (
    tenant_id text not null references calltelemetry.tenants,
    username text not null check (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    role text not null check (role in ('viewer', 'operator', 'admin')),
    password_hash text not null,
    disabled boolean not null default false,
    created_at timestamptz not null default now(),
    primary key (tenant_id, username)
);

-- Only a hash of each session token is stored, so reading this table does not
-- let anyone sign in.
create table calltelemetry.dashboard_sessions (
    token_sha256 bytea primary key check (octet_length(token_sha256) = 32),
    tenant_id text not null,
    username text not null,
    expires_at timestamptz not null,
    foreign key (tenant_id, username) references calltelemetry.dashboard_accounts on delete cascade
);
create index dashboard_sessions_account_idx on calltelemetry.dashboard_sessions (tenant_id, username);

-- Who changed what. username is not a foreign key because failed sign-ins for
-- unknown accounts are recorded too.
create table calltelemetry.dashboard_actions (
    id bigint generated always as identity primary key,
    tenant_id text not null references calltelemetry.tenants,
    username text not null,
    action text not null,
    detail text not null default '',
    status integer not null,
    occurred_at timestamptz not null default clock_timestamp()
);
create index dashboard_actions_recent_idx on calltelemetry.dashboard_actions (tenant_id, id desc);

-- One row per call: the start report creates it and the hangup report
-- completes it. call_id comes from the caller, so it is not unique here; see
-- CallHistory.Record.
create table calltelemetry.screening_calls (
    id bigint generated always as identity primary key,
    tenant_id text not null references calltelemetry.tenants,
    received_at timestamptz not null default clock_timestamp(),
    ended boolean not null,
    call_id text not null,
    caller text not null,
    called text not null,
    source_ip text not null,
    alert_level text not null,
    details jsonb not null
);
create index screening_calls_recent_idx on calltelemetry.screening_calls (tenant_id, received_at desc, id desc);
create index screening_calls_open_idx on calltelemetry.screening_calls (tenant_id, md5(call_id)) where not ended;

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_console') then
        create role calltelemetry_console nologin;
    end if;
end;
$$;

grant usage on schema calltelemetry to calltelemetry_console;
grant select, insert on calltelemetry.tenants to calltelemetry_console;
grant select, insert, update on calltelemetry.dashboard_accounts to calltelemetry_console;
grant select, insert, delete on calltelemetry.dashboard_sessions to calltelemetry_console;
grant select, insert on calltelemetry.dashboard_actions to calltelemetry_console;
grant select, insert, update, delete on calltelemetry.screening_calls to calltelemetry_console;

commit;
