begin;

-- Blacklist, allowlist and third-party feed storage for
-- cmd/call-telemetry-backend. These are separate from threat_indicators on
-- purpose: that table only accepts E.164 phone values (this stack also lists
-- internal extensions such as 1099), and evaluation-api reloads it in full
-- every 10 seconds, which a six-figure IP feed would make expensive.

create table calltelemetry.screening_entries (
    tenant_id text not null references calltelemetry.tenants,
    list text not null check (list in ('block', 'allow')),
    kind text not null check (kind in ('number', 'network')),
    value text not null check (octet_length(value) between 1 and 64),
    reason text not null default '',
    added_at timestamptz not null default now(),
    primary key (tenant_id, list, kind, value),
    check (case when kind = 'network' then value::cidr is not null else true end)
);

create table calltelemetry.screening_feeds (
    tenant_id text not null references calltelemetry.tenants,
    feed_id text not null check (octet_length(feed_id) between 1 and 64),
    auto_refresh boolean not null,
    imported_at timestamptz not null,
    expires_at timestamptz not null check (expires_at > imported_at),
    content_sha256 text not null check (content_sha256 ~ '^[0-9a-f]{64}$'),
    primary key (tenant_id, feed_id)
);

create table calltelemetry.screening_feed_entries (
    tenant_id text not null,
    feed_id text not null,
    network cidr not null,
    primary key (tenant_id, feed_id, network),
    foreign key (tenant_id, feed_id) references calltelemetry.screening_feeds on delete cascade
);

-- One row per import, failed automatic refresh or removal. Kept after the
-- feed itself is gone.
create table calltelemetry.screening_feed_events (
    id bigint generated always as identity primary key,
    tenant_id text not null references calltelemetry.tenants,
    feed_id text not null,
    operation text not null check (operation in ('manual_import', 'auto_import', 'remove')),
    error text not null default '',
    accepted integer not null default 0,
    rejected integer not null default 0,
    added integer not null default 0,
    removed integer not null default 0,
    occurred_at timestamptz not null default clock_timestamp()
);

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_screening') then
        create role calltelemetry_screening nologin;
    end if;
end;
$$;

grant usage on schema calltelemetry to calltelemetry_screening;
grant select, insert on calltelemetry.tenants to calltelemetry_screening;
grant select, insert, update, delete on calltelemetry.screening_entries, calltelemetry.screening_feeds
    to calltelemetry_screening;
grant select, insert, delete on calltelemetry.screening_feed_entries to calltelemetry_screening;
grant select, insert on calltelemetry.screening_feed_events to calltelemetry_screening;

commit;
