begin;

create schema calltelemetry;

create table calltelemetry.tenants (
    tenant_id text primary key check (octet_length(tenant_id) between 1 and 128)
);

create table calltelemetry.sip_trunks (
    tenant_id text not null references calltelemetry.tenants,
    trunk_id text not null check (octet_length(trunk_id) between 1 and 128),
    policy_version text not null check (octet_length(policy_version) between 1 and 128),
    verify_at smallint not null default 30 check (verify_at between 1 and 100),
    reject_unauthorized_peer boolean not null default false,
    velocity_enabled boolean not null default false,
    velocity_required boolean not null default false check (not velocity_required or velocity_enabled),
    caller_10s_limit integer not null default 10 check (caller_10s_limit > 0),
    caller_60s_limit integer not null default 30 check (caller_60s_limit > 0),
    peer_60s_limit integer not null default 300 check (peer_60s_limit > 0),
    identity_enabled boolean not null default false,
    identity_required boolean not null default false check (not identity_required or identity_enabled),
    primary key (tenant_id, trunk_id)
);

create table calltelemetry.trunk_peers (
    tenant_id text not null,
    trunk_id text not null,
    network cidr not null,
    transport text not null check (transport in ('udp', 'tcp', 'tls', 'sctp', 'ws', 'wss')),
    primary key (tenant_id, trunk_id, network, transport),
    foreign key (tenant_id, trunk_id) references calltelemetry.sip_trunks on delete cascade
);

create table calltelemetry.threat_indicators (
    tenant_id text not null references calltelemetry.tenants,
    kind text not null check (kind in ('peer_ip', 'phone', 'domain')),
    value text not null check (octet_length(value) between 1 and 254),
    source text not null check (octet_length(source) between 1 and 128),
    confidence smallint not null check (confidence between 0 and 100),
    confirmed_fraud boolean not null default false check (not confirmed_fraud or kind = 'phone'),
    expires_at timestamptz,
    primary key (tenant_id, kind, value, source),
    check (case
        when kind = 'peer_ip' then value::inet is not null
        when kind = 'phone' then value ~ '^[+][1-9][0-9]{1,14}$'
        else length(rtrim(value, '.')) <= 253
            and value ~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?([.][A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*[.]?$'
    end)
);

create table calltelemetry.evaluation_audit (
    tenant_id text not null,
    trunk_id text not null,
    transaction_key text not null check (transaction_key ~ '^[0-9a-f]{64}$'),
    request_id text not null check (octet_length(request_id) between 1 and 128),
    observed_at timestamptz not null,
    created_at timestamptz not null default now(),
    response jsonb not null,
    primary key (tenant_id, trunk_id, transaction_key)
);

create index evaluation_audit_created_at_idx on calltelemetry.evaluation_audit (created_at);

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_runtime') then
        create role calltelemetry_runtime nologin;
    end if;
end;
$$;

grant usage on schema calltelemetry to calltelemetry_runtime;
grant select on calltelemetry.sip_trunks, calltelemetry.trunk_peers, calltelemetry.threat_indicators
    to calltelemetry_runtime;
grant insert on calltelemetry.evaluation_audit to calltelemetry_runtime;
grant select (tenant_id, trunk_id, transaction_key) on calltelemetry.evaluation_audit
    to calltelemetry_runtime;

commit;
