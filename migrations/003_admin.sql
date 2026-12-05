begin;

create table calltelemetry.configuration_audit (
    tenant_id text not null references calltelemetry.tenants,
    actor_sha256 text not null check (actor_sha256 ~ '^[0-9a-f]{64}$'),
    operation text not null check (operation in ('put_trunk', 'patch_features', 'import_merge', 'import_replace')),
    before_etag text not null,
    after_etag text not null,
    changed_at timestamptz not null default clock_timestamp()
);

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_admin') then
        create role calltelemetry_admin nologin;
    end if;
end;
$$;

grant usage on schema calltelemetry to calltelemetry_admin;
grant select on calltelemetry.tenants to calltelemetry_admin;
grant select, insert, update, delete on calltelemetry.sip_trunks, calltelemetry.trunk_peers, calltelemetry.threat_indicators
    to calltelemetry_admin;
grant insert on calltelemetry.configuration_audit to calltelemetry_admin;

commit;
