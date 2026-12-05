begin;

create table calltelemetry.call_rules (
    id bigint generated always as identity primary key,
    tenant_id text not null,
    trunk_id text not null,
    kind text not null,
    pattern text not null,
    trigger text not null check (trigger in ('score', 'verify')),
    enabled boolean not null default true,
    revision bigint not null default 1 check (revision > 0),
    foreign key (tenant_id, trunk_id) references calltelemetry.sip_trunks on delete cascade,
    unique (tenant_id, trunk_id, kind, pattern),
    check (
        (kind = 'number' and pattern ~ '^[+][1-9]([0-9]{1,14}|[0-9]{0,14}[*])$')
        or
        (kind = 'domain'
         and length(regexp_replace(pattern, '^[*][.]', '')) <= 253
         and pattern ~ '^([*][.])?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$')
    )
);

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_rule_editor') then
        create role calltelemetry_rule_editor nologin;
    end if;
end;
$$;

grant select on calltelemetry.call_rules to calltelemetry_runtime, calltelemetry_dashboard;
grant select (tenant_id, trunk_id, verify_at, reject_unauthorized_peer,
              velocity_enabled, velocity_required, identity_enabled, identity_required)
    on calltelemetry.sip_trunks to calltelemetry_dashboard;
grant usage on schema calltelemetry to calltelemetry_rule_editor;
grant select, insert on calltelemetry.call_rules to calltelemetry_rule_editor;
grant update (kind, pattern, trigger, enabled, revision)
    on calltelemetry.call_rules to calltelemetry_rule_editor;
grant usage on sequence calltelemetry.call_rules_id_seq to calltelemetry_rule_editor;

commit;
