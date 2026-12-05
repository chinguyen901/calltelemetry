begin;

create index if not exists evaluation_audit_tenant_created_at_idx
    on calltelemetry.evaluation_audit (tenant_id, created_at desc);

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_dashboard') then
        create role calltelemetry_dashboard nologin;
    end if;
end;
$$;

grant usage on schema calltelemetry to calltelemetry_dashboard;
grant select on calltelemetry.evaluation_audit to calltelemetry_dashboard;

commit;
