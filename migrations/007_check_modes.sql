begin;

-- Operator-chosen off/monitor/enforce mode of each cmd/call-telemetry-backend
-- check. A check without a row uses the default in the backend's
-- configuration file.

create table calltelemetry.screening_check_modes (
    tenant_id text not null references calltelemetry.tenants,
    check_name text not null check (check_name ~ '^[a-z_]{1,64}$'),
    mode text not null check (mode in ('off', 'monitor', 'enforce')),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, check_name)
);

grant select, insert, update on calltelemetry.screening_check_modes to calltelemetry_screening;

commit;
