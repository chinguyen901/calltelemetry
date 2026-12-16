begin;

-- The rate rules an operator saved for cmd/call-telemetry-backend, one list
-- per tenant. No row means the rules in the backend's configuration file
-- apply. The backend validates every rule before saving; the list is kept
-- whole because it is always replaced whole.

create table calltelemetry.screening_rate_rules (
    tenant_id text primary key references calltelemetry.tenants,
    rules jsonb not null check (jsonb_typeof(rules) = 'array' and jsonb_array_length(rules) <= 32),
    updated_at timestamptz not null default now()
);

grant select, insert, update, delete on calltelemetry.screening_rate_rules to calltelemetry_screening;

commit;
