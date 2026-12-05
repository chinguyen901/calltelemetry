begin;

do $$
begin
    if not exists (select from pg_catalog.pg_roles where rolname = 'calltelemetry_dev') then
        create role calltelemetry_dev login password 'calltelemetry_local_only';
    end if;
end;
$$;
grant calltelemetry_runtime to calltelemetry_dev;

insert into calltelemetry.tenants (tenant_id)
values ('demo')
on conflict do nothing;

insert into calltelemetry.sip_trunks
    (tenant_id, trunk_id, policy_version, velocity_enabled, identity_enabled)
values ('demo', 'carrier-a', 'carrier-a-v1', true, true)
on conflict do nothing;

insert into calltelemetry.trunk_peers (tenant_id, trunk_id, network, transport)
values ('demo', 'carrier-a', '203.0.113.0/24', 'udp')
on conflict do nothing;

insert into calltelemetry.threat_indicators
    (tenant_id, kind, value, source, confidence, confirmed_fraud)
values ('demo', 'phone', '+12025550123', 'demo_confirmed_fraud', 95, true)
on conflict do nothing;

commit;
