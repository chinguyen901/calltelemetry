begin;

insert into calltelemetry.sip_trunks
    (tenant_id, trunk_id, policy_version, verify_at, reject_unauthorized_peer,
     velocity_enabled, velocity_required, caller_10s_limit, caller_60s_limit,
     peer_60s_limit, identity_enabled, identity_required)
values
    ('demo', 'sipp-lab', 'sipp-lab-v1', 15, true, false, false, 10, 30, 300, true, false),
    ('demo', 'sipp-pai', 'sipp-pai-v1', 15, false, false, false, 10, 30, 300, false, false),
    ('demo', 'sipp-strict-id', 'sipp-strict-id-v1', 15, false, false, false, 10, 30, 300, true, true),
    ('demo', 'sipp-velocity', 'sipp-velocity-v1', 15, false, true, true, 2, 30, 2, false, false)
on conflict do nothing;

insert into calltelemetry.trunk_peers (tenant_id, trunk_id, network, transport)
values
    ('demo', 'sipp-lab', '203.0.113.0/24', 'udp'),
    ('demo', 'sipp-pai', '203.0.113.0/24', 'udp'),
    ('demo', 'sipp-strict-id', '203.0.113.0/24', 'udp'),
    ('demo', 'sipp-velocity', '203.0.113.0/24', 'udp')
on conflict do nothing;

insert into calltelemetry.threat_indicators
    (tenant_id, kind, value, source, confidence, confirmed_fraud)
values
    ('demo', 'phone', '+12025550124', 'sipp_fixture_confirmed_fraud', 95, true),
    ('demo', 'peer_ip', '203.0.113.77/32', 'sipp_fixture_peer_reputation', 95, false),
    ('demo', 'domain', 'flagged-origin.example', 'sipp_fixture_domain_reputation', 95, false)
on conflict do nothing;

commit;
