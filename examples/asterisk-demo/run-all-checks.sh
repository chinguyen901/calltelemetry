#!/usr/bin/env bash
# Reference commands for every check call_telemetry_backend runs — copy-paste
# any block, or run the whole file. Run this ON the same host as Asterisk and
# call-telemetry-backend (loopback source IPs like 127.0.0.2/.6/.9 only work
# when SIPp shares a network namespace with Asterisk; see ../DEPLOY.md if
# Asterisk lives on a separate VM — copy this script + ./scenarios/ there and
# run it over SSH instead of trying to spoof those addresses remotely).
# Requires pjsip.conf's identify match to cover 127.0.0.0/8 (already set in
# this file's pjsip.conf) so the IP-based tests below are accepted.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
port=6000
next_port() { port=$((port + 1)); echo "$port"; }

echo "### 1) Clean baseline -> expect allow, all checks clear ###"
sipp -sf invite.xml -inf scenarios/clean.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 2) STIR/SHAKEN verstat failed (dedicated X-VerStat header) -> expect verify, VERSTAT_FAILED ###"
sipp -sf invite.xml -inf scenarios/verstat-failed.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 3) Same verstat check, fallback path (carrier embeds verstat= in the From header instead of X-VerStat) -> expect verify, VERSTAT_FAILED ###"
sipp -sf invite-verstat-in-from.xml -inf scenarios/verstat-failed.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 4) Suspicious User-Agent -> expect allow (score 20, below the verify threshold alone), SUSPICIOUS_USER_AGENT ###"
sipp -sf invite.xml -inf scenarios/bad-ua.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 5) Abnormal call duration (hangs up in ~0.3s) -> expect allow, ABNORMAL_DURATION ###"
sipp -sf invite-short.xml -inf scenarios/short-duration.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 6) Attestation gateway (P-Attestation-Indicator: C) -> expect allow, ATTESTATION_GATEWAY ###"
sipp -sf invite-attestation.xml -inf scenarios/attestation-gateway.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 7) Device instance fraud: 4 calls, same +sip.instance, 4 distinct callers, limit=3 -> expect the 4th flagged INSTANCE_MULTIPLE_CALLERS ###"
sipp -sf invite-attestation.xml -inf scenarios/instance-fraud.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 4 -r 5 -l 4

echo "### 8) Synthetic 2-hop Via chain, newest hop = the real sender -> expect via_count: 2; via: clear (or VIA_HOP_BLACKLIST_MATCH if 203.0.113.0/24 is blacklisted) ###"
sipp -sf invite-multihop-demo.xml -inf scenarios/multihop-demo.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 8b) Spoofed Via: newest hop claims 198.51.100.77, 6 hops (limit 5) -> expect VIA_SOURCE_MISMATCH + VIA_TOO_MANY_HOPS (20 points, allow); + VIA_HOP_BLACKLIST_MATCH (40, verify) if 198.51.100.0/24 is blacklisted ###"
sipp -sf invite-via-spoofed.xml -inf scenarios/via-spoofed.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 9a) Number blacklist, pass 1 (1099 not yet listed) -> expect allow ###"
sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1
echo "### 9b) Confirm caller 1099 as fraud (the hau kiem step) ###"
curl -s -X POST http://127.0.0.1:9070/v1/blacklist/numbers \
  -H 'Content-Type: application/json' -d '{"number":"1099","reason":"confirmed during manual review"}'; echo
echo "### 9c) Number blacklist, pass 2 -> expect warning, NUMBER_BLACKLIST_MATCH ###"
sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 10a) Source IP blacklist, pass 1 (127.0.0.2 not yet listed) -> expect allow ###"
sipp -sf invite.xml -inf scenarios/ip-blacklist-test.csv -i 127.0.0.2 -p "$(next_port)" 127.0.0.1:5060 -m 1
echo "### 10b) Confirm network 127.0.0.2/32 as fraud ###"
curl -s -X POST http://127.0.0.1:9070/v1/blacklist/networks \
  -H 'Content-Type: application/json' -d '{"network":"127.0.0.2/32","reason":"confirmed during manual review"}'; echo
echo "### 10c) Source IP blacklist, pass 2 -> expect warning, SOURCE_IP_BLACKLIST_MATCH ###"
sipp -sf invite.xml -inf scenarios/ip-blacklist-test.csv -i 127.0.0.2 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo "### 11) Call rate by CALLER NUMBER: 11 calls, same number, limit=10 -> expect the 11th flagged CALLER_RATE_HIGH ###"
sipp -sf invite.xml -inf scenarios/caller-rate-burst.csv -i 127.0.0.1 -p "$(next_port)" 127.0.0.1:5060 -m 11 -r 15 -l 11

echo "### 12) Call rate by SOURCE IP: 32 calls, 32 distinct numbers, limit=30 -> expect calls 31-32 flagged SOURCE_IP_RATE_HIGH (no CALLER_RATE_HIGH) ###"
sipp -sf invite.xml -inf scenarios/ip-rate-burst.csv -i 127.0.0.9 -p "$(next_port)" 127.0.0.1:5060 -m 32 -r 30 -l 32

echo "### 13) Composite: 1 call tripping blacklist (number + the 127.0.0.2 network from #10) + verstat(fallback) + attestation + User-Agent + short duration at once ###"
curl -s -X POST http://127.0.0.1:9070/v1/blacklist/numbers \
  -H 'Content-Type: application/json' -d '{"number":"+12178637204","reason":"confirmed during manual review"}'; echo
sipp -sf invite-full-demo.xml -inf scenarios/full-demo.csv -i 127.0.0.2 -p "$(next_port)" 127.0.0.1:5060 -m 1

echo
echo "### Check results ###"
curl -s "http://127.0.0.1:8090/api/dashboard/telemetry?limit=200"
