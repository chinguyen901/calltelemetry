#!/usr/bin/env bash
# Reference commands for all 8 checks — copy-paste any line, or run the whole
# file. Assumes Asterisk is listening on 127.0.0.1:5060 and the backend's
# blacklist API is on 127.0.0.1:9070 (see ../DEPLOY.md if your VM differs).
# Requires pjsip.conf's identify match to cover 127.0.0.0/8 (already set in
# this file) so the IP-based tests below (using 127.0.0.2 / .6) are accepted.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

echo "### 1) Clean baseline -> expect low, all checks clear ###"
#sipp -sf invite.xml -inf clean.csv -i 127.0.0.1 -p 6001 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/clean.csv -i 192.168.56.1 -p 7601 192.168.56.10:5060 -m 

echo "### 2) STIR/SHAKEN verstat failed -> expect high, VERSTAT_FAILED ###"
# sipp -sf invite.xml -inf verstat-failed.csv -i 127.0.0.1 -p 6002 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/verstat-failed.csv -i 192.168.56.1 -p 7602 192.168.56.10:5060 -m 1

echo "### 3) Suspicious User-Agent -> expect medium, SUSPICIOUS_USER_AGENT ###"
#sipp -sf invite.xml -inf bad-ua.csv -i 127.0.0.1 -p 6003 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/bad-ua.csv -i 192.168.56.1 -p 7603 192.168.56.10:5060 -m 1

echo "### 4) Abnormal call duration -> expect medium, ABNORMAL_DURATION ###"
#sipp -sf invite-short.xml -inf short-duration.csv -i 127.0.0.1 -p 6004 127.0.0.1:5060 -m 1
sipp -sf invite-short.xml -inf scenarios/short-duration.csv -i 192.168.56.1 -p 7604 192.168.56.10:5060 -m 1

echo "### 5a) Number blacklist, pass 1 (not yet listed) -> expect low ###"
#sipp -sf invite.xml -inf blacklisted.csv -i 127.0.0.1 -p 6005 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 192.168.56.1 -p 7605 192.168.56.10:5060 -m 1

echo "### 5b) Confirm caller 1099 as fraud (the hau kiem step) ###"
curl -s -X POST http://127.0.0.1:9070/v1/blacklist/numbers \
  -H 'Content-Type: application/json' -d '{"number":"1099","reason":"confirmed during manual review"}'; echo
echo "### 5c) Number blacklist, pass 2 -> expect high, NUMBER_BLACKLIST_MATCH ###"
#sipp -sf invite.xml -inf blacklisted.csv -i 127.0.0.1 -p 6006 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 192.168.56.1 -p 7606 192.168.56.10:5060 -m 1

echo "### 6a) Source IP blacklist, pass 1 (127.0.0.2, not yet listed) -> expect low ###"
#sipp -sf invite.xml -inf ip-blacklist-test.csv -i 127.0.0.2 -p 6007 127.0.0.1:5060 -m 1
# sipp -sf invite.xml -inf ip-blacklist-test.csv -i 192.168.56.1 -p 7607 192.168.56.10:5060 -m 1
echo "### 6b) Confirm network 127.0.0.2/32 as fraud ###"
curl -s -X POST http://127.0.0.1:9070/v1/blacklist/networks \
  -H 'Content-Type: application/json' -d '{"network":"127.0.0.2/32","reason":"confirmed during manual review"}'; echo
echo "### 6c) Source IP blacklist, pass 2 -> expect high, SOURCE_IP_BLACKLIST_MATCH ###"
#sipp -sf invite.xml -inf ip-blacklist-test.csv -i 127.0.0.2 -p 6008 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/ip-blacklist-test.csv -i 192.168.56.1 -p 7608 192.168.56.10:5060 -m 1

echo "### 7) Call rate by CALLER NUMBER: 11 calls, same number, limit=10 -> expect the 11th flagged CALLER_RATE_HIGH ###"
printf 'SEQUENTIAL\n9010;100;Generic Softphone 2.1;TN-Validation-Passed\n' > /tmp/caller-rate.csv
#sipp -sf invite.xml -inf /tmp/caller-rate.csv -i 127.0.0.1 -p 6010 127.0.0.1:5060 -m 11 -r 15 -l 11
sipp -sf invite.xml -inf /tmp/caller-rate.csv -i 192.168.56.1 -p 7610 192.168.56.10:5060 -m 11 -r 15 -l 11

echo "### 8) Call rate by SOURCE IP: 32 calls, 32 distinct numbers, limit=30 -> expect calls 31-32 flagged SOURCE_IP_RATE_HIGH (no CALLER_RATE_HIGH) ###"
#sipp -sf invite.xml -inf ip-rate-burst.csv -i 127.0.0.6 -p 6020 127.0.0.1:5060 -m 32 -r 30 -l 32
sipp -sf invite.xml -inf scenarios/ip-rate-burst.csv -i 192.168.56.1 -p 7620 192.168.56.10:5060 -m 32 -r 30 -l 32

echo
echo "### Check results ###"
curl -s "http://127.0.0.1:8090/api/dashboard/telemetry?limit=50"
