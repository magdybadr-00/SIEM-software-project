#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost/obsidian-siem}"
API_KEY="${SIEM_INGEST_API_KEY:-sc_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c}"
COOKIE_ADMIN="$(mktemp)"
COOKIE_MGR="$(mktemp)"
trap 'rm -f "$COOKIE_ADMIN" "$COOKIE_MGR"' EXIT

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; exit 1; }

assert_code() {
  local label="$1" expected="$2" actual="$3"
  [[ "$actual" == "$expected" ]] && pass "$label ($actual)" || fail "$label (expected $expected, got $actual)"
}

assert_contains() {
  local label="$1" needle="$2" haystack="$3"
  echo "$haystack" | grep -q "$needle" && pass "$label" || fail "$label (missing '$needle' in: $haystack)"
}

echo "Running OBSIDIAN SIEM SDD Phase II smoke tests against $BASE_URL"

# ── SDD Section 6.1 Unit Tests (UT-01 .. UT-04) ─────────────────────────────

# UT-01: Valid user login (FR-01)
RESP=$(curl -s -c "$COOKIE_ADMIN" -w "\n%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"123"}' \
  "$BASE_URL/api/login.php")
CODE=$(echo "$RESP" | tail -n1)
BODY=$(echo "$RESP" | sed '$d')
assert_code "UT-01 valid admin login HTTP 200" "200" "$CODE"
assert_contains "UT-01 response includes role ADMIN" '"role":"ADMIN"' "$BODY"

# UT-02: Invalid password login (FR-01)
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"wrong"}' \
  "$BASE_URL/api/login.php")
assert_code "UT-02 invalid password returns 401" "401" "$CODE"

# UT-03: SQL Injection log ingestion & AI Auto-Pilot block (FR-02, FR-03, FR-04)
RESP=$(curl -s -w "\n%{http_code}" \
  -X POST -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"host":"web-prod-01","source_ip":"103.21.244.15","username":"attacker","event_dataset":"web.waf","log_level":"CRITICAL","message":"GET /products.php?id=1 UNION SELECT username,password FROM users--"}' \
  "$BASE_URL/api/ingest.php")
CODE=$(echo "$RESP" | tail -n1)
BODY=$(echo "$RESP" | sed '$d')
assert_code "UT-03 SQLi log ingest HTTP 200" "200" "$CODE"
assert_contains "UT-03 triggers CRITICAL alert" '"severity":"CRITICAL"' "$BODY"
assert_contains "UT-03 triggers SOAR Auto-Block" 'SOAR Auto-Block enforced on 103.21.244.15' "$BODY"

# Cooldown deduplication check: repeat SQLi from same IP/host within cooldown
BODY=$(curl -s -X POST -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"host":"web-prod-01","source_ip":"103.21.244.15","username":"attacker","event_dataset":"web.waf","log_level":"CRITICAL","message":"GET /products.php?id=2 UNION SELECT username,password FROM users--"}' \
  "$BASE_URL/api/ingest.php")
assert_contains "Cooldown deduplication merges repeat alert" '"deduplicated":true' "$BODY"

# UT-04: Manual IP unblock & audit log (FR-06)
RESP=$(curl -s -b "$COOKIE_ADMIN" -w "\n%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"action":"unblock","ip":"103.21.244.15"}' \
  "$BASE_URL/api/alert_action.php")
CODE=$(echo "$RESP" | tail -n1)
BODY=$(echo "$RESP" | sed '$d')
assert_code "UT-04 manual IP unblock HTTP 200" "200" "$CODE"
assert_contains "UT-04 confirms unblock" '103.21.244.15' "$BODY"

# ── Exception & Alternative Flows (SDD Section 3.3) ─────────────────────────

# A1: Benign log stores without triggering alerts
BODY=$(curl -s -X POST -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"host":"app-01","source_ip":"203.0.113.50","username":"guest","event_dataset":"system.syslog","log_level":"INFO","message":"User logged in normally."}' \
  "$BASE_URL/api/ingest.php")
assert_contains "A1 benign log returns empty alerts_triggered" '"alerts_triggered":\[\]' "$BODY"

# E1: Unauthorized log ingestion rejected
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"host":"app-01","source_ip":"203.0.113.51","message":"test"}' \
  "$BASE_URL/api/ingest.php")
assert_code "E1 ingest without API key returns 401" "401" "$CODE"

# E2: Malformed JSON returns 400
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -X POST -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{bad json' \
  "$BASE_URL/api/ingest.php")
assert_code "E2 malformed JSON returns 400" "400" "$CODE"

# ── Auth, RBAC, Correlation & Profile Checks ────────────────────────────────

CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/api/dashboard_data.php")
assert_code "Unauthenticated dashboard denied" "401" "$CODE"

CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/api/register.php")
assert_code "Public self-registration disabled" "403" "$CODE"

CODE=$(curl -s -b "$COOKIE_ADMIN" -o /dev/null -w "%{http_code}" "$BASE_URL/api/profile.php")
assert_code "Authenticated profile fetch" "200" "$CODE"

CODE=$(curl -s -b "$COOKIE_ADMIN" -o /dev/null -w "%{http_code}" "$BASE_URL/api/dashboard_data.php")
assert_code "Dashboard telemetry fetch" "200" "$CODE"

CODE=$(curl -s -b "$COOKIE_ADMIN" -o /dev/null -w "%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"action":"UPDATE_ALERT_STATUS","alert_uid":"ALT-NONEXISTENT","status":"RESOLVED"}' \
  "$BASE_URL/api/alert_action.php")
assert_code "Nonexistent alert update returns 404" "404" "$CODE"

# Manager RBAC restriction: cannot create ADMIN account
curl -s -c "$COOKIE_MGR" -o /dev/null \
  -X POST -H "Content-Type: application/json" \
  -d '{"username":"manager","password":"123"}' \
  "$BASE_URL/api/login.php"
CODE=$(curl -s -b "$COOKIE_MGR" -o /dev/null -w "%{http_code}" \
  -X POST -H "Content-Type: application/json" \
  -d '{"username":"rogueadmin","full_name":"Rogue","password":"password123","role":"ADMIN"}' \
  "$BASE_URL/api/users.php")
assert_code "RBAC manager cannot create ADMIN" "403" "$CODE"

# Logout
CODE=$(curl -s -b "$COOKIE_ADMIN" -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/api/logout.php")
assert_code "Admin logout" "200" "$CODE"

echo "All Phase II SDD smoke tests passed."
