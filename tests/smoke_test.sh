#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost/obsidian-siem}"
PASS=0
FAIL=0
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ADMIN_COOKIE="$TMP_DIR/admin.cookies"
MANAGER_COOKIE="$TMP_DIR/manager.cookies"
API_KEY_HEADER=()
if [[ -n "${SIEM_INGEST_API_KEY:-}" ]]; then
  API_KEY_HEADER=(-H "X-API-Key: ${SIEM_INGEST_API_KEY}")
fi

assert_eq() {
  local name="$1" actual="$2" expected="$3"
  if [[ "$actual" == "$expected" ]]; then
    echo "PASS: $name ($actual)"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $name (expected=$expected, actual=$actual)"
    FAIL=$((FAIL + 1))
  fi
}

assert_contains() {
  local name="$1" haystack="$2" needle="$3"
  if echo "$haystack" | grep -qF "$needle"; then
    echo "PASS: $name"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $name (missing '$needle')"
    echo "  Body: $haystack"
    FAIL=$((FAIL + 1))
  fi
}

http_req() {
  local outfile="$1"; shift
  curl -sS -o "$outfile" -w "%{http_code}" "$@"
}

# Static & auth checks
CODE=$(http_req "$TMP_DIR/root.html" "$BASE_URL/")
assert_eq "GET / serves admin shell" "$CODE" "200"

CODE=$(http_req "$TMP_DIR/unauth.json" "$BASE_URL/api/dashboard_data.php")
assert_eq "Unauthenticated dashboard returns 401" "$CODE" "401"

# Public self-registration disabled
CODE=$(http_req "$TMP_DIR/reg.json" -X POST -H "Content-Type: application/json" -d '{"username":"hacker","password":"password123"}' "$BASE_URL/api/register.php")
assert_eq "POST /api/register.php disabled (403)" "$CODE" "403"

# UT-01: Valid admin login
CODE=$(http_req "$TMP_DIR/ut01.json" -c "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"123"}' "$BASE_URL/api/login.php")
assert_eq "UT-01 valid admin login HTTP 200" "$CODE" "200"
assert_contains "UT-01 returns ADMIN role" "$(cat "$TMP_DIR/ut01.json")" '"role":"ADMIN"'

# UT-02: Invalid password login
CODE=$(http_req "$TMP_DIR/ut02.json" -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"wrong"}' "$BASE_URL/api/login.php")
assert_eq "UT-02 invalid password HTTP 401" "$CODE" "401"

# UT-03: SQL Injection detection & AI Auto-Pilot block
# Uses X-API-Key when SIEM_INGEST_API_KEY is configured, otherwise active admin session cookie
UT03_AUTH=(-b "$ADMIN_COOKIE")
if [[ ${#API_KEY_HEADER[@]} -gt 0 ]]; then
  UT03_AUTH=("${API_KEY_HEADER[@]}")
fi
CODE=$(http_req "$TMP_DIR/ut03.json" "${UT03_AUTH[@]}" -X POST -H "Content-Type: application/json" \
  -d '{"host":"web-prod-01","source_ip":"103.21.244.15","username":"www-data","event_dataset":"web.waf","log_level":"CRITICAL","message":"GET /item?id=1 UNION SELECT password FROM users--"}' \
  "$BASE_URL/api/ingest.php")
assert_eq "UT-03 SQLi ingest HTTP 200" "$CODE" "200"
assert_contains "UT-03 creates CRITICAL alert" "$(cat "$TMP_DIR/ut03.json")" '"severity":"CRITICAL"'
assert_contains "UT-03 triggers SOAR Auto-Block (240m TTL)" "$(cat "$TMP_DIR/ut03.json")" 'SOAR Auto-Block enforced on 103.21.244.15 (240m TTL'

# Verify IP is active in blocked_ips and audit/action tags recorded
http_req "$TMP_DIR/dash.json" -b "$ADMIN_COOKIE" "$BASE_URL/api/dashboard_data.php" >/dev/null
assert_contains "UT-03 blocked IP persisted in dashboard_data" "$(cat "$TMP_DIR/dash.json")" '103.21.244.15'
assert_contains "UT-03 records AUTO_BLOCK_IP tag" "$(cat "$TMP_DIR/dash.json")" 'AUTO_BLOCK_IP'

# UT-04: SDD payload alias { action: "unblock", ip: "103.21.244.15" }
CODE=$(http_req "$TMP_DIR/ut04.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"action":"unblock","ip":"103.21.244.15"}' "$BASE_URL/api/alert_action.php")
assert_eq "UT-04 unblock (SDD payload) HTTP 200" "$CODE" "200"
assert_contains "UT-04 returns unblocked status" "$(cat "$TMP_DIR/ut04.json")" '"IP unblocked."'
http_req "$TMP_DIR/dash_post_ut04.json" -b "$ADMIN_COOKIE" "$BASE_URL/api/dashboard_data.php" >/dev/null
assert_contains "UT-04 logged UNBLOCK_IP in audit_trail" "$(cat "$TMP_DIR/dash_post_ut04.json")" 'IP 103.21.244.15 unblocked'

# Verify frontend alias { action: "BLOCK_IP", ip_address: ... } and UNBLOCK_IP
CODE=$(http_req "$TMP_DIR/blk.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"action":"BLOCK_IP","ip_address":"203.0.113.99","reason":"Smoke test block","ttl_minutes":30}' \
  "$BASE_URL/api/alert_action.php")
assert_eq "BLOCK_IP frontend alias HTTP 200" "$CODE" "200"

CODE=$(http_req "$TMP_DIR/unblk.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"action":"UNBLOCK_IP","ip_address":"203.0.113.99"}' "$BASE_URL/api/alert_action.php")
assert_eq "UNBLOCK_IP frontend alias HTTP 200" "$CODE" "200"

# Numeric alert id status update (SDD AlertManager.updateAlertStatus signature)
CODE=$(http_req "$TMP_DIR/status.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"action":"UPDATE_ALERT_STATUS","id":3,"status":"INVESTIGATING"}' "$BASE_URL/api/alert_action.php")
assert_eq "UPDATE_ALERT_STATUS by numeric id HTTP 200" "$CODE" "200"

# Validation check: invalid IP rejected
CODE=$(http_req "$TMP_DIR/badip.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"action":"unblock","ip":"not-an-ip"}' "$BASE_URL/api/alert_action.php")
assert_eq "Invalid IP rejected with HTTP 400" "$CODE" "400"

# Allowlist guardrail check: 127.0.0.1 must not be auto-blocked
CODE=$(http_req "$TMP_DIR/allow.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"host":"localhost","source_ip":"127.0.0.1","event_dataset":"web.waf","log_level":"CRITICAL","message":"UNION SELECT 1,2,3"}' \
  "$BASE_URL/api/ingest.php")
assert_eq "Allowlist guardrail ingest HTTP 200" "$CODE" "200"
assert_contains "Allowlist guardrail skipped auto-block" "$(cat "$TMP_DIR/allow.json")" 'SOAR allowlist guardrail protected IP 127.0.0.1'
http_req "$TMP_DIR/dash_allow.json" -b "$ADMIN_COOKIE" "$BASE_URL/api/dashboard_data.php" >/dev/null
assert_contains "Allowlist records ALLOWLIST_GUARDED tag" "$(cat "$TMP_DIR/dash_allow.json")" 'ALLOWLIST_GUARDED'

# Sliding-window brute force simulation (5-event threshold)
CODE=$(http_req "$TMP_DIR/bf.json" -b "$ADMIN_COOKIE" "$BASE_URL/api/simulate_attack.php?scenario=brute_force")
assert_eq "Sliding-window brute_force simulation HTTP 200" "$CODE" "200"
assert_contains "Brute force correlation triggered alert" "$(cat "$TMP_DIR/bf.json")" 'SSH Brute Force Attempt'

# Cooldown deduplication on repeat hit
CODE=$(http_req "$TMP_DIR/dedup.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"host":"linux-gateway-02","source_ip":"45.33.32.156","username":"root","event_dataset":"system.auth","log_level":"ERROR","message":"Failed password for invalid user root from 45.33.32.156 port 49999 ssh2"}' \
  "$BASE_URL/api/ingest.php")
assert_eq "Repeat hit deduplication HTTP 200" "$CODE" "200"
assert_contains "Repeat hit marked deduplicated" "$(cat "$TMP_DIR/dedup.json")" '"deduplicated":true'

# RBAC checks: manager cannot create ADMIN or tune rules
CODE=$(http_req "$TMP_DIR/mgr_login.json" -c "$MANAGER_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"username":"manager","password":"123"}' "$BASE_URL/api/login.php")
assert_eq "Manager login HTTP 200" "$CODE" "200"

CODE=$(http_req "$TMP_DIR/mgr_adm.json" -b "$MANAGER_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"username":"evil_admin","password":"password123","full_name":"Evil","role":"ADMIN"}' "$BASE_URL/api/users.php")
assert_eq "Manager blocked from creating ADMIN (403)" "$CODE" "403"

CODE=$(http_req "$TMP_DIR/mgr_rule.json" -b "$MANAGER_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"rule_id":1,"threshold_count":3}' "$BASE_URL/api/rules_action.php")
assert_eq "Manager blocked from tuning rules (403)" "$CODE" "403"

# Admin rule tuning & incident report creation
CODE=$(http_req "$TMP_DIR/tune.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"rule_id":1,"threshold_count":5,"time_window_sec":60,"block_ttl_minutes":120}' "$BASE_URL/api/rules_action.php")
assert_eq "Admin rule tuning HTTP 200" "$CODE" "200"

CODE=$(http_req "$TMP_DIR/rpt.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"alert_uid":"ALT-554A9D","pattern":"UNION SELECT","summary":"SQLi contained via automated SOAR block."}' \
  "$BASE_URL/api/reports_action.php")
assert_eq "Incident report filed HTTP 200" "$CODE" "200"

# Honest Gemini 503 when GEMINI_API_KEY is unset (or 200 if configured)
CODE=$(http_req "$TMP_DIR/ai.json" -b "$ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"question":"critical alerts"}' "$BASE_URL/api/ai/query.php")
if [[ -n "${GEMINI_API_KEY:-}" ]]; then
  assert_eq "AI query with configured key HTTP 200" "$CODE" "200"
else
  assert_eq "AI query honestly reports missing GEMINI_API_KEY (503)" "$CODE" "503"
fi

# Logout
CODE=$(http_req "$TMP_DIR/logout.json" -b "$ADMIN_COOKIE" -X POST "$BASE_URL/api/logout.php")
assert_eq "Admin logout HTTP 200" "$CODE" "200"

CODE=$(http_req "$TMP_DIR/post_logout.json" -b "$ADMIN_COOKIE" "$BASE_URL/api/profile.php")
assert_eq "Session invalidated after logout (401)" "$CODE" "401"

echo ""
echo "Summary: $PASS passed, $FAIL failed"
if [[ "$FAIL" -gt 0 ]]; then
  exit 1
fi
