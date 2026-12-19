import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import bcrypt from "bcryptjs";
import express from "express";
import { GoogleGenAI } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load local .env without overriding externally injected env vars
const envPath = path.join(__dirname, ".env");
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    const idx = line.indexOf("=");
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
    if (key && process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

const PORT = Number(process.env.PORT || 3000);
const HOST = "0.0.0.0";
const SESSION_COOKIE = "obsidian_sid";
const DEFAULT_SHIFT = "Morning (08:00 - 16:00 UTC)";
const DEFAULT_ANALYST_PERMS = {
  view_logs: true,
  triage_alerts: true,
  block_ips: true,
  tune_rules: false,
  export_reports: true,
};

function sqlDate(date = new Date()) {
  return date.toISOString().slice(0, 19).replace("T", " ");
}

function addMinutesSql(minutes) {
  return sqlDate(new Date(Date.now() + minutes * 60_000));
}

function parseSqlDateMs(val) {
  if (!val) return 0;
  const iso = String(val).includes("T") ? String(val) : String(val).replace(" ", "T") + "Z";
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : 0;
}

function normalizeRole(role) {
  const r = String(role || "").trim().toUpperCase();
  return r === "ANALYST" || r === "SOC" || r === "SOC_ANALYST" ? "SOC_ANALYST" : r;
}

function parseUserPermissions(jsonOrObj, role = "SOC_ANALYST") {
  const perms = { ...DEFAULT_ANALYST_PERMS };
  if (normalizeRole(role) === "ADMIN") {
    perms.tune_rules = true;
  }
  if (jsonOrObj && typeof jsonOrObj === "string") {
    try {
      const decoded = JSON.parse(jsonOrObj);
      if (decoded && typeof decoded === "object") {
        Object.assign(perms, decoded);
      }
    } catch {
      // keep defaults
    }
  } else if (jsonOrObj && typeof jsonOrObj === "object") {
    Object.assign(perms, jsonOrObj);
  }
  return perms;
}

function isValidIp(ip) {
  return net.isIP(String(ip || "").trim()) !== 0;
}

function isProtectedAllowlistIp(ip, allowlistCsv) {
  const trimmed = String(ip || "").trim();
  if (!isValidIp(trimmed)) return true;
  if (trimmed === "0.0.0.0" || trimmed === "127.0.0.1" || trimmed === "::1") return true;
  const list = String(allowlistCsv || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.includes(trimmed);
}

// ---------------------------------------------------------------------------
// In-Memory Data Store (seeded from obsidian_siem.sql)
// ---------------------------------------------------------------------------
const defaultPasswordHash = bcrypt.hashSync("123", 10);

const db = {
  users: [
    {
      id: 10,
      username: "admin",
      full_name: "System Administrator",
      email: "admin@corp.local",
      password_hash: defaultPasswordHash,
      role: "ADMIN",
      status: "ACTIVE",
      shift: "24x7 Command",
      permissions_json: JSON.stringify({
        view_logs: true,
        triage_alerts: true,
        block_ips: true,
        tune_rules: true,
        export_reports: true,
      }),
      last_login: "2026-12-10 21:27:17",
      created_at: "2026-12-10 17:55:04",
    },
    {
      id: 11,
      username: "manager",
      full_name: "SOC Manager",
      email: "manager@corp.local",
      password_hash: defaultPasswordHash,
      role: "MANAGER",
      status: "ACTIVE",
      shift: "Day Operations",
      permissions_json: JSON.stringify({
        view_logs: true,
        triage_alerts: true,
        block_ips: true,
        tune_rules: false,
        export_reports: true,
      }),
      last_login: "2026-12-10 20:19:34",
      created_at: "2026-12-10 17:55:04",
    },
    {
      id: 12,
      username: "soc",
      full_name: "SOC Analyst",
      email: "soc@corp.local",
      password_hash: defaultPasswordHash,
      role: "SOC_ANALYST",
      status: "ACTIVE",
      shift: DEFAULT_SHIFT,
      permissions_json: JSON.stringify({
        view_logs: true,
        triage_alerts: true,
        block_ips: true,
        tune_rules: false,
        export_reports: true,
      }),
      last_login: "2026-12-10 20:29:18",
      created_at: "2026-12-10 17:55:04",
    },
  ],
  nextUserId: 13,

  data_sources: [
    {
      id: 1,
      source_name: "Windows Domain Controller",
      source_type: "WinEventLog",
      api_key: "sc_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
      status: "ACTIVE",
      eps: 1840,
      last_seen: null,
    },
    {
      id: 2,
      source_name: "FortiGate Firewall",
      source_type: "Syslog",
      api_key: "sc_live_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
      status: "ACTIVE",
      eps: 1020,
      last_seen: null,
    },
  ],

  detection_rules: [
    {
      id: 1,
      rule_name: "SSH Brute Force Attempt",
      mitre_id: "T1110.001",
      severity: "HIGH",
      threshold_count: 5,
      time_window_sec: 60,
      is_enabled: 1,
      pattern_keyword: "Failed password",
      mitre_tactic: "TA0006 - Credential Access",
      enabled: 1,
      auto_block: 1,
      cooldown_sec: 300,
      block_ttl_minutes: 120,
    },
    {
      id: 2,
      rule_name: "SQL Injection Payload Detected",
      mitre_id: "T1190",
      severity: "CRITICAL",
      threshold_count: 1,
      time_window_sec: 60,
      is_enabled: 1,
      pattern_keyword: "UNION SELECT",
      mitre_tactic: "TA0001 - Initial Access",
      enabled: 1,
      auto_block: 1,
      cooldown_sec: 300,
      block_ttl_minutes: 240,
    },
    {
      id: 3,
      rule_name: "Privilege Escalation via Sudo",
      mitre_id: "T1548.003",
      severity: "CRITICAL",
      threshold_count: 1,
      time_window_sec: 60,
      is_enabled: 1,
      pattern_keyword: "COMMAND=/bin/bash",
      mitre_tactic: "TA0004 - Privilege Escalation",
      enabled: 1,
      auto_block: 1,
      cooldown_sec: 300,
      block_ttl_minutes: 120,
    },
    {
      id: 4,
      rule_name: "PowerShell Encoded Execution",
      mitre_id: "T1059.001",
      severity: "HIGH",
      threshold_count: 1,
      time_window_sec: 60,
      is_enabled: 1,
      pattern_keyword: "-EncodedCommand",
      mitre_tactic: "TA0002 - Execution",
      enabled: 1,
      auto_block: 1,
      cooldown_sec: 300,
      block_ttl_minutes: 120,
    },
    {
      id: 5,
      rule_name: "Outbound C2 Beacon Traffic",
      mitre_id: "T1071.001",
      severity: "CRITICAL",
      threshold_count: 1,
      time_window_sec: 60,
      is_enabled: 1,
      pattern_keyword: "beacon_callback",
      mitre_tactic: "TA0011 - Command and Control",
      enabled: 1,
      auto_block: 1,
      cooldown_sec: 300,
      block_ttl_minutes: 240,
    },
  ],

  alerts: [
    {
      id: 1,
      rule_id: 1,
      title: "SSH Brute Force Attempt",
      severity: "HIGH",
      status: "INVESTIGATING",
      source_ip: "45.33.32.156",
      ai_confidence: 88,
      ai_summary:
        "Correlated 5 matching events for [SSH Brute Force Attempt] on host linux-gateway-02 from IP 45.33.32.156 within 60s.",
      ai_playbook_json: null,
      ai_action_taken: "AUTO_BLOCK_IP + AUTO_ASSIGN",
      assigned_to: "soc",
      priority: "P2",
      notes: null,
      event_count: 5,
      last_seen: "2026-12-10 17:38:58",
      escalated: 0,
      created_at: "2026-12-10 17:38:58",
      alert_uid: "ALT-2F62B4",
      host: "linux-gateway-02",
      username: "root",
      mitre_tactic: "TA0006 - Credential Access",
    },
    {
      id: 2,
      rule_id: 5,
      title: "Outbound C2 Beacon Traffic",
      severity: "CRITICAL",
      status: "INVESTIGATING",
      source_ip: "198.51.100.89",
      ai_confidence: 96,
      ai_summary:
        "Correlated [Outbound C2 Beacon Traffic] on host web-edge-01 from IP 198.51.100.89. Pattern 'beacon_callback' detected.",
      ai_playbook_json: null,
      ai_action_taken: "AUTO_BLOCK_IP + AUTO_ASSIGN",
      assigned_to: "soc",
      priority: "P1",
      notes: null,
      event_count: 1,
      last_seen: "2026-12-10 18:53:10",
      escalated: 0,
      created_at: "2026-12-10 18:53:10",
      alert_uid: "ALT-6D57C6",
      host: "web-edge-01",
      username: "SYSTEM",
      mitre_tactic: "TA0011 - Command and Control",
    },
    {
      id: 3,
      rule_id: 4,
      title: "PowerShell Encoded Execution",
      severity: "HIGH",
      status: "OPEN",
      source_ip: "91.240.118.172",
      ai_confidence: 88,
      ai_summary:
        "Correlated [PowerShell Encoded Execution] on host win-finance-04 from IP 91.240.118.172. Pattern '-EncodedCommand' detected.",
      ai_playbook_json: null,
      ai_action_taken: "AUTO_BLOCK_IP",
      assigned_to: null,
      priority: "P2",
      notes: null,
      event_count: 1,
      last_seen: "2026-12-10 18:53:11",
      escalated: 0,
      created_at: "2026-12-10 18:53:11",
      alert_uid: "ALT-5901F5",
      host: "win-finance-04",
      username: "corp\\ahmed.ali",
      mitre_tactic: "TA0002 - Execution",
    },
    {
      id: 4,
      rule_id: 2,
      title: "SQL Injection Payload Detected",
      severity: "CRITICAL",
      status: "OPEN",
      source_ip: "185.220.101.45",
      ai_confidence: 96,
      ai_summary:
        "Correlated [SQL Injection Payload Detected] on host prod-db-01 from IP 185.220.101.45. Pattern 'UNION SELECT' detected.",
      ai_playbook_json: null,
      ai_action_taken: "AUTO_BLOCK_IP",
      assigned_to: null,
      priority: "P1",
      notes: null,
      event_count: 2,
      last_seen: "2026-12-10 19:07:04",
      escalated: 0,
      created_at: "2026-12-10 18:53:12",
      alert_uid: "ALT-554A9D",
      host: "prod-db-01",
      username: "www-data",
      mitre_tactic: "TA0001 - Initial Access",
    },
  ],
  nextAlertId: 5,

  blocked_ips: [
    {
      id: 1,
      ip_address: "185.220.101.45",
      reason: "SOAR Auto-Block for SQL Injection (Confidence: 96%) — Alert ALT-554A9D.",
      blocked_by: "AI_AUTOPILOT",
      status: "ACTIVE",
      expires_at: addMinutesSql(240),
      blocked_at: "2026-12-10 19:07:04",
    },
    {
      id: 2,
      ip_address: "198.51.100.89",
      reason: "SOAR Auto-Block for C2 Beacon Traffic (Confidence: 96%) — Alert ALT-6D57C6.",
      blocked_by: "AI_AUTOPILOT",
      status: "ACTIVE",
      expires_at: addMinutesSql(240),
      blocked_at: "2026-12-10 18:53:12",
    },
    {
      id: 3,
      ip_address: "91.240.118.172",
      reason: "SOAR Auto-Block for Encoded PowerShell (Confidence: 88%) — Alert ALT-5901F5.",
      blocked_by: "AI_AUTOPILOT",
      status: "ACTIVE",
      expires_at: addMinutesSql(120),
      blocked_at: "2026-12-10 18:53:12",
    },
    {
      id: 4,
      ip_address: "45.33.32.156",
      reason: "SOAR Auto-Block for SSH Brute Force (Confidence: 88%) — Alert ALT-2F62B4.",
      blocked_by: "AI_AUTOPILOT",
      status: "ACTIVE",
      expires_at: addMinutesSql(120),
      blocked_at: "2026-12-10 18:53:11",
    },
  ],
  nextBlockId: 5,

  security_logs: [
    {
      id: 1,
      event_time: "2026-12-10 19:36:05",
      host: "web-edge-01",
      source_ip: "198.51.100.89",
      username: "SYSTEM",
      event_dataset: "network.firewall",
      log_level: "CRITICAL",
      message:
        "Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe",
      raw_json: JSON.stringify({
        host: "web-edge-01",
        source_ip: "198.51.100.89",
        username: "SYSTEM",
        event_dataset: "network.firewall",
        log_level: "CRITICAL",
        message:
          "Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe",
      }),
    },
    {
      id: 2,
      event_time: "2026-12-10 19:38:58",
      host: "linux-gateway-02",
      source_ip: "45.33.32.156",
      username: "root",
      event_dataset: "system.auth",
      log_level: "ERROR",
      message: "Failed password for invalid user root from 45.33.32.156 port 49210 ssh2",
      raw_json: JSON.stringify({
        host: "linux-gateway-02",
        source_ip: "45.33.32.156",
        username: "root",
        event_dataset: "system.auth",
        log_level: "ERROR",
        message: "Failed password for invalid user root from 45.33.32.156 port 49210 ssh2",
      }),
    },
    {
      id: 3,
      event_time: "2026-12-10 20:53:11",
      host: "win-finance-04",
      source_ip: "91.240.118.172",
      username: "corp\\ahmed.ali",
      event_dataset: "windows.powershell",
      log_level: "CRITICAL",
      message:
        "Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=",
      raw_json: JSON.stringify({
        host: "win-finance-04",
        source_ip: "91.240.118.172",
        username: "corp\\ahmed.ali",
        event_dataset: "windows.powershell",
        log_level: "CRITICAL",
        message:
          "Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=",
      }),
    },
    {
      id: 4,
      event_time: "2026-12-10 20:53:12",
      host: "prod-db-01",
      source_ip: "185.220.101.45",
      username: "www-data",
      event_dataset: "nginx.access",
      log_level: "CRITICAL",
      message:
        "GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1",
      raw_json: JSON.stringify({
        host: "prod-db-01",
        source_ip: "185.220.101.45",
        username: "www-data",
        event_dataset: "nginx.access",
        log_level: "CRITICAL",
        message:
          "GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1",
      }),
    },
    {
      id: 5,
      event_time: "2026-12-10 21:07:04",
      host: "web-prod-01",
      source_ip: "185.220.101.45",
      username: "attacker",
      event_dataset: "web.waf",
      log_level: "CRITICAL",
      message: "GET /products.php?id=1 UNION SELECT username,password FROM users--",
      raw_json: JSON.stringify({
        host: "web-prod-01",
        source_ip: "185.220.101.45",
        username: "attacker",
        event_dataset: "web.waf",
        log_level: "CRITICAL",
        message: "GET /products.php?id=1 UNION SELECT username,password FROM users--",
      }),
    },
  ],
  nextLogId: 6,

  incident_reports: [],
  nextReportId: 1,

  automation_settings: {
    ai_auto_triage_enabled: "1",
    auto_assign_enabled: "1",
    live_stream_enabled: "1",
    safe_allowlist_ips: "127.0.0.1,::1,10.0.0.1",
    soar_auto_block_enabled: "1",
  },

  audit_trail: [
    {
      id: 1,
      actor: "AI_AUTOPILOT",
      action_type: "AUTO_BLOCK_IP",
      details:
        "SOAR Auto-Block applied to malicious IP 45.33.32.156 (Confidence: 88%) following alert ALT-2F62B4.",
      created_at: "2026-12-10 17:38:58",
    },
    {
      id: 2,
      actor: "AI_AUTOPILOT",
      action_type: "AUTO_ASSIGN_ANALYST",
      details: "Assigned alert ALT-2F62B4 to SOC Analyst soc (workload balancing).",
      created_at: "2026-12-10 17:38:59",
    },
    {
      id: 3,
      actor: "AI_AUTOPILOT",
      action_type: "AUTO_BLOCK_IP",
      details:
        "SOAR Auto-Block applied to malicious IP 198.51.100.89 (Confidence: 96%) following alert ALT-6D57C6.",
      created_at: "2026-12-10 18:53:10",
    },
    {
      id: 4,
      actor: "AI_AUTOPILOT",
      action_type: "AUTO_BLOCK_IP",
      details:
        "SOAR Auto-Block applied to malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-554A9D.",
      created_at: "2026-12-10 19:07:04",
    },
  ],
  nextAuditId: 5,
};

// In-memory sessions Map<sessionId, { userId, createdAt }>
const sessions = new Map();

function appendAudit(actor, action_type, details) {
  db.audit_trail.push({
    id: db.nextAuditId++,
    actor,
    action_type,
    details,
    created_at: sqlDate(),
  });
}

function getAutomationSettings() {
  return { ...db.automation_settings };
}

function expireStaleBlocks() {
  const now = Date.now();
  for (const block of db.blocked_ips) {
    if (block.status === "ACTIVE" && block.expires_at && parseSqlDateMs(block.expires_at) <= now) {
      block.status = "RELEASED";
      block.expires_at = null;
      appendAudit(
        "AI_AUTOPILOT",
        "AUTO_BLOCK_EXPIRED",
        `Temporary SOAR block on IP ${block.ip_address} expired and was automatically released.`
      );
    }
  }
}

function countOpenAlertsForUser(username) {
  return db.alerts.filter(
    (a) => a.assigned_to === username && (a.status === "OPEN" || a.status === "INVESTIGATING")
  ).length;
}

function pickLeastLoadedAnalyst() {
  const candidates = db.users
    .filter((u) => u.status.toUpperCase() === "ACTIVE" && ["SOC_ANALYST", "ANALYST"].includes(u.role.toUpperCase()))
    .sort((a, b) => {
      const diff = countOpenAlertsForUser(a.username) - countOpenAlertsForUser(b.username);
      return diff !== 0 ? diff : a.id - b.id;
    });
  return candidates[0]?.username || null;
}

function upsertBlockedIp(ip, reason, blockedBy, ttlMin) {
  const expiresAt = ttlMin > 0 ? addMinutesSql(ttlMin) : null;
  const nowStr = sqlDate();
  const existing = db.blocked_ips.find((b) => b.ip_address === ip);
  if (existing) {
    existing.reason = reason;
    existing.blocked_by = blockedBy;
    existing.status = "ACTIVE";
    existing.expires_at = expiresAt;
    existing.blocked_at = nowStr;
  } else {
    db.blocked_ips.push({
      id: db.nextBlockId++,
      ip_address: ip,
      reason,
      blocked_by: blockedBy,
      status: "ACTIVE",
      expires_at: expiresAt,
      blocked_at: nowStr,
    });
  }
}

// ---------------------------------------------------------------------------
// Cookie / Session Helpers
// ---------------------------------------------------------------------------
function parseCookies(header) {
  const result = {};
  if (!header) return result;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    result[key] = val;
  }
  return result;
}

function isHttpsRequest(req) {
  return req.secure || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
}

function setSessionCookie(req, res, sid) {
  const secure = isHttpsRequest(req);
  res.cookie(SESSION_COOKIE, sid, {
    httpOnly: true,
    sameSite: secure ? "none" : "lax",
    secure,
    path: "/",
    maxAge: 24 * 60 * 60 * 1000,
  });
}

function clearSessionCookie(req, res) {
  const secure = isHttpsRequest(req);
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    sameSite: secure ? "none" : "lax",
    secure,
    path: "/",
  });
}

function getActiveSessionUser(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies[SESSION_COOKIE];
  if (!sid) return null;
  const sess = sessions.get(sid);
  if (!sess) return null;
  const user = db.users.find((u) => u.id === sess.userId);
  if (!user || String(user.status).toUpperCase() !== "ACTIVE") {
    sessions.delete(sid);
    return null;
  }
  return { sid, user: { ...user, role: normalizeRole(user.role) } };
}

function requireActiveSession(req, res) {
  const active = getActiveSessionUser(req);
  if (!active) {
    clearSessionCookie(req, res);
    res.status(401).json({
      status: "error",
      authenticated: false,
      message: "Authentication required.",
    });
    return null;
  }
  return active.user;
}

function requireRole(user, allowedRoles, res) {
  if (!allowedRoles.includes(user.role)) {
    res.status(403).json({
      status: "error",
      message: "Insufficient role permissions for this operation.",
    });
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Gemini AI Integration (Server-side via @google/genai Interactions API)
// ---------------------------------------------------------------------------
let geminiClient = null;
function getGeminiClient() {
  const apiKey = process.env.GEMINI_API_KEY || "";
  if (!apiKey) {
    const err = new Error("AI features require GEMINI_API_KEY configured on the server.");
    err.statusCode = 503;
    throw err;
  }
  if (!geminiClient) {
    geminiClient = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { "User-Agent": "aistudio-build" } },
    });
  }
  return geminiClient;
}

async function runGeminiJson(systemInstruction, prompt, schema) {
  const ai = getGeminiClient();
  const interaction = await ai.interactions.create({
    model: "gemini-helium",
    system_instruction: systemInstruction,
    input: prompt,
    store: false,
    response_format: {
      type: "text",
      mime_type: "application/json",
      schema,
    },
  });
  const text = interaction.output_text?.trim() || "";
  if (!text) {
    const err = new Error("Empty response returned from Gemini.");
    err.statusCode = 502;
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch {
    const err = new Error("Invalid JSON returned from Gemini.");
    err.statusCode = 502;
    throw err;
  }
}

async function triageAlertWithGemini(alertUid, actor = "AI_AUTOPILOT") {
  const alert = db.alerts.find((a) => a.alert_uid === alertUid);
  if (!alert) {
    const err = new Error(`Alert ${alertUid} not found.`);
    err.statusCode = 404;
    throw err;
  }

  const relatedLogs = db.security_logs
    .filter((l) => l.source_ip === alert.source_ip || l.host === alert.host)
    .sort((a, b) => parseSqlDateMs(b.event_time) - parseSqlDateMs(a.event_time) || b.id - a.id)
    .slice(0, 12)
    .map(({ event_time, host, source_ip, username, event_dataset, log_level, message }) => ({
      event_time,
      host,
      source_ip,
      username,
      event_dataset,
      log_level,
      message,
    }));

  const blockFound = alert.source_ip
    ? db.blocked_ips.find((b) => b.ip_address === alert.source_ip)
    : null;
  const blockState = blockFound
    ? {
        ip_address: blockFound.ip_address,
        status: blockFound.status,
        blocked_by: blockFound.blocked_by,
        expires_at: blockFound.expires_at,
        reason: blockFound.reason,
      }
    : null;

  const schema = {
    type: "object",
    properties: {
      executive_summary: { type: "string" },
      likely_root_cause: { type: "string" },
      mitre_technique: { type: "string" },
      false_positive_likelihood: { type: "string" },
      recommended_actions: { type: "array", items: { type: "string" } },
      suggested_kql_pivot: { type: "string" },
    },
    required: [
      "executive_summary",
      "likely_root_cause",
      "mitre_technique",
      "false_positive_likelihood",
      "recommended_actions",
      "suggested_kql_pivot",
    ],
  };

  const triage = await runGeminiJson(
    "You are a Principal Tier-3 SOC Analyst inside OBSIDIAN SIEM. Analyze the correlated alert and logs strictly and return actionable structured triage JSON.",
    JSON.stringify({ alert, related_logs: relatedLogs, block_state: blockState }),
    schema
  );

  alert.ai_summary = triage.executive_summary;
  alert.ai_playbook_json = JSON.stringify(triage);

  appendAudit(
    actor,
    "AI_TRIAGE_RUN",
    `Gemini AI triage completed for ${alertUid} (${triage.mitre_technique}, FP risk: ${triage.false_positive_likelihood}).`
  );

  return { alert: { ...alert }, triage };
}

// ---------------------------------------------------------------------------
// Correlation & Guarded SOAR Pipeline
// ---------------------------------------------------------------------------
async function ingestLogs(entries) {
  expireStaleBlocks();
  const settings = getAutomationSettings();
  const soarEnabled = settings.soar_auto_block_enabled !== "0";
  const autoAssign = settings.auto_assign_enabled !== "0";
  const aiAutoTriage = settings.ai_auto_triage_enabled !== "0";
  const safeAllowlist = String(settings.safe_allowlist_ips || "");

  const activeRules = db.detection_rules.filter((r) => r.enabled === 1 && r.is_enabled === 1);

  let ingestedCount = 0;
  const alertsTriggered = [];
  const autonomousActions = [];
  const correlationProgress = [];
  const criticalToTriage = [];

  for (const log of entries) {
    if (!log || typeof log !== "object") continue;

    const host = String(log.host ?? "unknown-host").slice(0, 100);
    const sourceIp = String(log.source_ip ?? "0.0.0.0").slice(0, 45);
    const username = String(log.username ?? "SYSTEM").slice(0, 100);
    const dataset = String(log.event_dataset ?? "system.syslog").slice(0, 100);
    const level = String(log.log_level ?? "INFO").toUpperCase().slice(0, 20);
    const message = String(log.message ?? "");
    const nowStr = sqlDate();

    db.security_logs.push({
      id: db.nextLogId++,
      event_time: nowStr,
      host,
      source_ip: sourceIp,
      username,
      event_dataset: dataset,
      log_level: level,
      message,
      raw_json: JSON.stringify(log),
    });
    ingestedCount++;

    for (const rule of activeRules) {
      const patterns = String(rule.pattern_keyword || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const msgLower = message.toLowerCase();
      const matched = patterns.some((pat) => msgLower.includes(pat.toLowerCase()));
      if (!matched) continue;

      const windowSec = Math.max(10, Number(rule.time_window_sec || 60));
      const threshold = Math.max(1, Number(rule.threshold_count || 1));
      const cooldownSec = Math.max(30, Number(rule.cooldown_sec || 300));
      const blockTtlMin = Math.max(5, Number(rule.block_ttl_minutes || 120));

      let matchCount = 1;
      if (threshold > 1) {
        const cutoffMs = Date.now() - windowSec * 1000;
        const recent = db.security_logs.filter(
          (l) => l.source_ip === sourceIp && parseSqlDateMs(l.event_time) >= cutoffMs
        );
        matchCount = 0;
        for (const r of recent) {
          const rMsgLower = String(r.message || "").toLowerCase();
          if (patterns.some((pat) => rMsgLower.includes(pat.toLowerCase()))) {
            matchCount++;
          }
        }
        if (matchCount < threshold) {
          correlationProgress.push({
            rule_name: rule.rule_name,
            current_count: matchCount,
            threshold_count: threshold,
          });
          continue;
        }
      }

      // Cooldown deduplication
      const cooldownCutoffMs = Date.now() - cooldownSec * 1000;
      const existingOpen = [...db.alerts]
        .reverse()
        .find(
          (a) =>
            a.rule_id === rule.id &&
            a.source_ip === sourceIp &&
            a.host === host &&
            (a.status === "OPEN" || a.status === "INVESTIGATING") &&
            parseSqlDateMs(a.last_seen || a.created_at) >= cooldownCutoffMs
        );

      if (existingOpen) {
        const nextCount = Math.max(matchCount, Number(existingOpen.event_count || 1) + 1);
        const baseConf = rule.severity === "CRITICAL" ? 96 : 88;
        const bumped = Math.min(99, Math.max(Number(existingOpen.ai_confidence || 80), baseConf) + 1);
        existingOpen.event_count = nextCount;
        existingOpen.last_seen = nowStr;
        existingOpen.ai_confidence = bumped;
        existingOpen.ai_summary = `Correlated ${nextCount} matching events for [${rule.rule_name}] on ${host} from ${sourceIp} (deduplicated within ${cooldownSec}s cooldown).`;

        alertsTriggered.push({
          alert_uid: existingOpen.alert_uid,
          title: existingOpen.title,
          severity: existingOpen.severity,
          confidence: `${bumped}%`,
          deduplicated: true,
          assigned_to: existingOpen.assigned_to,
        });
        autonomousActions.push(
          `Deduplicated repeat hit into existing incident ${existingOpen.alert_uid} (count: ${nextCount}).`
        );
        continue;
      }

      // New alert + Auto-assign + Guarded SOAR block
      const alertUid = `ALT-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      const confidence = rule.severity === "CRITICAL" ? 96 : rule.severity === "HIGH" ? 88 : 75;
      const actionTags = [];
      let assignee = null;
      let nextStatus = "OPEN";
      const priority = rule.severity === "CRITICAL" ? "P1" : rule.severity === "HIGH" ? "P2" : "P3";

      if (autoAssign && (rule.severity === "CRITICAL" || rule.severity === "HIGH")) {
        assignee = pickLeastLoadedAnalyst();
        if (assignee) {
          nextStatus = "INVESTIGATING";
          actionTags.push(`AUTO_ASSIGN:${assignee}`);
          const msg = `Auto-assigned ${rule.severity} incident ${alertUid} (${rule.rule_name}) to lowest-workload SOC Analyst ${assignee}.`;
          appendAudit("AI_AUTOPILOT", "AUTO_ASSIGN_ANALYST", msg);
          autonomousActions.push(msg);
        }
      }

      if (soarEnabled && Number(rule.auto_block) === 1 && confidence >= 85) {
        if (isProtectedAllowlistIp(sourceIp, safeAllowlist)) {
          const skipMsg = `SOAR allowlist guardrail protected IP ${sourceIp} during ${alertUid}; escalated to SOC queue without perimeter block.`;
          appendAudit("AI_AUTOPILOT", "SOAR_ALLOWLIST_SKIP", skipMsg);
          actionTags.push("ALLOWLIST_GUARDED");
          autonomousActions.push(skipMsg);
        } else {
          const blockMsg = `SOAR Auto-Block enforced on ${sourceIp} (${blockTtlMin}m TTL, Confidence: ${confidence}%) following ${alertUid}.`;
          appendAudit("AI_AUTOPILOT", "AUTO_BLOCK_IP", blockMsg);
          upsertBlockedIp(sourceIp, blockMsg, "AI_AUTOPILOT", blockTtlMin);
          actionTags.push("AUTO_BLOCK_IP");
          autonomousActions.push(blockMsg);
        }
      }

      const aiSummary =
        threshold > 1
          ? `Correlated ${matchCount} matching events within ${windowSec}s for [${rule.rule_name}] on host ${host} from IP ${sourceIp}.`
          : `Detection engine matched [${rule.rule_name}] on host ${host} from IP ${sourceIp}. Pattern '${patterns[0] || ""}' observed.`;

      db.alerts.push({
        id: db.nextAlertId++,
        rule_id: rule.id,
        alert_uid: alertUid,
        title: rule.rule_name,
        severity: rule.severity,
        status: nextStatus,
        host,
        source_ip: sourceIp,
        username,
        mitre_tactic: rule.mitre_tactic || "TA0001 - Initial Access",
        ai_confidence: confidence,
        ai_summary: aiSummary,
        ai_playbook_json: null,
        ai_action_taken: actionTags.join(" · ") || null,
        assigned_to: assignee,
        priority,
        notes: null,
        event_count: matchCount,
        last_seen: nowStr,
        escalated: 0,
        created_at: nowStr,
      });

      alertsTriggered.push({
        alert_uid: alertUid,
        title: rule.rule_name,
        severity: rule.severity,
        confidence: `${confidence}%`,
        assigned_to: assignee,
      });

      if (aiAutoTriage && rule.severity === "CRITICAL" && process.env.GEMINI_API_KEY) {
        criticalToTriage.push(alertUid);
      }
    }
  }

  if (criticalToTriage.length > 0) {
    try {
      await triageAlertWithGemini(criticalToTriage[0], "AI_AUTOPILOT");
    } catch (err) {
      console.warn("Auto Gemini triage skipped:", err?.message || err);
    }
  }

  return {
    status: "success",
    ingested_logs: ingestedCount,
    alerts_triggered: alertsTriggered,
    autonomous_actions: autonomousActions,
    correlation_progress: correlationProgress,
  };
}

// ---------------------------------------------------------------------------
// Express Application
// ---------------------------------------------------------------------------
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "10mb" }));

// Auth routes
app.post("/api/login.php", async (req, res) => {
  const username = String(req.body?.username ?? "").trim();
  const password = String(req.body?.password ?? "");
  if (!username || !password) {
    return res.status(400).json({ status: "error", message: "Please enter both username and password." });
  }

  const clientIp = req.ip || req.socket?.remoteAddress || "127.0.0.1";
  const user = db.users.find((u) => u.username === username);
  const valid = user ? await bcrypt.compare(password, user.password_hash) : false;

  if (!user || !valid) {
    appendAudit(username || "UNKNOWN", "FAILED_LOGIN", `Failed login attempt from IP: ${clientIp}`);
    return res.status(401).json({ status: "error", message: "Invalid username or password." });
  }

  if (String(user.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    return res.status(403).json({
      status: "error",
      message: "Account is deactivated. Contact an Administrator or Manager.",
    });
  }

  const normRole = normalizeRole(user.role);
  user.last_login = sqlDate();

  const sid = crypto.randomBytes(24).toString("hex");
  sessions.set(sid, { userId: user.id, createdAt: Date.now() });
  setSessionCookie(req, res, sid);

  appendAudit(user.username, "USER_LOGIN", `Successful login as ${normRole} from IP: ${clientIp}`);

  let redirect = "index.html";
  if (normRole === "SOC_ANALYST") redirect = "soc-dashboard.html";
  else if (normRole === "MANAGER") redirect = "manager-dashboard.html";

  return res.json({
    status: "success",
    message: "Login successful",
    user: {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      email: user.email || `${user.username}@corp.local`,
      role: normRole,
      status: user.status,
      shift: user.shift || DEFAULT_SHIFT,
      permissions: parseUserPermissions(user.permissions_json, normRole),
    },
    redirect,
  });
});

app.all("/api/logout.php", (req, res) => {
  const active = getActiveSessionUser(req);
  if (active) {
    appendAudit(
      active.user.username,
      "USER_LOGOUT",
      `User ${active.user.username} signed out of the security console.`
    );
    sessions.delete(active.sid);
  }
  clearSessionCookie(req, res);
  return res.json({ status: "success", message: "Signed out." });
});

app.all("/api/register.php", (_req, res) => {
  return res.status(403).json({
    status: "error",
    message:
      "Public self-registration is disabled. Accounts can only be created by an Administrator or SOC Manager.",
  });
});

app.get("/api/profile.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  const user = db.users.find((u) => u.id === actor.id);
  if (!user) {
    return res.status(404).json({ status: "error", authenticated: false, message: "User account not found." });
  }
  const role = normalizeRole(user.role);
  return res.json({
    status: "success",
    authenticated: true,
    user: {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      email: user.email,
      role,
      status: user.status,
      shift: user.shift,
      permissions: parseUserPermissions(user.permissions_json, role),
      last_login: user.last_login,
      created_at: user.created_at,
    },
  });
});

app.post("/api/change_password.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  const current = String(req.body?.current_password ?? "");
  const next = String(req.body?.new_password ?? "");
  const confirm = String(req.body?.confirm_password ?? "");

  if (!current || !next || !confirm) {
    return res.status(400).json({ status: "error", message: "All password fields are required." });
  }
  if (next.length < 6) {
    return res.status(400).json({ status: "error", message: "New password must be at least 6 characters long." });
  }
  if (next !== confirm) {
    return res.status(400).json({ status: "error", message: "New password and confirmation do not match." });
  }
  if (current === next) {
    return res.status(400).json({ status: "error", message: "New password must differ from your current password." });
  }

  const user = db.users.find((u) => u.id === actor.id);
  const ok = user ? await bcrypt.compare(current, user.password_hash) : false;
  if (!user || !ok) {
    appendAudit(actor.username, "PASSWORD_CHANGE_FAILED", "Failed password change attempt: incorrect current password.");
    return res.status(403).json({ status: "error", message: "Current password is incorrect." });
  }

  user.password_hash = await bcrypt.hash(next, 10);
  const normRole = normalizeRole(user.role);
  appendAudit(user.username, "PASSWORD_CHANGE", `Password updated for user ${user.username} (${normRole}).`);
  return res.json({ status: "success", message: "Password updated successfully." });
});

// Dashboard telemetry
app.get("/api/dashboard_data.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  expireStaleBlocks();

  const today = new Date().toISOString().slice(0, 10);
  const openAlerts = db.alerts.filter((a) => a.status === "OPEN").length;
  const investigating = db.alerts.filter((a) => a.status === "INVESTIGATING").length;
  const truePositives = db.alerts.filter((a) => a.status === "CONFIRMED").length;
  const falsePositives = db.alerts.filter((a) => a.status === "FALSE_POSITIVE").length;
  const resolvedToday = db.alerts.filter(
    (a) =>
      ["RESOLVED", "CONFIRMED", "FALSE_POSITIVE"].includes(a.status) &&
      String(a.created_at || "").slice(0, 10) === today
  ).length;
  const activeBlocks = db.blocked_ips.filter((b) => b.status === "ACTIVE").length;

  const alerts = [...db.alerts]
    .sort((a, b) => parseSqlDateMs(b.last_seen || b.created_at) - parseSqlDateMs(a.last_seen || a.created_at) || b.id - a.id)
    .slice(0, 60);
  const logs = [...db.security_logs]
    .sort((a, b) => parseSqlDateMs(b.event_time) - parseSqlDateMs(a.event_time) || b.id - a.id)
    .slice(0, 120);
  const audit = [...db.audit_trail]
    .sort((a, b) => parseSqlDateMs(b.created_at) - parseSqlDateMs(a.created_at) || b.id - a.id)
    .slice(0, 50);
  const rules = [...db.detection_rules].sort((a, b) => a.id - b.id);
  const blocked = [...db.blocked_ips]
    .sort((a, b) => parseSqlDateMs(b.blocked_at) - parseSqlDateMs(a.blocked_at) || b.id - a.id)
    .map((b) => ({ ...b, created_at: b.blocked_at }));
  const reports = [...db.incident_reports]
    .sort((a, b) => parseSqlDateMs(b.created_at) - parseSqlDateMs(a.created_at) || b.id - a.id)
    .slice(0, 25);

  const analysts = db.users
    .filter((u) => ["SOC_ANALYST", "ANALYST"].includes(u.role.toUpperCase()))
    .sort((a, b) => a.id - b.id)
    .map((u) => ({
      id: u.id,
      username: u.username,
      full_name: u.full_name,
      status: u.status,
      shift: u.shift,
      open_alert_count: countOpenAlertsForUser(u.username),
    }));

  const activeAnalysts = analysts.filter((a) => String(a.status).toUpperCase() === "ACTIVE").length;

  return res.json({
    status: "success",
    ai_available: Boolean(process.env.GEMINI_API_KEY),
    automation_settings: getAutomationSettings(),
    metrics: {
      open_alerts: openAlerts,
      investigating_alerts: investigating,
      true_positives: truePositives,
      false_positives: falsePositives,
      resolved_today: resolvedToday,
      total_logs: db.security_logs.length,
      blocked_ips: activeBlocks,
      active_analysts: activeAnalysts,
    },
    alerts,
    logs,
    audit_trail: audit,
    rules,
    blocked_ips: blocked,
    analysts,
    incident_reports: reports,
  });
});

// Alert & IP actions
app.post("/api/alert_action.php", (req, res) => {
  const sessionUser = requireActiveSession(req, res);
  if (!sessionUser) return;
  const actor = sessionUser.username;
  const data = req.body || {};
  const action = String(data.action || "").trim().toUpperCase();
  if (!action) {
    return res.status(400).json({ status: "error", message: "Invalid action payload." });
  }

  if (action === "UPDATE_ALERT_STATUS" && data.alert_uid && data.status) {
    const allowed = ["OPEN", "INVESTIGATING", "CONFIRMED", "RESOLVED", "FALSE_POSITIVE"];
    const nextStatus = String(data.status).trim().toUpperCase();
    if (!allowed.includes(nextStatus)) {
      return res.status(400).json({ status: "error", message: "Unsupported alert status." });
    }
    const uid = String(data.alert_uid).trim();
    const alert = db.alerts.find((a) => a.alert_uid === uid);
    if (alert) alert.status = nextStatus;
    appendAudit(actor, "ALERT_TRIAGE", `Alert ${uid} marked as ${nextStatus} by ${actor}.`);
    return res.json({ status: "success", message: "Alert updated." });
  }

  if (action === "ESCALATE_ALERT" && data.alert_uid) {
    const uid = String(data.alert_uid).trim();
    const flag = data.escalated === false ? 0 : 1;
    const alert = db.alerts.find((a) => a.alert_uid === uid);
    if (alert) {
      alert.escalated = flag;
      if (flag === 1) {
        alert.priority = "P1";
        if (alert.status === "OPEN") alert.status = "INVESTIGATING";
      }
    }
    appendAudit(
      actor,
      flag ? "INCIDENT_ESCALATE" : "INCIDENT_DEESCALATE",
      flag ? `Incident ${uid} escalated to Tier-3 IR by ${actor}.` : `Incident ${uid} escalation recalled by ${actor}.`
    );
    return res.json({
      status: "success",
      message: flag ? `Escalated ${uid} to IR team.` : `Recalled escalation for ${uid}.`,
    });
  }

  if (action === "ASSIGN_ALERT" && data.alert_uid && data.assigned_to) {
    if (!requireRole(sessionUser, ["ADMIN", "MANAGER"], res)) return;
    const uid = String(data.alert_uid).trim();
    const assignedTo = String(data.assigned_to).trim();
    const priority = String(data.priority || "").trim();
    const notes = String(data.notes || "").trim();

    const assignee = db.users.find((u) => u.username === assignedTo && u.status === "ACTIVE");
    if (!assignee) {
      return res.status(404).json({ status: "error", message: `Active assignee "${assignedTo}" not found.` });
    }
    const alert = db.alerts.find((a) => a.alert_uid === uid);
    if (alert) {
      alert.assigned_to = assignedTo;
      if (priority) alert.priority = priority;
      if (notes) alert.notes = notes;
      if (alert.status === "OPEN") alert.status = "INVESTIGATING";
    }
    appendAudit(actor, "ALERT_ASSIGN", `Alert ${uid} assigned to ${assignedTo} by ${actor}.`);
    return res.json({ status: "success", message: `Alert ${uid} assigned to ${assignedTo}.` });
  }

  if (action === "BLOCK_IP" && data.ip_address) {
    const ip = String(data.ip_address).trim();
    if (!isValidIp(ip)) {
      return res.status(400).json({ status: "error", message: "Invalid IP address format." });
    }
    const reason = String(data.reason || "").trim() || "Manual containment block";
    const ttlMin = Math.max(0, Number.parseInt(data.ttl_minutes ?? 0, 10) || 0);
    upsertBlockedIp(ip, reason, actor, ttlMin);
    appendAudit(actor, "BLOCK_IP", `IP ${ip} blocked by ${actor}: ${reason}`);
    return res.json({ status: "success", message: "IP blocked." });
  }

  if (action === "UNBLOCK_IP" && data.ip_address) {
    const ip = String(data.ip_address).trim();
    if (!isValidIp(ip)) {
      return res.status(400).json({ status: "error", message: "Invalid IP address format." });
    }
    const block = db.blocked_ips.find((b) => b.ip_address === ip);
    if (block) {
      block.status = "RELEASED";
      block.expires_at = null;
    }
    appendAudit(actor, "UNBLOCK_IP", `IP ${ip} unblocked by ${actor}.`);
    return res.json({ status: "success", message: "IP unblocked." });
  }

  return res.status(400).json({ status: "error", message: "Unsupported action." });
});

// Automation settings
app.post("/api/automation_settings.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN", "MANAGER"], res)) return;

  const allowed =
    actor.role === "ADMIN"
      ? [
          "live_stream_enabled",
          "soar_auto_block_enabled",
          "auto_assign_enabled",
          "ai_auto_triage_enabled",
          "safe_allowlist_ips",
        ]
      : ["live_stream_enabled"];

  const changed = [];
  for (const [k, rawVal] of Object.entries(req.body || {})) {
    if (!allowed.includes(k)) continue;
    let val;
    if (k === "safe_allowlist_ips") {
      val = String(rawVal || "")
        .split(",")
        .map((s) => s.trim())
        .filter((ip) => isValidIp(ip))
        .join(",");
    } else {
      val = rawVal === true || rawVal === 1 || rawVal === "1" ? "1" : "0";
    }
    db.automation_settings[k] = val;
    changed.push(`${k}=${val}`);
  }

  if (changed.length === 0) {
    return res.status(403).json({ status: "error", message: "No permitted automation settings provided." });
  }

  appendAudit(actor.username, "AUTOMATION_CONFIG", `Updated SIEM automation settings: ${changed.join(", ")}`);
  return res.json({
    status: "success",
    message: "Automation settings updated.",
    settings: getAutomationSettings(),
  });
});

// User governance
const ROLE_ORDER = { ADMIN: 0, MANAGER: 1, SOC_ANALYST: 2, ANALYST: 2 };

app.get("/api/users.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN", "MANAGER"], res)) return;
  const actorRole = actor.role;

  const sorted = [...db.users].sort((a, b) => {
    const ra = ROLE_ORDER[a.role.toUpperCase()] ?? 9;
    const rb = ROLE_ORDER[b.role.toUpperCase()] ?? 9;
    return ra !== rb ? ra - rb : a.id - b.id;
  });

  const visible = [];
  for (const u of sorted) {
    const norm = normalizeRole(u.role);
    if (actorRole !== "ADMIN" && norm !== "SOC_ANALYST") continue;
    visible.push({
      id: u.id,
      username: u.username,
      full_name: u.full_name,
      email: u.email || `${u.username}@corp.local`,
      role: norm,
      status: u.status,
      shift: u.shift || DEFAULT_SHIFT,
      permissions: parseUserPermissions(u.permissions_json, norm),
      last_login: u.last_login,
      created_at: u.created_at,
      open_alert_count: countOpenAlertsForUser(u.username),
      can_manage: actorRole === "ADMIN" || norm === "SOC_ANALYST",
    });
  }

  return res.json({
    status: "success",
    actor_role: actorRole,
    assignable_roles: actorRole === "ADMIN" ? ["SOC_ANALYST", "MANAGER", "ADMIN"] : ["SOC_ANALYST"],
    users: visible,
  });
});

app.post("/api/users.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN", "MANAGER"], res)) return;
  const actorRole = actor.role;

  const data = req.body || {};
  const username = String(data.username ?? "").trim();
  const password = String(data.password ?? "");
  const fullName = String(data.full_name ?? username).trim();
  const email = String(data.email ?? "").trim();
  const shift = String(data.shift ?? DEFAULT_SHIFT).trim() || DEFAULT_SHIFT;
  const role = normalizeRole(data.role ?? "SOC_ANALYST");

  if (!/^[a-zA-Z0-9._-]{2,40}$/.test(username)) {
    return res.status(400).json({
      status: "error",
      message: "Username must be 2–40 characters (letters, numbers, dot, underscore, hyphen).",
    });
  }
  if (password.length < 6) {
    return res.status(400).json({ status: "error", message: "Password must be at least 6 characters long." });
  }
  if (fullName.length < 2) {
    return res.status(400).json({ status: "error", message: "Full name is required." });
  }
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ status: "error", message: "Please enter a valid email address." });
  }
  if (!["ADMIN", "MANAGER", "SOC_ANALYST"].includes(role)) {
    return res.status(400).json({ status: "error", message: "Unsupported role specified." });
  }
  if (actorRole === "MANAGER" && role !== "SOC_ANALYST") {
    return res.status(403).json({
      status: "error",
      message: "Security Managers can only create SOC Analyst accounts.",
    });
  }
  if (db.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
    return res.status(409).json({ status: "error", message: `Username "${username}" already exists.` });
  }

  const finalEmail = email || `${username}@corp.local`;
  const perms = parseUserPermissions(null, role);
  const newUser = {
    id: db.nextUserId++,
    username,
    full_name: fullName,
    email: finalEmail,
    password_hash: await bcrypt.hash(password, 10),
    role,
    status: "ACTIVE",
    shift,
    permissions_json: JSON.stringify(perms),
    last_login: null,
    created_at: sqlDate(),
  };
  db.users.push(newUser);
  appendAudit(actor.username, "USER_CREATE", `${actorRole} ${actor.username} created user "${username}" with role ${role}.`);

  return res.status(201).json({
    status: "success",
    message: `Created ${role} account "${username}".`,
    user: {
      id: newUser.id,
      username,
      full_name: fullName,
      email: finalEmail,
      role,
      status: "ACTIVE",
      shift,
      permissions: perms,
    },
  });
});

app.post("/api/users_action.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN", "MANAGER"], res)) return;
  const actorRole = actor.role;

  const data = req.body || {};
  const action = String(data.action ?? "").trim().toUpperCase();
  const userId = Number.parseInt(data.user_id ?? 0, 10) || 0;

  if (userId <= 0 || !action) {
    return res.status(400).json({ status: "error", message: "Valid user_id and action are required." });
  }

  const target = db.users.find((u) => u.id === userId);
  if (!target) {
    return res.status(404).json({ status: "error", message: "Target user account not found." });
  }

  const targetRole = normalizeRole(target.role);
  if (actorRole === "MANAGER" && targetRole !== "SOC_ANALYST") {
    return res.status(403).json({
      status: "error",
      message: "Security Managers can only manage or remove SOC Analyst accounts.",
    });
  }

  if (action === "SET_STATUS") {
    const nextStatus = String(data.status ?? "").trim().toUpperCase();
    if (!["ACTIVE", "DEACTIVATED"].includes(nextStatus)) {
      return res.status(400).json({ status: "error", message: "Status must be ACTIVE or DEACTIVATED." });
    }
    if (nextStatus === "DEACTIVATED") {
      if (target.id === actor.id) {
        return res.status(400).json({
          status: "error",
          message: "You cannot deactivate your own active session account.",
        });
      }
      if (targetRole === "ADMIN") {
        const activeAdmins = db.users.filter(
          (u) => normalizeRole(u.role) === "ADMIN" && u.status === "ACTIVE"
        ).length;
        if (activeAdmins <= 1) {
          return res.status(400).json({
            status: "error",
            message: "At least one active System Administrator must remain.",
          });
        }
      }
    }
    target.status = nextStatus;
    if (nextStatus === "DEACTIVATED") {
      for (const [sid, s] of sessions.entries()) {
        if (s.userId === target.id) sessions.delete(sid);
      }
    }
    const auditType = nextStatus === "DEACTIVATED" ? "USER_DEACTIVATE" : "USER_REACTIVATE";
    appendAudit(
      actor.username,
      auditType,
      `${actorRole} ${actor.username} set account "${target.username}" (${targetRole}) status to ${nextStatus}.`
    );
    return res.json({
      status: "success",
      message:
        nextStatus === "DEACTIVATED"
          ? `Account "${target.username}" deactivated and active sessions revoked.`
          : `Account "${target.username}" reactivated.`,
    });
  }

  if (action === "UPDATE_PERMISSIONS") {
    const nextShift = String(data.shift ?? "").trim() || target.shift || DEFAULT_SHIFT;
    const incoming = data.permissions && typeof data.permissions === "object" ? data.permissions : {};
    const clean = { ...DEFAULT_ANALYST_PERMS };
    for (const k of Object.keys(clean)) {
      if (k in incoming) clean[k] = Boolean(incoming[k]);
    }
    if (actorRole !== "ADMIN") clean.tune_rules = false;

    target.shift = nextShift;
    target.permissions_json = JSON.stringify(clean);
    appendAudit(
      actor.username,
      "PERMISSION_UPDATE",
      `${actorRole} ${actor.username} updated shift (${nextShift}) and permissions for "${target.username}".`
    );
    return res.json({ status: "success", message: `Saved settings for "${target.username}".` });
  }

  return res.status(400).json({ status: "error", message: "Unsupported user management action." });
});

// Detection rule tuning
app.post("/api/rules_action.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN"], res)) return;

  const data = req.body || {};
  const ruleId = Number.parseInt(data.rule_id ?? 0, 10) || 0;
  if (ruleId <= 0) {
    return res.status(400).json({ status: "error", message: "Valid rule_id is required." });
  }

  const rule = db.detection_rules.find((r) => r.id === ruleId);
  if (!rule) {
    return res.status(404).json({ status: "error", message: "Detection rule not found." });
  }

  const threshold = Math.min(100, Math.max(1, Number.parseInt(data.threshold_count ?? rule.threshold_count, 10) || 1));
  const windowSec = Math.min(86400, Math.max(10, Number.parseInt(data.time_window_sec ?? rule.time_window_sec, 10) || 60));
  const ttlMin = Math.min(10080, Math.max(5, Number.parseInt(data.block_ttl_minutes ?? rule.block_ttl_minutes, 10) || 120));
  const enabled = data.enabled !== undefined ? (data.enabled ? 1 : 0) : rule.enabled;
  const autoBlock = data.auto_block !== undefined ? (data.auto_block ? 1 : 0) : rule.auto_block;

  rule.threshold_count = threshold;
  rule.time_window_sec = windowSec;
  rule.block_ttl_minutes = ttlMin;
  rule.enabled = enabled;
  rule.is_enabled = enabled;
  rule.auto_block = autoBlock;

  appendAudit(
    actor.username,
    "RULE_UPDATE",
    `Tuned rule [${rule.rule_name}]: threshold=${threshold}/${windowSec}s, enabled=${enabled}, auto_block=${autoBlock}, TTL=${ttlMin}m.`
  );
  return res.json({ status: "success", message: `Saved configuration for "${rule.rule_name}".` });
});

// Incident reports
app.post("/api/reports_action.php", (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;

  const data = req.body || {};
  const uid = String(data.alert_uid ?? "").trim();
  const pattern = String(data.pattern ?? "").trim();
  const summary = String(data.summary ?? "").trim();
  const suggest = String(data.rule_suggestion ?? "").trim();

  if (!uid || !summary) {
    return res.status(400).json({ status: "error", message: "Alert ID and incident summary are required." });
  }

  db.incident_reports.push({
    id: db.nextReportId++,
    alert_uid: uid,
    pattern,
    summary,
    rule_suggestion: suggest,
    filed_by: actor.username,
    created_at: sqlDate(),
  });
  appendAudit(
    actor.username,
    "REPORT_FILE",
    `Incident report filed for ${uid}${pattern ? ` (${pattern})` : ""} by ${actor.username}.`
  );
  return res.json({ status: "success", message: "Incident report saved to database." });
});

// Log ingestion
app.post("/api/ingest.php", async (req, res) => {
  let authorized = false;
  const active = getActiveSessionUser(req);
  if (active) {
    authorized = true;
  } else {
    const apiKey = String(req.headers["x-api-key"] || "");
    if (apiKey) {
      const src = db.data_sources.find((s) => s.api_key === apiKey && s.status === "ACTIVE");
      if (src) {
        src.last_seen = sqlDate();
        authorized = true;
      }
    }
  }

  if (!authorized) {
    return res.status(401).json({ status: "error", message: "Valid X-API-Key or operator session required." });
  }

  const payload = req.body;
  if (!payload || (Array.isArray(payload) && payload.length === 0) || (!Array.isArray(payload) && Object.keys(payload).length === 0)) {
    return res.status(400).json({ status: "error", message: "Invalid JSON payload." });
  }

  const entries = Array.isArray(payload) ? payload : [payload];
  const result = await ingestLogs(entries);
  return res.json(result);
});

// Attack simulator
app.all("/api/simulate_attack.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;

  const bruteBurst = [];
  for (let i = 0; i < 5; i++) {
    const usr = i % 2 === 0 ? "root" : "admin";
    bruteBurst.push({
      host: "linux-gateway-02",
      source_ip: "45.33.32.156",
      username: usr,
      event_dataset: "system.auth",
      log_level: "ERROR",
      message: `Failed password for invalid user ${usr} from 45.33.32.156 port ${49210 + i} ssh2`,
    });
  }

  const scenarios = {
    brute_force: bruteBurst,
    sqli: [
      {
        host: "prod-db-01",
        source_ip: "185.220.101.45",
        username: "www-data",
        event_dataset: "nginx.access",
        log_level: "CRITICAL",
        message: "GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1",
      },
    ],
    powershell: [
      {
        host: "win-finance-04",
        source_ip: "91.240.118.172",
        username: "corp\\ahmed.ali",
        event_dataset: "windows.powershell",
        log_level: "CRITICAL",
        message: "Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=",
      },
    ],
    sudo: [
      {
        host: "app-server-01",
        source_ip: "10.0.14.22",
        username: "deploy",
        event_dataset: "system.sudo",
        log_level: "ALERT",
        message: "pam_unix(sudo:session): session opened for user root; COMMAND=/bin/bash",
      },
    ],
    c2: [
      {
        host: "web-edge-01",
        source_ip: "198.51.100.89",
        username: "SYSTEM",
        event_dataset: "network.firewall",
        log_level: "CRITICAL",
        message: "Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe",
      },
    ],
  };

  const keys = Object.keys(scenarios);
  const reqScenario = String(req.query.scenario || "").trim().toLowerCase();
  const chosenKey = reqScenario in scenarios ? reqScenario : keys[Math.floor(Math.random() * keys.length)];
  const result = await ingestLogs(scenarios[chosenKey]);
  return res.json(result);
});

// Gemini AI endpoints
app.post("/api/ai/query.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  const question = String(req.body?.question ?? "").trim();
  if (!question) {
    return res.status(400).json({ status: "error", message: "Please enter a natural-language question." });
  }
  try {
    const schema = {
      type: "object",
      properties: {
        kql_query: { type: "string" },
        explanation: { type: "string" },
      },
      required: ["kql_query", "explanation"],
    };
    const result = await runGeminiJson(
      "Translate the user request into an OBSIDIAN SIEM filter query string. Supported prefixes: severity: (CRITICAL/HIGH/MEDIUM/LOW), level: (INFO/ERROR/CRITICAL), status: (OPEN/INVESTIGATING/CONFIRMED/FALSE_POSITIVE), ip:, host:, user:, tactic: (e.g. TA0006), dataset:, type: (ai/manual).",
      question,
      schema
    );
    return res.json({ status: "success", ...result });
  } catch (err) {
    const code = err?.statusCode >= 400 && err?.statusCode < 600 ? err.statusCode : 500;
    return res.status(code).json({ status: "error", message: err?.message || "Gemini query failed." });
  }
});

app.post("/api/ai/triage.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  const uid = String(req.body?.alert_uid ?? "").trim();
  if (!uid) {
    return res.status(400).json({ status: "error", message: "alert_uid is required." });
  }
  try {
    const result = await triageAlertWithGemini(uid, actor.username);
    return res.json({ status: "success", ...result });
  } catch (err) {
    const code = err?.statusCode >= 400 && err?.statusCode < 600 ? err.statusCode : 500;
    return res.status(code).json({ status: "error", message: err?.message || "Gemini triage failed." });
  }
});

app.post("/api/ai/report.php", async (req, res) => {
  const actor = requireActiveSession(req, res);
  if (!actor) return;
  if (!requireRole(actor, ["ADMIN", "MANAGER"], res)) return;

  const template = String(req.body?.template ?? "executive").trim();
  const period = String(req.body?.period ?? "last-7d").trim();

  try {
    expireStaleBlocks();
    const metrics = {
      open_alerts: db.alerts.filter((a) => a.status === "OPEN").length,
      investigating_alerts: db.alerts.filter((a) => a.status === "INVESTIGATING").length,
      confirmed_threats: db.alerts.filter((a) => a.status === "CONFIRMED").length,
      false_positives: db.alerts.filter((a) => a.status === "FALSE_POSITIVE").length,
      total_logs: db.security_logs.length,
      active_blocked_ips: db.blocked_ips.filter((b) => b.status === "ACTIVE").length,
      top_alerts: [...db.alerts]
        .sort((a, b) => b.id - a.id)
        .slice(0, 10)
        .map(({ alert_uid, title, severity, status, source_ip, host, assigned_to, mitre_tactic, event_count }) => ({
          alert_uid,
          title,
          severity,
          status,
          source_ip,
          host,
          assigned_to,
          mitre_tactic,
          event_count,
        })),
      active_analysts: db.users
        .filter((u) => u.status === "ACTIVE" && ["SOC_ANALYST", "ANALYST"].includes(u.role.toUpperCase()))
        .map(({ username, full_name, shift }) => ({ username, full_name, shift })),
    };

    const schema = {
      type: "object",
      properties: {
        headline: { type: "string" },
        risk_posture: { type: "string" },
        strategic_assessment: { type: "string" },
        key_recommendations: { type: "array", items: { type: "string" } },
      },
      required: ["headline", "risk_posture", "strategic_assessment", "key_recommendations"],
    };

    const report = await runGeminiJson(
      "You are generating an executive cybersecurity report for OBSIDIAN SIEM management. Rely strictly on the metrics JSON provided and avoid fabricated statistics.",
      JSON.stringify({ template, period, metrics }),
      schema
    );

    appendAudit(actor.username, "AI_REPORT_GENERATE", `Generated AI ${template} report brief (${period}) by ${actor.username}.`);
    return res.json({ status: "success", report, metrics });
  } catch (err) {
    const code = err?.statusCode >= 400 && err?.statusCode < 600 ? err.statusCode : 500;
    return res.status(code).json({ status: "error", message: err?.message || "Gemini report failed." });
  }
});

// Unknown API routes
app.all("/api/*", (_req, res) => {
  res.status(404).json({ status: "error", message: "API endpoint not found." });
});

// Static assets & allowed HTML pages (never expose server source, configs, or SQL files)
const ALLOWED_HTML = new Set([
  "index.html",
  "login.html",
  "alerts.html",
  "logs.html",
  "blocked-ips.html",
  "profile.html",
  "guide.html",
  "manager-dashboard.html",
  "soc-dashboard.html",
]);

app.use("/CSS", express.static(path.join(__dirname, "CSS"), { dotfiles: "ignore" }));
app.use("/JS", express.static(path.join(__dirname, "JS"), { dotfiles: "ignore" }));

app.get("/", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/:page", (req, res) => {
  const page = req.params.page;
  if (ALLOWED_HTML.has(page)) {
    res.setHeader("Cache-Control", "no-store");
    return res.sendFile(path.join(__dirname, page));
  }
  return res.status(404).send("Not found");
});

app.use((err, _req, res, _next) => {
  console.error("OBSIDIAN SIEM server error:", err);
  res.status(500).json({ status: "error", message: "Internal server error." });
});

app.listen(PORT, HOST, () => {
  console.log(`OBSIDIAN SIEM server listening on http://${HOST}:${PORT}`);
});
