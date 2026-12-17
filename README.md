# OBSIDIAN SIEM

A full-stack **Security Information and Event Management (SIEM)** platform built with **HTML, CSS, Vanilla JavaScript, PHP 8 (PDO), MySQL/MariaDB**, an automated **sliding-window correlation and SOAR containment engine**, and **server-side Gemini AI** integration.

OBSIDIAN SIEM provides role-governed security operations workspaces for **System Administrators**, **SOC Managers**, and **SOC Analysts**, backed by persistent relational storage and an immutable database audit trail.

---

## Key Capabilities

- **Role-Restricted User Governance (RBAC):**
  - Public self-registration is disabled (`POST api/register.php` returns HTTP `403`).
  - **Administrators** can create, configure, deactivate, and reactivate `ADMIN`, `MANAGER`, and `SOC_ANALYST` accounts.
  - **SOC Managers** are strictly restricted to creating, managing, and deactivating `SOC_ANALYST` accounts only (enforced in both UI and PHP APIs).
  - Account removal uses soft deactivation (`status = 'DEACTIVATED'`), immediately revoking active sessions while preserving `audit_trail` and incident history.
- **Automated Correlation & Guarded SOAR Pipeline:**
  - **Sliding-Window Correlation:** Counts matching events from the same source IP within `time_window_sec` against `threshold_count` before firing an alert (e.g., 5 failed SSH attempts in 60s).
  - **Cooldown Deduplication:** Consolidates repeat triggers into the active incident (`event_count`, `last_seen`) during `cooldown_sec`.
  - **Workload-Balanced Auto-Assignment:** Automatically assigns new `HIGH` and `CRITICAL` alerts to the active `SOC_ANALYST` with the lowest open-alert count.
  - **Guarded Auto-Blocking with TTL:** Automatically blocks high-confidence attacker IPs (`blocked_ips`) with automatic expiration (`expires_at`), while protecting trusted IPs in `safe_allowlist_ips`.
- **Server-Side Gemini AI Integration:**
  - **AI Incident Triage (`api/ai/triage.php`):** Generates structured root-cause analysis, MITRE ATT&CK mapping, false-positive risk, and containment playbooks saved to `alerts.ai_playbook_json`.
  - **Natural-Language Query Translation (`api/ai/query.php`):** Translates plain-English questions into OBSIDIAN filter tokens (e.g., `severity:CRITICAL host:prod-db-01`).
  - **Executive AI Briefings (`api/ai/report.php`):** Synthesizes management posture summaries strictly from live MySQL telemetry metrics.
- **Immutable Audit Trail:** MySQL triggers (`prevent_audit_update`, `prevent_audit_delete`) enforce append-only integrity on `audit_trail`.

---

## Default Accounts

Sign in through [`login.html`](login.html) using the seeded accounts (all use password **`123`** by default):

| Role | Username | Password | Default Landing Page | Permissions Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `123` | [`index.html`](index.html) | Full platform governance, user CRUD (all roles), rule & SOAR tuning |
| **Manager** | `manager` | `123` | [`manager-dashboard.html`](manager-dashboard.html) | Incident delegation, AI/live executive reports, `SOC_ANALYST` provisioning |
| **SOC Analyst** | `soc` | `123` | [`soc-dashboard.html`](soc-dashboard.html) | Log discovery, AI triage, incident containment, escalation & reporting |

---

## Workspaces by Role

### 1. Admin Console (`index.html`)
- **Operations Overview:** Real-time KPIs (open alerts, total logs, blocked IPs, active rules), alert queue, live audit feed, rule toggles, and SOAR block table.
- **User Accounts:** Provision new users with custom username, password, shift, and role (`ADMIN` / `MANAGER` / `SOC_ANALYST`), search operators, and deactivate/reactivate accounts.
- **Automation & Rules:** Toggle live stream, SOAR auto-blocking, auto-assignment, AI auto-triage, edit protected `safe_allowlist_ips`, and tune per-rule correlation thresholds, windows, and block TTLs.

### 2. Manager Console (`manager-dashboard.html`)
- **Executive KPIs & Threat Breakdown:** Monitors open alerts, active investigations, confirmed true positives, false positives, and active analyst availability.
- **Triage & Delegate Alerts:** Inspect alert telemetry/AI playbooks and assign incidents with priority levels and notes to active SOC Analysts.
- **Manage SOC Analysts:** Create new `SOC_ANALYST` accounts, assign shifts, update analyst permissions, and deactivate/reactivate analysts.
- **Generate Reports:** Compile live database telemetry summaries or generate **Gemini AI Executive Briefings**.

### 3. SOC Analyst Workspace (`soc-dashboard.html`)
- **Overview & Alert Triage:** Review assigned incidents, classify alerts (`CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), and trigger one-click Gemini AI playbooks.
- **Discover Log Explorer:** Search normalized telemetry with filter chips or natural-language **AI Filter**, customize fields/columns, filter by time presets, and import JSON/log files directly into `api/ingest.php`.
- **Investigate & Respond:** Pivot across correlated hosts/IPs, enforce timed firewall IP blocks, trigger IR escalations (`ESCALATE_ALERT`), and complete SOP checklists.
- **Incident Reports:** File post-incident reports and detection rule suggestions persisted to `incident_reports`.

### Shared Security Views
- [`logs.html`](logs.html) — Security & authentication telemetry explorer
- [`alerts.html`](alerts.html) — Standalone incident & alert triage view
- [`blocked-ips.html`](blocked-ips.html) — Active perimeter blocks, TTL expiry, and manual block/release controls
- [`profile.html`](profile.html) — Operator session profile and password update (`api/change_password.php`)
- [`guide.html`](guide.html) — Built-in SIEM operations and field reference manual

---

## Project Structure

```text
obsidian-siem/
├── api/
│   ├── ai/
│   │   ├── query.php               # Natural-language to SIEM filter translation (Gemini)
│   │   ├── report.php              # Executive AI posture briefing generator (Gemini)
│   │   └── triage.php              # Structured incident triage & playbook generator (Gemini)
│   ├── _helpers.php                # Session/DB guard, RBAC, correlation/SOAR engine, Gemini client
│   ├── alert_action.php            # Triage, assign, IR escalate, manual block/unblock IP
│   ├── automation_settings.php     # Admin/Manager automation toggles & SOAR allowlist
│   ├── change_password.php         # Authenticated password update
│   ├── dashboard_data.php          # Aggregated KPIs, alerts, logs, rules, blocks, analysts, reports
│   ├── ingest.php                  # Log ingestion API (Session or X-API-Key auth)
│   ├── login.php                   # Password verification, role normalization & session creation
│   ├── logout.php                  # Session termination & audit logging
│   ├── profile.php                 # Active operator profile endpoint
│   ├── register.php                # Disabled (returns HTTP 403 per RBAC policy)
│   ├── reports_action.php          # Saves analyst post-incident reports to MySQL
│   ├── rules_action.php            # Admin detection rule threshold/window/TTL tuning
│   ├── simulate_attack.php         # Attack burst & correlation simulator (?scenario=brute_force|sqli|powershell|sudo|c2)
│   ├── users.php                   # Admin/Manager user listing and provisioning
│   └── users_action.php            # Account activation/deactivation, shift & permission updates
├── config/
│   └── db.php                      # PDO MySQL connection & .env loader
├── CSS/
│   └── style.css                   # OBSIDIAN dark glass UI design system
├── JS/
│   └── main.js                     # Shared auth guard, RBAC UI, live polling, KQL/AI search & inspector
├── .env                            # Local environment variables (not committed; holds GEMINI_API_KEY)
├── .htaccess                       # Cache-control headers for HTML/CSS/JS
├── obsidian_siem.sql               # Complete MariaDB / MySQL 8+ schema & seed data
├── index.html                      # Admin Console
├── login.html                      # Sign-in page
├── manager-dashboard.html          # SOC Manager Console
├── soc-dashboard.html              # SOC Analyst Workspace
├── alerts.html                     # Security Alerts page
├── logs.html                       # Authentication & Security Logs page
├── blocked-ips.html                # Blocked IPs page
├── profile.html                    # Operator Profile page
├── guide.html                      # SIEM Operations Guide
└── README.md                       # Project documentation