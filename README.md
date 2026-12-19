# OBSIDIAN SIEM

A full-stack **Security Information and Event Management (SIEM)** platform built with **HTML, CSS, Vanilla JavaScript, PHP 8 (PDO), MySQL/MariaDB**, an automated **sliding-window correlation and SOAR containment engine**, and **server-side Gemini AI** integration.

OBSIDIAN SIEM provides role-governed security operations workspaces for **System Administrators**, **SOC Managers**, and **SOC Analysts**, backed by persistent relational storage and an immutable database audit trail.

---

## Design Patterns (Phase II SDD)

| Pattern | Implementation | Problem Addressed |
| :--- | :--- | :--- |
| **Singleton / Shared Connection** | `config/db.php` (`DatabaseConnection::getConnection()`) | Prevents redundant MySQL connections by reusing a single PDO instance with `ERRMODE_EXCEPTION` across all API endpoints. |
| **Layered / MVC Architecture** | `*.html`, `css/`, `js/` (View) → `api/*.php`, `classes/AuthController.php`, `classes/AlertManager.php`, `classes/LogIngestionEngine.php` (Controller/Service) → MySQL `obsidian_siem` via `DatabaseConnection` (Model/Data) | Separates UI rendering from business logic and persistence, enabling independent API testing via `curl`. |
| **Strategy / Rule-Driven Evaluation** | `classes/strategies/` (`RuleStrategy.php`, `KeywordMatchStrategy.php`, `SlidingWindowStrategy.php`, `StrategyRegistry.php`) | Dynamically evaluates incoming log payloads against configurable rules (`pattern_keyword`, `threshold_count`, `time_window_sec`, `severity`, `mitre_tactic`) in `detection_rules`. |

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

## Project Structure

```text
obsidian-siem/
├── api/
│   ├── ai/
│   │   ├── query.php               # Natural-language to SIEM filter translation (Gemini)
│   │   ├── report.php              # Executive AI posture briefing generator (Gemini)
│   │   └── triage.php              # Structured incident triage & playbook generator (Gemini)
│   ├── _helpers.php                # Session/DB guard, Origin CSRF check, RBAC, Gemini client
│   ├── alert_action.php            # Thin controller -> AlertManager (frontend + SDD UT-04 payloads)
│   ├── automation_settings.php     # Admin/Manager automation toggles & SOAR allowlist
│   ├── change_password.php         # Authenticated password update
│   ├── dashboard_data.php          # Thin controller -> AlertManager::getDashboardStats()
│   ├── ingest.php                  # Thin controller -> LogIngestionEngine (POST, Session or X-API-Key)
│   ├── login.php                   # Thin controller -> AuthController::login()
│   ├── logout.php                  # Thin controller -> AuthController::logout()
│   ├── profile.php                 # Active operator profile endpoint
│   ├── register.php                # Disabled public self-registration (HTTP 403)
│   ├── reports_action.php          # Saves analyst post-incident reports to MySQL
│   ├── rules_action.php            # Admin detection rule threshold/window/TTL tuning
│   ├── simulate_attack.php         # Attack burst & correlation simulator (?scenario=brute_force|sqli|powershell|sudo|c2)
│   ├── users.php                   # Admin/Manager user listing and provisioning
│   └── users_action.php            # Account activation/deactivation, shift & permission updates
├── classes/
│   ├── strategies/
│   │   ├── RuleStrategy.php        # Strategy interface
│   │   ├── KeywordMatchStrategy.php# Single-event keyword match strategy
│   │   ├── SlidingWindowStrategy.php# Sliding-window burst correlation strategy
│   │   └── StrategyRegistry.php    # Maps detection_rules rows to active strategies
│   ├── AlertManager.php            # SDD Figure 5 AlertManager (with 404 alert checks)
│   ├── AuthController.php          # SDD Figure 5 AuthController
│   └── LogIngestionEngine.php      # SDD Figure 5 LogIngestionEngine (constant-time API key check)
├── config/
│   └── db.php                      # Singleton DatabaseConnection + .env loader
├── css/
│   └── style.css                   # OBSIDIAN dark glass UI design system
├── js/
│   └── main.js                     # Shared auth guard, RBAC UI, live polling, KQL/AI search & inspector
├── database/
│   └── obsidian_siem.sql           # Complete MariaDB / MySQL 8+ schema, triggers & seed data
├── docs/
│   └── ADMIN_GUIDE.md              # Administrator guide
├── tests/
│   └── smoke_test.sh               # Automated UT-01..UT-04, RBAC, correlation & dedup tests
├── .env.example                    # Placeholder config (copy to .env locally; never commit .env)
├── .gitignore                      # Excludes .env, logs, and editor/OS artifacts
├── .htaccess                       # Blocks internal folders/dotfiles & sets cache/security headers
├── index.html                      # Admin Console
├── login.html                      # Sign-in page
├── manager-dashboard.html          # SOC Manager Console
├── soc-dashboard.html              # SOC Analyst Workspace
├── alerts.html                     # Security Alerts page
├── logs.html                       # Authentication & Security Logs page
├── blocked-ips.html                # Blocked IPs page
├── profile.html                    # Operator Profile page
├── guide.html                      # Interactive SIEM Operations Guide
└── README.md                       # Project documentation
```

---

## Setup & Testing (XAMPP / LAMP)

1. Import `database/obsidian_siem.sql` into MySQL / MariaDB (creates the `obsidian_siem` database, tables, triggers, and seed data).
2. Copy `.env.example` to `.env` and fill in your database credentials and optional `GEMINI_API_KEY` / `SIEM_INGEST_API_KEY`.
3. Place this folder under `htdocs/obsidian-siem` (or your Apache web root) and open `http://localhost/obsidian-siem/login.html`.
4. Run the automated smoke test suite:
   ```bash
   BASE_URL="http://localhost/obsidian-siem" bash tests/smoke_test.sh
   ```