# OBSIDIAN SIEM

A frontend **Security Information and Event Management (SIEM)** console prototype built with HTML, CSS, and vanilla JavaScript. OBSIDIAN SIEM provides role-based workspaces for **System Administrators**, **Security Operations Managers**, and **SOC Analysts**, backed by browser `sessionStorage` and `localStorage` for demo state persistence.

> **Note:** This project is a client-side prototype using illustrative telemetry and browser storage (`localStorage` / `sessionStorage`). It does not connect to a live backend or real network infrastructure.

---

## Demo Accounts

Sign in through [`login.html`](login.html) using any of the built-in accounts:

| Role | Username | Password | Default Landing Page | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `123` | [`index.html`](index.html) | Root admin; cannot be deactivated |
| **Manager** | `manager` | `123` | [`manager-dashboard.html`](manager-dashboard.html) | Operations Manager console |
| **SOC Analyst** | `soc` | `123` | [`soc-dashboard.html`](soc-dashboard.html) | Primary SOC Analyst workspace |
| **SOC Analyst** | `saliem` | `123` | [`soc-dashboard.html`](soc-dashboard.html) | Active analyst account |
| **SOC Analyst** | `analyst_03` | `123` | [`soc-dashboard.html`](soc-dashboard.html) | Active analyst account |
| **SOC Analyst** | `analyst_02` | `123` | — | Starts `Inactive` (blocked until activated by Admin) |

Accounts with an unrecognized or unassigned role are routed to [`no-access.html`](no-access.html).

---

## Features by Role

### 1. Admin Console (`index.html`)
- **System Health:** Monitors engine status, simulated events/sec (EPS), storage usage, index queue, connector health, and ingestion pipeline bars.
- **Users & Roles:** View all accounts, provision new users (persisted in `localStorage` under `siem_users`), and activate/deactivate accounts to immediately allow or block sign-in.
- **Detection Rules:** Manage 12 default MITRE ATT&CK-mapped correlation rules (`siem_detection_rules`), toggle rules on/off, add new rules, and trigger simulated rule recompilation.
- **Data Sources:** Inspect configured log ingestion connectors (Windows DC, FortiGate, AWS WAF, CrowdStrike EDR, AWS CloudTrail, Proofpoint, Cisco AnyConnect VPN).
- **Audit Trail:** Tamper-evident activity log (`siem_audit_trail`) capturing logins, failed logins, user provisioning, rule changes, assignments, and report actions with actor filtering and search.

### 2. Manager Console (`manager-dashboard.html`)
- **Executive Overview:** High-level KPIs, event throughput, and SLA metrics.
- **Investigate & Assign:** Expandable incident detail drawers and a modal to assign alerts to SOC analysts with priority levels and notes.
- **Generate Reports:** Pre-built report templates (Executive Posture Brief, SOC SLA & MTTD/MTTR, ISO 27001 & SOC 2 Access Audit, Threat Landscape & MITRE ATT&CK) with preview and export actions.
- **Audit Access & Manage Roles:** Audit review and RBAC permission toggles logged to the shared audit trail.

### 3. SOC Analyst Workspace (`soc-dashboard.html`)
- **Dashboard & Security Alerts:** Monitor open incidents, mark alerts as **True Positive** or **False Positive**, and resolve alerts.
- **Investigate:** Interactive Discover-style log explorer featuring query search, time-range presets (`15m`, `1h`, `24h`, `7d`), drag-to-brush chart time selection, field summary modal, customizable table columns, and a local log file selector.
- **Respond:** Tactical containment actions (isolate endpoint, block attacker IP, escalate to IR, and interactive SOP checklist).
- **Report & Improve:** File post-incident summaries with attack pattern tags and rule improvement suggestions.

For a walkthrough of Admin Console views and terminology, see [docs/ADMIN_GUIDE.md](docs/ADMIN_GUIDE.md).

---

## Project Structure

```text
SIEM V1/
├── .vscode/
│   └── settings.json           # Live Server configuration (port 5501)
├── css/
│   └── styles.css              # OBSIDIAN monochrome glass UI design system
├── docs/
│   └── ADMIN_GUIDE.md          # Detailed Administrator Console manual
├── js/
│   └── main.js                 # Shared auth, RBAC guards, audit log, search/filter & modal helpers
├── pages/                      # Standalone secondary admin views
│   ├── alerts.html             # Standalone Security Alerts table
│   ├── blocked-ips.html        # Standalone Blocked IPs manager
│   ├── logs.html               # Standalone Authentication Logs table
│   └── register.html           # Legacy provisioning page (redirects to login.html)
├── index.html                  # Admin Console (default entry)
├── login.html                  # Sign-in page
├── manager-dashboard.html      # Manager Console
├── no-access.html              # Pending/unassigned role page
├── soc-dashboard.html          # SOC Analyst Workspace
└── README.md                   # Project overview and usage guide
```

---

## Getting Started

Because all routing and storage run directly in the browser, no build step or package installation is required:

1. **VS Code Live Server (Recommended):**
   - Open the project folder in VS Code.
   - Right-click [`login.html`](login.html) (or [`index.html`](index.html), which redirects unauthenticated users to `login.html`) and select **Open with Live Server**.
   - Live Server is preconfigured in [`.vscode/settings.json`](.vscode/settings.json) to use port `5501`.
2. **Any Static HTTP Server:**
   ```bash
   python -m http.server 5501
   ```
   Then open `http://localhost:5501/login.html` in your browser.
