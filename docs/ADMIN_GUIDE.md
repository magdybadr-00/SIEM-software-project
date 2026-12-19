# OBSIDIAN SIEM — System Administrator Complete Manual

Welcome to the **OBSIDIAN SIEM Admin Console Guide**. This document explains every single icon, metric, button, and view in the Admin Console in plain, simple English.

---

## Quick Navigation
1. [◫ System Health](#1--system-health)
2. [◎ Users & Roles](#2--users--roles)
3. [⌁ Detection Rules](#3--detection-rules)
4. [◷ Data Sources (Connectors)](#4--data-sources-connectors)
5. [⚙ System Config](#5--system-config)
6. [▤ Audit Trail](#6--audit-trail)
7. [Role Comparison: Admin vs Manager vs SOC](#7-role-comparison-matrix)

---

## 1. ◫ System Health
> **In Simple Words:** Think of this as the **dashboard of an airplane**. It tells you if the SIEM engine is running properly, how much hard drive space you have left, and whether any logs have stopped arriving.

### Key Metrics Explained:
- **SIEM Engine (Online):** The central brain server that collects and correlates logs. If this goes offline, the company is blind to attacks.
- **Events / sec (EPS - 4,280 EPS):** The speed of incoming traffic. 4,280 events every single second equals about 370 million logs processed per day. A sudden spike can indicate an active DDoS attack or malware outbreak.
- **Storage Used (78% &mdash; 3.9 TB / 5 TB):** SIEMs store massive amounts of log data for forensic investigations and compliance audits. This tells you when to add more hard drives.
- **Index Queue (0):** Shows if incoming logs are being indexed immediately into the database. A queue of 0 means there is zero delay.
- **Connectors (6 / 7):** How many external log sources are actively feeding the SIEM. If a firewall or VPN disconnects, you see a warning immediately.
- **Ingestion Pipeline Bars:** Visual real-time graph showing who sends the most logs:
  - Windows Domain Controller (1,840 EPS &mdash; user logins)
  - FortiGate Firewall (1,020 EPS &mdash; blocked network connections)
  - AWS WAF (680 EPS &mdash; website attack blocks)
  - CrowdStrike EDR (480 EPS &mdash; employee laptops)

---

## 2. ◎ Users & Roles
> **In Simple Words:** This is **Identity & Access Management (IAM)**. In a real company, not everyone should have the keys to everything. The Admin sets up accounts and decides who is an Admin, a Manager, or a SOC Analyst.

### What the Admin Does Here:
- **Root Admin (`admin` / `123`):** Has complete platform authority over system settings, disk storage, detection rules, and connectors.
- **Manager (`manager` / `123`):** Generates reports for senior leadership, audits who logged in, and assigns incidents to SOC analysts.
- **SOC Analyst (`soc` / `123`):** Frontline investigator who reviews alerts, marks True/False positives, and contains threats (e.g. blocking malicious IPs).
- **➕ New User Button:** Opens a form where the Admin can enter username, full name, email, and choose their role to onboard new team members.
- **Deactivate Button:** Instantly revokes an employee's access if they leave the company or if an account is compromised.
- **Search & Filter:** Search any employee by name or filter by role.

---

## 3. ⌁ Detection Rules
> **In Simple Words:** These are the **automated burglar alarms and tripwires**. Out of millions of logs, detection rules find hacker behaviors and sound the alarm.

### Key Features Explained:
- **MITRE ATT&CK Codes:** The global industry dictionary for cyber attacks:
  - `T1110.001` = Password Brute Force (guessing passwords)
  - `T1078` = Impossible Travel / Compromised Credentials
  - `T1486` = Ransomware File Encryption
  - `T1041` = Data Exfiltration (stealing company files)
- **Thresholds (Sensitivity):** Decides when the alarm triggers (e.g. *"Trigger alert if 5 failed logins occur in 5 minutes"*). Tuning thresholds prevents normal user typos from waking up the team at 3:00 AM.
- **Toggle Switches (On/Off):** Allows the Admin to quickly disable a noisy rule while fixing it without needing to restart the server.
- **Tune Button:** Adjusts the threshold numbers.
- **Recompile Rules Button:** Re-evaluates and compiles all active detection rules into the memory engine within 60 seconds.

---

## 4. ◷ Data Sources (Connectors)
> **In Simple Words:** These are the **eyes and ears** of the SIEM. A SIEM cannot see anything without collecting logs from your company's network and servers.

### The Connectors in SafeCyber:
1. **Windows DC Logs (WinRM):** Collects Windows Event logs every time an employee signs in or changes passwords.
2. **FortiGate Firewall (Syslog UDP 514):** Reports every blocked external port scan and malicious connection.
3. **AWS WAF (HTTPS REST):** Protects web apps from SQL injections and cross-site scripting attacks.
4. **CrowdStrike EDR (Streaming API):** Monitors employee laptops for viruses, malware, and encoded PowerShell attacks.
5. **AWS CloudTrail (S3 Poll):** Records any administrative changes inside company cloud accounts.
6. **Proofpoint Email:** Filters phishing emails and malicious email attachments.
7. **Cisco AnyConnect VPN:** Tracks remote workers logging in from home.
- **➕ Add Connector:** Adds a new server or firewall into the SIEM pipeline.
- **Reconnect Button:** Triggers an automated handshake retry if a connection degrades.

---

## 5. ⚙ System Config
> **In Simple Words:** The **master settings panel** of the SIEM platform.

### What is Configured Here:
- **Retention & Storage:**
  - *Hot Storage (30 days):* Super-fast NVMe storage for recent logs that analysts query every day.
  - *Cold Storage (365 days):* Compressed archive storage kept on cheap drives for compliance and legal investigations.
- **Alert Thresholds & Dedup Window:**
  - *Max alerts per hour (500):* Prevents alert storms from crashing the browser.
  - *Dedup window (5 min):* Groups duplicate alerts into a single incident to prevent alert fatigue.
- **Notification Channels:**
  - Email relay (SMTP)
  - Slack Channel (`#soc-alerts`)
  - SOAR Webhook for automated firewall blocking.
- **Session & Auth Policy:**
  - Session timeout after 60 minutes of inactivity.
  - Lock account after 5 failed login attempts.
  - Enforce Multi-Factor Authentication (MFA).

---

## 6. ▤ Audit Trail
> **In Simple Words:** The **tamper-evident black box flight recorder** of the SIEM.

### Why is this Critical?
If a malicious insider or hacker manages to get into the SIEM, they cannot hide their tracks.
- Records **Timestamp (UTC)**, **Actor**, **Role**, **Action performed**, **Target resource**, and **Result (Success / Failed)**.
- Examples recorded:
  - `admin` logged in
  - `admin` disabled rule "DNS tunnelling"
  - `soc` marked alert ALT-501 as True Positive
  - `manager` generated weekly security report
- **Export CSV Button:** Generates an official compliance spreadsheet for external auditors (PCI-DSS, SOC 2, ISO 27001).

---

## 7. Role Comparison Matrix

| Responsibility | Admin (`admin` / `123`) | Manager (`manager` / `123`) | SOC Analyst (`soc` / `123`) |
| :--- | :--- | :--- | :--- |
| **System & Engine Health** | Full Control & Tuning | View Only | None |
| **Data Connectors** | Add & Configure | View Only | None |
| **Detection Correlation Rules** | Create, Tune & Compile | View Performance | Suggest Improvements |
| **Alert Triage & Investigation** | None | Assign to Analysts | Daily Hands-on Investigation |
| **True / False Positive Marking** | None | Reviews Accuracy | Classifies via TP / FP Icons |
| **Containment (Block IP / Isolate)** | Emergency Backup | Authorizes Actions | Executes Containment |
| **Reports for Senior Management** | None | Generates & Exports (PDF/CSV) | Contributes Evidence |
| **User Account Provisioning** | Creates & Deactivates Accounts | Manages RBAC Permissions | None |

---

## 8. ⚡ Threat Respond & SOAR Containment Workflow
> **In Simple Words:** The SOC Analyst's **emergency kill-switch and tactical response cockpit**.

### Why is this Critical?
Detecting an intrusion is only half the battle. When ransomware or lateral movement is discovered at 2:00 AM, the analyst cannot wait hours for morning meetings—they must **stop active bleeding within seconds**.

### The 3 Core Stages:
1. **Immediate Containment:**
   - **Isolate Endpoint (`ENG-LAP-042`):** Cuts all inbound/outbound corporate network access (Wi-Fi, Ethernet, VPN) while keeping a secure encrypted command socket to the SIEM/EDR. Ransomware cannot reach network shares or active directory domain controllers.
   - **Block Attacker IP (`192.168.1.105`):** Immediately pushes the attacker's IP to edge firewalls to terminate command-and-control (C2) communications.
   - **Response Checklist:** Step-by-step Standard Operating Procedures (SOP): identify blast radius, isolate host, block IP, capture volatile RAM dump for digital forensics.
2. **Escalate to IR Team:**
   - **Tier 1 to Tier 2/3 Hand-off:** For severe incidents (domain admin compromise, zero-day exploits), the frontline SOC analyst escalates to specialized Incident Response teams.
   - **One-Click Escalation (`ALT-501`):** Bundles event telemetry, timeline, host tags, and analyst notes into an IR ticket.
3. **Recovery & Post-Incident:**
   - Verifies malware eradication (persistence removal: registry run keys, scheduled tasks).
   - Enforces password resets & invalidates active Kerberos/OAuth tokens.
   - Re-enables network connectivity after clean verification and maintains a 24-hour active watch.

### Frontend Prototype vs. Enterprise Production (SOAR):
- **In this Frontend Prototype:** The actions execute directly in the browser via JavaScript. Clicking **"Isolate ENG-LAP-042"** or **"Block 192.168.1.105"** updates the button state (`✓ Done`), triggers an onscreen toast notification, and persists the analyst's checklist state.
- **In Enterprise Production:** These buttons hook into a **SOAR (Security Orchestration, Automation, and Response)** platform. They make authenticated REST API calls directly to:
  - **EDRs (CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint)** to drop network packets at the OS kernel level.
  - **Next-Gen Firewalls (Palo Alto, Fortinet, Cisco, AWS WAF)** to inject border blacklist rules.
  - **ITSM & Paging Systems (ServiceNow, Jira Service Desk, PagerDuty)** to page on-call engineers.

---

### How to Open the Interactive Standalone Guide:
The interactive guide is available as a 100% standalone, independent HTML file that has no dependencies on project CSS/JS and can be opened directly with **Live Server**:
- **Folder Mode (Live Server root):** Open `SIEM-Admin-Guide/index.html` with Live Server.
- **Standalone File:** Open `SafeCyber-Admin-Guide.html` in your browser or with Live Server.
