(function () {
    'use strict';

    /* ── Helpers ───────────────────────────────────────────────────────────── */
    function esc(value) {
        const div = document.createElement('div');
        div.textContent = value == null ? '' : String(value);
        return div.innerHTML;
    }

    function homeFor(role) {
        return role === 'admin'   ? 'index.html'
             : role === 'manager' ? 'manager-dashboard.html'
             : role === 'soc'     ? 'soc-dashboard.html'
             : 'login.html';
    }

    function roleLabel(role) {
        const r = String(role || '').toUpperCase();
        if (r === 'ADMIN') return 'System Administrator';
        if (r === 'MANAGER') return 'Security Operations Manager';
        if (r === 'ANALYST' || r === 'SOC_ANALYST' || r === 'SOC') return 'SOC Analyst';
        return role || 'Security Console';
    }

    let toastTimer;
    function showToast(message) {
        let toast = document.getElementById('toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'toast';
            toast.className = 'toast';
            toast.setAttribute('role', 'status');
            toast.setAttribute('aria-live', 'polite');
            document.body.appendChild(toast);
        }
        toast.textContent = message;
        toast.classList.add('visible');
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function () {
            toast.classList.remove('visible');
        }, 3000);
    }
    window.showToast = showToast;

    function severityBadgeClass(sev) {
        const s = String(sev || '').toUpperCase();
        if (s === 'CRITICAL') return 'badge-sev-critical';
        if (s === 'HIGH' || s === 'ERROR') return 'badge-sev-high';
        if (s === 'MEDIUM' || s === 'WARN' || s === 'WARNING') return 'badge-sev-medium';
        if (s === 'LOW' || s === 'INFO') return 'badge-sev-low';
        return 'badge-neutral';
    }

    function statusBadgeClass(st) {
        const s = String(st || '').toUpperCase();
        if (s === 'ACTIVE' || s === 'ACTIVATED' || s === 'ENABLED' || s === 'SAVED') return 'badge-state-active';
        if (s === 'RELEASED' || s === 'INACTIVE' || s === 'DISABLED' || s === 'DEACTIVATED' || s === 'UNBLOCKED' || s === 'NOT_ACTIVATED' || s === 'UNSAVED' || s === 'DENIED') return 'badge-state-inactive';
        if (s === 'CONFIRMED' || s === 'RESOLVED') return 'badge-sev-high';
        if (s === 'OPEN') return 'badge-sev-medium';
        if (s === 'FALSE_POSITIVE') return 'badge-sev-low';
        return 'badge-neutral';
    }

    function formatStateLabel(st) {
        const s = String(st || '').toUpperCase();
        if (s === 'ACTIVE' || s === 'ACTIVATED' || s === 'ENABLED') return 'ACTIVATED';
        if (s === 'RELEASED' || s === 'INACTIVE' || s === 'DISABLED' || s === 'DEACTIVATED' || s === 'UNBLOCKED' || s === 'NOT_ACTIVATED') return 'DEACTIVATED';
        return s || 'ACTIVATED';
    }

    /* ── KQL / Global Query Parser ─────────────────────────────────────────── */
    function parseQuery(raw) {
        const text = String(raw || '').trim();
        const tokens = [];
        const freeTerms = [];
        if (!text) return { tokens, freeTerms, raw: '' };

        const parts = text.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
        parts.forEach(function (part) {
            const colonIdx = part.indexOf(':');
            if (colonIdx > 0) {
                const key = part.slice(0, colonIdx).toLowerCase();
                const val = part.slice(colonIdx + 1).replace(/^"|"$/g, '').toLowerCase();
                if (val) tokens.push({ key, val, raw: part });
            } else {
                freeTerms.push(part.replace(/^"|"$/g, '').toLowerCase());
            }
        });
        return { tokens, freeTerms, raw: text };
    }

    function matchesQuery(record, parsed) {
        if (!parsed || (!parsed.tokens.length && !parsed.freeTerms.length)) return true;

        const fieldMap = {
            severity: [record.severity, record.log_level],
            level: [record.log_level, record.severity],
            ip: [record.source_ip, record.ip_address],
            source_ip: [record.source_ip, record.ip_address],
            host: [record.host],
            user: [record.username, record.actor, record.assigned_to],
            username: [record.username, record.actor],
            status: [record.status],
            tactic: [record.mitre_tactic],
            mitre: [record.mitre_tactic],
            id: [record.alert_uid, record.id],
            dataset: [record.event_dataset],
            action: [record.action_type],
            type: [record.blocked_by === 'AI_AUTOPILOT' ? 'ai' : record.blocked_by ? 'manual' : ''],
        };

        const tokensOk = parsed.tokens.every(function (t) {
            const candidates = fieldMap[t.key];
            if (candidates) {
                return candidates.some(function (c) {
                    return c != null && String(c).toLowerCase().includes(t.val);
                });
            }
            return JSON.stringify(record).toLowerCase().includes(t.val);
        });

        if (!tokensOk) return false;

        if (!parsed.freeTerms.length) return true;
        const haystack = JSON.stringify(record).toLowerCase();
        return parsed.freeTerms.every(function (term) {
            return haystack.includes(term);
        });
    }

    function parseRecordTimestamp(record) {
        const raw = record.created_at || record.event_time || record.blocked_at || '';
        if (!raw) return null;
        const iso = String(raw).replace(' ', 'T') + (String(raw).includes('T') ? '' : 'Z');
        const ms = Date.parse(iso);
        return Number.isNaN(ms) ? null : ms;
    }

    function matchesTimeRange(record, preset, anchorMs) {
        if (!preset || preset === 'all') return true;
        const ts = parseRecordTimestamp(record);
        if (ts == null) return true;
        const durations = {
            '15m': 15 * 60 * 1000,
            '1h': 60 * 60 * 1000,
            '24h': 24 * 60 * 60 * 1000,
            '7d': 7 * 24 * 60 * 60 * 1000,
        };
        const dur = durations[preset];
        if (!dur) return true;
        const ref = Math.max(Date.now(), anchorMs || 0);
        return ts >= ref - dur;
    }

    function computeAnchorMs(records) {
        let maxTs = 0;
        (records || []).forEach(function (r) {
            const t = parseRecordTimestamp(r);
            if (t && t > maxTs) maxTs = t;
        });
        return maxTs || Date.now();
    }

    /* ── API Helpers ───────────────────────────────────────────────────────── */
    async function sendAlertAction(payload) {
        try {
            const response = await fetch('api/alert_action.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            return await response.json();
        } catch (error) {
            return { status: 'error', message: error.message };
        }
    }

    /* ── Slide-Over Inspector Drawer ───────────────────────────────────────── */
    let inspectorState = { type: null, record: null };

    function ensureInspectorDom() {
        if (document.getElementById('siem-inspector-drawer')) return;

        const backdrop = document.createElement('div');
        backdrop.id = 'siem-inspector-backdrop';
        backdrop.className = 'siem-drawer-backdrop';

        const drawer = document.createElement('aside');
        drawer.id = 'siem-inspector-drawer';
        drawer.className = 'siem-drawer';
        drawer.setAttribute('role', 'dialog');
        drawer.setAttribute('aria-modal', 'true');
        drawer.setAttribute('aria-labelledby', 'siem-drawer-title');
        drawer.setAttribute('aria-hidden', 'true');
        drawer.innerHTML =
            '<div class="siem-drawer-header">' +
                '<div>' +
                    '<div class="siem-drawer-eyebrow" id="siem-drawer-eyebrow">TELEMETRY INSPECTOR</div>' +
                    '<h2 class="siem-drawer-title" id="siem-drawer-title">Record Details</h2>' +
                '</div>' +
                '<button type="button" class="icon-button" id="siem-drawer-close" aria-label="Close inspector">×</button>' +
            '</div>' +
            '<div class="siem-drawer-body" id="siem-drawer-body"></div>' +
            '<div class="siem-drawer-actions" id="siem-drawer-actions"></div>';

        document.body.appendChild(backdrop);
        document.body.appendChild(drawer);

        backdrop.addEventListener('click', closeInspector);
        document.getElementById('siem-drawer-close').addEventListener('click', closeInspector);
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && drawer.classList.contains('open')) {
                closeInspector();
            }
        });
    }

    function pivotButtonHtml(type, value) {
        if (!value || value === '-' || value === '0.0.0.0') return esc(value || '-');
        return '<button type="button" class="entity-pivot" data-pivot-type="' + esc(type) + '" data-pivot-value="' + esc(value) + '" title="Filter by ' + esc(type) + ': ' + esc(value) + '">' + esc(value) + '</button>';
    }

    function openInspector(type, record) {
        if (!record) return;
        ensureInspectorDom();
        inspectorState = { type, record };

        const drawer = document.getElementById('siem-inspector-drawer');
        const backdrop = document.getElementById('siem-inspector-backdrop');
        const eyebrow = document.getElementById('siem-drawer-eyebrow');
        const title = document.getElementById('siem-drawer-title');
        const body = document.getElementById('siem-drawer-body');
        const actions = document.getElementById('siem-drawer-actions');

        if (type === 'alert') {
            eyebrow.textContent = 'SECURITY ALERT · ' + (record.alert_uid || record.id || '');
            title.textContent = record.title || 'Security Alert';
            body.innerHTML =
                '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">' +
                    '<span class="badge ' + severityBadgeClass(record.severity) + '">' + esc(record.severity || 'MEDIUM') + '</span>' +
                    '<span class="badge ' + statusBadgeClass(record.status) + '">' + esc(record.status || 'OPEN') + '</span>' +
                    (record.ai_confidence != null ? '<span class="badge badge-neutral">AI Confidence ' + esc(record.ai_confidence) + '%</span>' : '') +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>Entity &amp; Telemetry Context</h3>' +
                    '<dl class="siem-drawer-kv">' +
                        '<div><dt>Source IP</dt><dd>' + pivotButtonHtml('ip', record.source_ip || '-') + '</dd></div>' +
                        '<div><dt>Target Host</dt><dd>' + pivotButtonHtml('host', record.host || '-') + '</dd></div>' +
                        '<div><dt>Username</dt><dd>' + pivotButtonHtml('user', record.username || '-') + '</dd></div>' +
                        '<div><dt>MITRE ATT&amp;CK</dt><dd>' + esc(record.mitre_tactic || 'Unmapped') + '</dd></div>' +
                        '<div><dt>Detected At</dt><dd>' + esc(record.created_at || '-') + '</dd></div>' +
                        '<div><dt>Assigned Analyst</dt><dd>' + esc(record.assigned_to || 'Unassigned') + '</dd></div>' +
                    '</dl>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>AI Correlation Analysis</h3>' +
                    '<div class="siem-drawer-summary">' + esc(record.ai_summary || 'Pattern matched by SIEM correlation engine.') + '</div>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<details><summary style="cursor:pointer;color:var(--text-secondary);font-size:12px;font-weight:600;margin-bottom:8px;">Raw JSON Payload</summary>' +
                    '<pre class="siem-drawer-raw">' + esc(JSON.stringify(record, null, 2)) + '</pre></details>' +
                '</div>';

            const uid = record.alert_uid || '';
            const ip = record.source_ip || '';
            actions.innerHTML =
                '<button type="button" class="button button-primary" data-drawer-action="tp" data-uid="' + esc(uid) + '">Mark True Positive</button>' +
                '<button type="button" class="button button-secondary" data-drawer-action="fp" data-uid="' + esc(uid) + '">False Positive</button>' +
                (ip ? '<button type="button" class="button button-danger" data-drawer-action="block" data-ip="' + esc(ip) + '" data-uid="' + esc(uid) + '">Block ' + esc(ip) + '</button>' : '') +
                (ip ? '<a class="button button-secondary" href="logs.html?q=' + encodeURIComponent('ip:' + ip) + '">Pivot to Logs</a>' : '');
        } else if (type === 'log') {
            eyebrow.textContent = 'EVENT LOG · #' + (record.id || '') + ' · ' + (record.event_dataset || 'telemetry');
            title.textContent = (record.host || 'Endpoint') + ' — ' + (record.log_level || 'EVENT');
            body.innerHTML =
                '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">' +
                    '<span class="badge ' + severityBadgeClass(record.log_level) + '">' + esc(record.log_level || 'INFO') + '</span>' +
                    '<span class="badge badge-neutral">' + esc(record.event_dataset || 'system.log') + '</span>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>Parsed Event Fields</h3>' +
                    '<dl class="siem-drawer-kv">' +
                        '<div><dt>Timestamp</dt><dd>' + esc(record.event_time || '-') + '</dd></div>' +
                        '<div><dt>Source IP</dt><dd>' + pivotButtonHtml('ip', record.source_ip || '-') + '</dd></div>' +
                        '<div><dt>Host</dt><dd>' + pivotButtonHtml('host', record.host || '-') + '</dd></div>' +
                        '<div><dt>Username</dt><dd>' + pivotButtonHtml('user', record.username || '-') + '</dd></div>' +
                    '</dl>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>Event Message</h3>' +
                    '<div class="siem-drawer-summary mono">' + esc(record.message || '') + '</div>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<details open><summary style="cursor:pointer;color:var(--text-secondary);font-size:12px;font-weight:600;margin-bottom:8px;">Raw Event Document</summary>' +
                    '<pre class="siem-drawer-raw">' + esc(JSON.stringify(record, null, 2)) + '</pre></details>' +
                '</div>';

            const ip = record.source_ip || '';
            actions.innerHTML =
                (ip ? '<button type="button" class="button button-danger" data-drawer-action="block" data-ip="' + esc(ip) + '">Block ' + esc(ip) + '</button>' : '') +
                (ip ? '<a class="button button-secondary" href="alerts.html?q=' + encodeURIComponent('ip:' + ip) + '">View IP Alerts</a>' : '') +
                (record.host ? '<a class="button button-secondary" href="logs.html?q=' + encodeURIComponent('host:' + record.host) + '">Filter Host</a>' : '');
        } else if (type === 'blocked') {
            eyebrow.textContent = 'FIREWALL CONTAINMENT · ' + (record.status || 'ACTIVE');
            title.textContent = record.ip_address || 'Blocked Address';
            body.innerHTML =
                '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">' +
                    '<span class="badge ' + (record.blocked_by === 'AI_AUTOPILOT' ? 'badge-sev-high' : 'badge-neutral') + '">' + (record.blocked_by === 'AI_AUTOPILOT' ? 'AI Auto-Pilot' : 'Manual Block') + '</span>' +
                    '<span class="badge ' + statusBadgeClass(record.status) + '">' + esc(formatStateLabel(record.status || 'ACTIVE')) + '</span>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>Containment Metadata</h3>' +
                    '<dl class="siem-drawer-kv">' +
                        '<div><dt>IP Address</dt><dd>' + pivotButtonHtml('ip', record.ip_address) + '</dd></div>' +
                        '<div><dt>Blocked By</dt><dd>' + esc(record.blocked_by || 'Admin') + '</dd></div>' +
                        '<div><dt>Blocked At</dt><dd>' + esc(record.created_at || record.blocked_at || '-') + '</dd></div>' +
                        '<div><dt>Rule ID</dt><dd>FW-BLK-' + esc(record.id || '0') + '</dd></div>' +
                    '</dl>' +
                '</div>' +
                '<div class="siem-drawer-section">' +
                    '<h3>Containment Reason</h3>' +
                    '<div class="siem-drawer-summary">' + esc(record.reason || 'Blocked due to suspicious activity.') + '</div>' +
                '</div>';

            actions.innerHTML =
                '<button type="button" class="button button-primary" data-drawer-action="unblock" data-ip="' + esc(record.ip_address) + '">Release IP Block</button>' +
                '<a class="button button-secondary" href="logs.html?q=' + encodeURIComponent('ip:' + record.ip_address) + '">Inspect IP Logs</a>' +
                '<a class="button button-secondary" href="alerts.html?q=' + encodeURIComponent('ip:' + record.ip_address) + '">Inspect IP Alerts</a>';
        }

        actions.querySelectorAll('[data-drawer-action]').forEach(function (btn) {
            btn.addEventListener('click', async function () {
                const act = btn.dataset.drawerAction;
                const uid = btn.dataset.uid;
                const ip = btn.dataset.ip;
                btn.disabled = true;

                if (act === 'tp' || act === 'fp') {
                    const status = act === 'tp' ? 'CONFIRMED' : 'FALSE_POSITIVE';
                    const res = await sendAlertAction({ action: 'UPDATE_ALERT_STATUS', alert_uid: uid, status });
                    if (res.status === 'success') {
                        showToast('Alert ' + uid + ' marked as ' + status + '.');
                        closeInspector();
                        if (typeof window.__siemRefreshPage === 'function') window.__siemRefreshPage();
                    }
                } else if (act === 'block') {
                    const res = await sendAlertAction({
                        action: 'BLOCK_IP',
                        ip_address: ip,
                        reason: uid ? 'Blocked from inspector during triage of ' + uid : 'Blocked from log telemetry inspector',
                    });
                    if (res.status === 'success') {
                        showToast('IP ' + ip + ' added to active containment block list.');
                        closeInspector();
                        if (typeof window.__siemRefreshPage === 'function') window.__siemRefreshPage();
                    }
                } else if (act === 'unblock') {
                    const res = await sendAlertAction({ action: 'UNBLOCK_IP', ip_address: ip });
                    if (res.status === 'success') {
                        showToast('IP ' + ip + ' released from block list.');
                        closeInspector();
                        if (typeof window.__siemRefreshPage === 'function') window.__siemRefreshPage();
                    }
                }
                btn.disabled = false;
            });
        });

        backdrop.classList.add('open');
        drawer.classList.add('open');
        drawer.setAttribute('aria-hidden', 'false');
    }

    function closeInspector() {
        const drawer = document.getElementById('siem-inspector-drawer');
        const backdrop = document.getElementById('siem-inspector-backdrop');
        if (drawer) {
            drawer.classList.remove('open');
            drawer.setAttribute('aria-hidden', 'true');
        }
        if (backdrop) backdrop.classList.remove('open');
        inspectorState = { type: null, record: null };
    }

    /* ── Global DOM Ready ──────────────────────────────────────────────────── */
    document.addEventListener('DOMContentLoaded', function () {
        /* Password show/hide toggles (login + profile) */
        document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                const target = document.getElementById(btn.dataset.togglePassword);
                if (!target) return;
                const nextType = target.type === 'password' ? 'text' : 'password';
                target.type = nextType;
                btn.textContent = nextType === 'text' ? 'Hide' : 'Show';
            });
        });

        function initRegisterForm() {
            const registerForm = document.getElementById('register-form');
            if (!registerForm || registerForm.dataset.bound === '1') return;
            registerForm.dataset.bound = '1';

            registerForm.addEventListener('submit', async function (event) {
                event.preventDefault();
                const fullNameEl = document.getElementById('reg-full-name') || document.getElementById('full-name') || document.getElementById('fullname');
                const usernameEl = document.getElementById('reg-username') || document.getElementById('username');
                const emailEl = document.getElementById('reg-email') || document.getElementById('email');
                const passwordEl = document.getElementById('reg-password') || document.getElementById('password');
                const roleEl = document.getElementById('reg-role') || document.getElementById('role');

                const fullName = fullNameEl ? fullNameEl.value.trim() : '';
                const regUsername = usernameEl ? usernameEl.value.trim() : '';
                const email = emailEl ? emailEl.value.trim() : '';
                const password = passwordEl ? passwordEl.value : '';
                const regRole = roleEl ? roleEl.value : 'SOC_ANALYST';
                const msgBox = document.getElementById('register-message') || document.getElementById('login-message');

                if (msgBox) {
                    msgBox.textContent = 'Creating account...';
                    msgBox.className = 'form-message pending visible';
                }

                try {
                    const res = await fetch('api/register.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ full_name: fullName, username: regUsername, email, password, role: regRole }),
                    });
                    const result = await res.json();
                    if (res.ok && result.status === 'success') {
                        if (msgBox) {
                            msgBox.textContent = result.message;
                            msgBox.className = 'form-message success visible';
                        }
                        window.setTimeout(function () { window.location.assign('login.html'); }, 1000);
                    } else if (msgBox) {
                        msgBox.textContent = result.message || 'Registration failed.';
                        msgBox.className = 'form-message visible';
                    }
                } catch (err) {
                    if (msgBox) {
                        msgBox.textContent = 'Server connection error.';
                        msgBox.className = 'form-message visible';
                    }
                }
            });
        }

        const loginForm = document.getElementById('login-form');

        if (loginForm) {
            const tabLogin = document.getElementById('auth-tab-login');
            const tabRegister = document.getElementById('auth-tab-register');
            const registerForm = document.getElementById('register-form');
            const formTitle = document.getElementById('auth-form-title');
            const message = document.getElementById('login-message');

            function setAuthMode(mode) {
                const isReg = mode === 'register' && Boolean(registerForm);
                loginForm.hidden = isReg;
                if (registerForm) registerForm.hidden = !isReg;
                if (formTitle) formTitle.textContent = isReg ? 'Create account' : 'Sign in';
                if (tabLogin) {
                    tabLogin.classList.toggle('active', !isReg);
                    tabLogin.setAttribute('aria-selected', String(!isReg));
                }
                if (tabRegister) {
                    tabRegister.classList.toggle('active', isReg);
                    tabRegister.setAttribute('aria-selected', String(isReg));
                }
                if (message) {
                    message.textContent = '';
                    message.className = 'form-message';
                }
            }

            if (tabLogin) tabLogin.addEventListener('click', function () { setAuthMode('login'); });
            if (tabRegister) tabRegister.addEventListener('click', function () { setAuthMode('register'); });

            document.querySelectorAll('[data-demo-user]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    setAuthMode('login');
                    const userInput = document.getElementById('username');
                    const passInput = document.getElementById('password');
                    if (userInput) userInput.value = btn.dataset.demoUser;
                    if (passInput) passInput.value = '123';
                    if (userInput) userInput.focus();
                });
            });

            initRegisterForm();

            loginForm.addEventListener('submit', async function (event) {
                event.preventDefault();
                event.stopImmediatePropagation();

                const username = document.getElementById('username').value.trim();
                const password = document.getElementById('password').value;
                const submitBtn = loginForm.querySelector('button[type="submit"]');

                if (message) {
                    message.textContent = 'Verifying credentials...';
                    message.className = 'form-message pending visible';
                }
                if (submitBtn) submitBtn.disabled = true;

                try {
                    const response = await fetch('api/login.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ username, password }),
                    });
                    const result = await response.json();

                    if (response.ok && result.status === 'success') {
                        const normalizedRole =
                            result.user.role === 'SOC_ANALYST' || result.user.role === 'ANALYST'
                                ? 'soc'
                                : result.user.role.toLowerCase();

                        sessionStorage.setItem('miniSiemRole', normalizedRole);
                        sessionStorage.setItem('miniSiemUsername', result.user.username);
                        sessionStorage.setItem('miniSiemFullName', result.user.full_name || result.user.username);
                        sessionStorage.setItem('miniSiemEmail', result.user.email || '');
                        sessionStorage.setItem('miniSiemLoginAt', new Date().toISOString());

                        if (message) {
                            message.textContent = 'Access granted. Redirecting...';
                            message.className = 'form-message success visible';
                        }
                        window.location.assign(homeFor(normalizedRole));
                    } else {
                        if (message) {
                            message.textContent = result.message || 'Invalid username or password.';
                            message.className = 'form-message visible';
                        }
                        if (submitBtn) submitBtn.disabled = false;
                    }
                } catch (err) {
                    if (message) {
                        message.textContent = 'Unable to connect to OBSIDIAN SIEM server.';
                        message.className = 'form-message visible';
                    }
                    if (submitBtn) submitBtn.disabled = false;
                }
            }, true);
            return;
        }

        const role = sessionStorage.getItem('miniSiemRole');
        const sessionUser = sessionStorage.getItem('miniSiemUsername');
        const sessionFullName = sessionStorage.getItem('miniSiemFullName');
        const accessLevel = document.body.dataset.access;

        if (accessLevel && accessLevel !== 'any-auth' && (!role || !sessionUser)) {
            window.location.replace('login.html');
            return;
        }

        if (accessLevel === 'admin' && role !== 'admin') {
            window.location.replace(homeFor(role));
            return;
        }
        if (accessLevel === 'manager' && role !== 'manager') {
            window.location.replace(homeFor(role));
            return;
        }
        if (accessLevel === 'soc' && role !== 'soc') {
            window.location.replace(homeFor(role));
            return;
        }
        if (accessLevel === 'authenticated' && role) {
            window.location.replace(homeFor(role));
            return;
        }

        const displayName = sessionFullName || sessionUser || 'System Administrator';
        const displayUser = sessionUser || 'admin';
        const displayRole = role ? roleLabel(role) : 'Security Console';

        document.querySelectorAll('[data-account-name]').forEach(function (el) {
            el.textContent = displayName;
        });
        document.querySelectorAll('[data-account-username]').forEach(function (el) {
            el.textContent = displayUser;
        });
        document.querySelectorAll('[data-account-role]').forEach(function (el) {
            el.textContent = displayRole;
        });
        document.querySelectorAll('[data-account-initial]').forEach(function (el) {
            el.textContent = displayName.charAt(0).toUpperCase();
        });
        document.querySelectorAll('[data-home-link]').forEach(function (el) {
            el.setAttribute('href', role ? homeFor(role) : 'index.html');
        });

        document.querySelectorAll('.logout-link').forEach(function (link) {
            link.addEventListener('click', async function (event) {
                event.preventDefault();
                await fetch('api/logout.php', { method: 'POST' }).catch(function () {});
                sessionStorage.removeItem('miniSiemRole');
                sessionStorage.removeItem('miniSiemUsername');
                sessionStorage.removeItem('miniSiemFullName');
                sessionStorage.removeItem('miniSiemEmail');
                sessionStorage.removeItem('miniSiemLoginAt');
                window.location.assign('login.html');
            });
        });

        /* ── Collapsible Left Sidebar (Desktop & Mobile) ── */
        const sidebar = document.querySelector('.sidebar');
        const scrim = document.querySelector('.mobile-scrim');
        const sidebarToggles = document.querySelectorAll('[data-sidebar-toggle], .mobile-menu');
        const mobileMq = window.matchMedia('(max-width: 850px)');

        function syncSidebarUi() {
            if (!sidebar) return;
            const isMobile = mobileMq.matches;
            const isVisible = isMobile
                ? sidebar.classList.contains('open')
                : !document.body.classList.contains('sidebar-collapsed');

            sidebar.inert = !isVisible;
            sidebarToggles.forEach(function (btn) {
                btn.setAttribute('aria-expanded', String(isVisible));
                btn.setAttribute('aria-label', isVisible ? 'Hide navigation' : 'Show navigation');
                btn.setAttribute('title', isVisible ? 'Hide sidebar' : 'Show sidebar');
            });
        }

        function closeMobileMenu() {
            const wasOpen = sidebar && sidebar.classList.contains('open');
            if (sidebar) sidebar.classList.remove('open');
            if (scrim) scrim.classList.remove('open');
            syncSidebarUi();
            if (wasOpen && sidebarToggles[0]) sidebarToggles[0].focus();
        }

        if (sidebar) {
            if (!mobileMq.matches && localStorage.getItem('obsidianSidebarCollapsed') === '1') {
                document.body.classList.add('sidebar-collapsed');
            }
            syncSidebarUi();

            sidebarToggles.forEach(function (btn) {
                btn.addEventListener('click', function () {
                    if (mobileMq.matches) {
                        const isOpen = sidebar.classList.toggle('open');
                        if (scrim) scrim.classList.toggle('open', isOpen);
                    } else {
                        const collapsed = document.body.classList.toggle('sidebar-collapsed');
                        localStorage.setItem('obsidianSidebarCollapsed', collapsed ? '1' : '0');
                    }
                    syncSidebarUi();
                });
            });

            if (scrim) scrim.addEventListener('click', closeMobileMenu);
            mobileMq.addEventListener('change', function () {
                if (!mobileMq.matches && scrim) scrim.classList.remove('open');
                syncSidebarUi();
            });
        }

        /* ── Generic Table Search & Column Filter (used by SOC & Manager views) ── */
        function refreshTable(table) {
            if (!table) return;
            const search = Array.from(document.querySelectorAll('[data-search-input]')).find(function (input) {
                return input.dataset.searchInput === '#' + table.id;
            });
            const query = search ? search.value.trim().toLowerCase() : '';
            const filters = Array.from(document.querySelectorAll('[data-table-filter]')).filter(function (filter) {
                return filter.dataset.tableFilter === '#' + table.id && filter.value;
            });
            const rows = Array.from(table.querySelectorAll('tbody tr[data-searchable]'));
            let visibleRows = 0;

            rows.forEach(function (row) {
                const matchesSearch = !query || row.textContent.toLowerCase().includes(query);
                const matchesFilters = filters.every(function (filter) {
                    const column = Number(filter.dataset.filterColumn);
                    const cell = row.cells[column];
                    return cell && cell.textContent.trim().toLowerCase().includes(filter.value.trim().toLowerCase());
                });
                row.hidden = !(matchesSearch && matchesFilters);
                if (!row.hidden) visibleRows += 1;
            });

            const emptyState = search && search.dataset.emptyState
                ? document.querySelector(search.dataset.emptyState)
                : null;
            if (emptyState) emptyState.hidden = visibleRows > 0;
        }

        document.querySelectorAll('[data-search-input]').forEach(function (input) {
            input.addEventListener('input', function () {
                refreshTable(document.querySelector(input.dataset.searchInput));
            });
        });

        document.querySelectorAll('[data-table-filter]').forEach(function (filter) {
            filter.addEventListener('change', function () {
                refreshTable(document.querySelector(filter.dataset.tableFilter));
            });
        });

        /* ── Shared Query Bar + Entity Pivots State ── */
        const queryInput = document.getElementById('siem-query-input');
        const queryClearBtn = document.getElementById('siem-query-clear');
        const activeChipsBox = document.getElementById('siem-active-chips');
        const liveToggleBtn = document.getElementById('siem-live-toggle');
        const timePills = document.querySelectorAll('.siem-time-pill[data-time-range]');

        let currentQuery = '';
        let currentTimeRange = 'all';
        let livePollingEnabled = true;
        let lastLiveData = null;

        // Seed query from URL params (?q=, ?ip=, ?host=, ?user=)
        const urlParams = new URLSearchParams(window.location.search);
        const initialTokens = [];
        if (urlParams.get('q')) initialTokens.push(urlParams.get('q'));
        if (urlParams.get('ip')) initialTokens.push('ip:' + urlParams.get('ip'));
        if (urlParams.get('host')) initialTokens.push('host:' + urlParams.get('host'));
        if (urlParams.get('user')) initialTokens.push('user:' + urlParams.get('user'));
        if (initialTokens.length && queryInput) {
            currentQuery = initialTokens.join(' ');
            queryInput.value = currentQuery;
        }

        function renderActiveFilterChips() {
            if (!activeChipsBox) return;
            const parsed = parseQuery(currentQuery);
            const parts = parsed.tokens.map(function (t) { return t.raw; })
                .concat(parsed.freeTerms);

            if (!parts.length) {
                activeChipsBox.innerHTML = '';
                return;
            }
            activeChipsBox.innerHTML = parts.map(function (p, idx) {
                return '<span class="siem-active-filter-chip">' + esc(p) +
                    '<button type="button" data-remove-token="' + idx + '" aria-label="Remove filter ' + esc(p) + '">×</button></span>';
            }).join('');

            activeChipsBox.querySelectorAll('[data-remove-token]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    const idx = Number(btn.dataset.removeToken);
                    parts.splice(idx, 1);
                    setQuery(parts.join(' '));
                });
            });
        }

        function setQuery(nextVal) {
            currentQuery = String(nextVal || '').trim();
            if (queryInput) queryInput.value = currentQuery;
            if (queryClearBtn) queryClearBtn.hidden = !currentQuery;
            renderActiveFilterChips();
            if (lastLiveData) renderPageData(lastLiveData);
        }

        function appendQueryToken(token) {
            const parts = currentQuery ? currentQuery.split(/\s+/).filter(Boolean) : [];
            const prefix = token.includes(':') ? token.split(':')[0] + ':' : null;
            const filtered = prefix ? parts.filter(function (p) { return !p.toLowerCase().startsWith(prefix.toLowerCase()); }) : parts;
            filtered.push(token);
            setQuery(filtered.join(' '));
        }

        if (queryInput) {
            if (queryClearBtn) queryClearBtn.hidden = !currentQuery;
            queryInput.addEventListener('input', function () {
                currentQuery = queryInput.value;
                if (queryClearBtn) queryClearBtn.hidden = !currentQuery.trim();
                renderActiveFilterChips();
                if (lastLiveData) renderPageData(lastLiveData);
            });
        }

        if (queryClearBtn) {
            queryClearBtn.addEventListener('click', function () {
                setQuery('');
                if (queryInput) queryInput.focus();
            });
        }

        document.querySelectorAll('[data-query-token]').forEach(function (chip) {
            chip.addEventListener('click', function () {
                appendQueryToken(chip.dataset.queryToken);
            });
        });

        timePills.forEach(function (pill) {
            pill.addEventListener('click', function () {
                timePills.forEach(function (p) { p.classList.remove('active'); });
                pill.classList.add('active');
                currentTimeRange = pill.dataset.timeRange || 'all';
                if (lastLiveData) renderPageData(lastLiveData);
            });
        });

        if (liveToggleBtn) {
            liveToggleBtn.addEventListener('click', function () {
                livePollingEnabled = !livePollingEnabled;
                liveToggleBtn.classList.toggle('paused', !livePollingEnabled);
                liveToggleBtn.innerHTML = livePollingEnabled
                    ? '<span class="live-indicator"></span> ACTIVATED'
                    : '<span class="live-indicator"></span> DEACTIVATED';
                showToast(livePollingEnabled ? 'Live telemetry ACTIVATED.' : 'Live telemetry DEACTIVATED.');
            });
        }

        // Global Entity Pivot delegated handler
        document.addEventListener('click', function (e) {
            const pivotBtn = e.target.closest('[data-pivot-type][data-pivot-value]');
            if (!pivotBtn) return;
            e.stopPropagation();
            const type = pivotBtn.dataset.pivotType;
            const val = pivotBtn.dataset.pivotValue;
            if (!val || val === '-') return;
            const token = type + ':' + val;
            if (queryInput) {
                appendQueryToken(token);
                closeInspector();
                showToast('Filtered view by ' + token);
            } else {
                window.location.assign('logs.html?q=' + encodeURIComponent(token));
            }
        });

        /* ── Live Page Renderers (Overview, Logs, Alerts, Blocked IPs) ── */
        function renderOverviewPage(data) {
            const alertsBody = document.getElementById('overview-alerts-body');
            const auditBody = document.getElementById('overview-audit-body');
            if (!alertsBody && !auditBody) return;

            const allAlerts = data.alerts || [];
            const allLogs = data.logs || [];
            const allAudit = data.audit_trail || [];
            const rules = data.rules || [];
            const blockedList = (data.blocked_ips || []).filter(function (b) { return b.status === 'ACTIVE'; });

            const anchorMs = computeAnchorMs(allAlerts.concat(allLogs));
            const parsed = parseQuery(currentQuery);

            const filteredAlerts = allAlerts.filter(function (a) {
                return matchesTimeRange(a, currentTimeRange, anchorMs) && matchesQuery(a, parsed);
            });
            const filteredAudit = allAudit.filter(function (item) {
                return matchesTimeRange(item, currentTimeRange, anchorMs) && matchesQuery(item, parsed);
            });

            const kpiAlerts = document.getElementById('kpi-alerts');
            const kpiLogs = document.getElementById('kpi-logs');
            const kpiBlocked = document.getElementById('kpi-blocked');
            const kpiRules = document.getElementById('kpi-rules');

            if (kpiAlerts) kpiAlerts.textContent = String(allAlerts.filter(function (a) { return a.status === 'OPEN'; }).length);
            if (kpiLogs) kpiLogs.textContent = String(data.metrics && data.metrics.total_logs != null ? data.metrics.total_logs : allLogs.length);
            if (kpiBlocked) kpiBlocked.textContent = String(blockedList.length);
            if (kpiRules) kpiRules.textContent = String(rules.filter(function (r) { return r.enabled !== 0; }).length);

            // MITRE ATT&CK Strip
            const mitreStrip = document.getElementById('mitre-tactic-strip');
            if (mitreStrip) {
                const counts = {};
                allAlerts.forEach(function (a) {
                    const tactic = a.mitre_tactic || 'Unmapped';
                    counts[tactic] = (counts[tactic] || 0) + 1;
                });
                const tactics = Object.keys(counts).slice(0, 5);
                mitreStrip.innerHTML = tactics.map(function (t) {
                    const parts = t.split(' - ');
                    const code = parts[0] || t;
                    const name = parts[1] || t;
                    return '<button type="button" class="mitre-tactic-cell" data-mitre-filter="' + esc(code) + '">' +
                        '<span class="mitre-tactic-id">' + esc(code) + '</span>' +
                        '<span class="mitre-tactic-name">' + esc(name) + '</span>' +
                        '<span class="mitre-tactic-count">' + counts[t] + ' alert' + (counts[t] === 1 ? '' : 's') + '</span>' +
                    '</button>';
                }).join('');
                mitreStrip.querySelectorAll('[data-mitre-filter]').forEach(function (cell) {
                    cell.addEventListener('click', function () {
                        appendQueryToken('tactic:' + cell.dataset.mitreFilter);
                    });
                });
            }

            if (alertsBody) {
                alertsBody.innerHTML = '';
                const rows = filteredAlerts.slice(0, 8);
                if (!rows.length) {
                    alertsBody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:20px;">No alerts match the active filter.</td></tr>';
                } else {
                    rows.forEach(function (a) {
                        const tr = document.createElement('tr');
                        tr.className = 'is-clickable';
                        tr.innerHTML =
                            '<td class="mono table-primary">' + esc(a.alert_uid || a.id) + '</td>' +
                            '<td><strong>' + esc(a.title) + '</strong></td>' +
                            '<td><span class="badge ' + severityBadgeClass(a.severity) + '">' + esc(a.severity) + '</span></td>' +
                            '<td class="mono">' + pivotButtonHtml('ip', a.source_ip || '-') + '</td>' +
                            '<td class="mono">' + pivotButtonHtml('host', a.host || '-') + '</td>' +
                            '<td class="mono">' + esc(a.ai_confidence) + '%</td>' +
                            '<td class="mono">' + esc(a.created_at) + '</td>';
                        tr.addEventListener('click', function () { openInspector('alert', a); });
                        alertsBody.appendChild(tr);
                    });
                }
            }

            if (auditBody) {
                auditBody.innerHTML = '';
                const items = filteredAudit.slice(0, 10);
                if (!items.length) {
                    auditBody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:20px;">No audit records match the active filter.</td></tr>';
                } else {
                    items.forEach(function (item) {
                        const isBlock = item.action_type === 'AUTO_BLOCK_IP' || item.action_type === 'BLOCK_IP' || item.action_type === 'FAILED_LOGIN';
                        const isPwd = String(item.action_type || '').includes('PASSWORD');
                        const badgeCls = isBlock ? 'badge-sev-critical' : isPwd ? 'badge-sev-high' : 'badge-neutral';
                        const tr = document.createElement('tr');
                        tr.innerHTML =
                            '<td class="table-primary">' + pivotButtonHtml('user', item.actor || '-') + '</td>' +
                            '<td><span class="badge ' + badgeCls + '">' + esc(item.action_type) + '</span></td>' +
                            '<td>' + esc(item.details) + '</td>' +
                            '<td class="mono">' + esc(item.created_at) + '</td>';
                        auditBody.appendChild(tr);
                    });
                }
            }
        }

        function renderAlertsPage(data) {
            const tbody = document.querySelector('#alerts-table tbody');
            if (!tbody) return;

            const allAlerts = data.alerts || [];
            const anchorMs = computeAnchorMs(allAlerts);
            const parsed = parseQuery(currentQuery);

            const sevSelect = document.getElementById('alerts-sev-filter');
            const statusSelect = document.getElementById('alerts-status-filter');
            const sevVal = sevSelect ? sevSelect.value.toUpperCase() : '';
            const statusVal = statusSelect ? statusSelect.value.toUpperCase() : '';

            const filtered = allAlerts.filter(function (a) {
                if (sevVal && String(a.severity || '').toUpperCase() !== sevVal) return false;
                if (statusVal && String(a.status || '').toUpperCase() !== statusVal) return false;
                return matchesTimeRange(a, currentTimeRange, anchorMs) && matchesQuery(a, parsed);
            });

            const openCount = allAlerts.filter(function (a) { return a.status === 'OPEN'; }).length;
            const highCount = allAlerts.filter(function (a) { return a.status === 'OPEN' && (a.severity === 'HIGH' || a.severity === 'CRITICAL'); }).length;
            const resolvedCount = allAlerts.filter(function (a) { return a.status !== 'OPEN'; }).length;

            const openEl = document.querySelector('[data-alert-metric="open"]');
            const highEl = document.querySelector('[data-alert-metric="high"]');
            const resEl = document.querySelector('[data-alert-metric="resolved-today"]');
            if (openEl) openEl.textContent = String(openCount);
            if (highEl) highEl.textContent = String(highCount);
            if (resEl) resEl.textContent = String(resolvedCount);

            tbody.innerHTML = '';
            const emptyEl = document.getElementById('alert-empty');
            if (!filtered.length) {
                if (emptyEl) emptyEl.hidden = false;
                return;
            }
            if (emptyEl) emptyEl.hidden = true;

            filtered.forEach(function (alert) {
                const isOpen = alert.status === 'OPEN';
                const tr = document.createElement('tr');
                tr.className = 'is-clickable';
                tr.innerHTML =
                    '<td class="table-primary mono">' + esc(alert.alert_uid) + '</td>' +
                    '<td><strong>' + esc(alert.title) + '</strong><div style="font-size:11px;color:var(--text-muted);margin-top:2px;">' + esc(alert.mitre_tactic || '') + ' · AI ' + esc(alert.ai_confidence) + '%</div></td>' +
                    '<td class="mono">' + pivotButtonHtml('host', alert.host || '-') + '</td>' +
                    '<td class="mono">' + pivotButtonHtml('ip', alert.source_ip || '-') + '</td>' +
                    '<td><span class="badge ' + severityBadgeClass(alert.severity) + '">' + esc(alert.severity) + '</span></td>' +
                    '<td><span class="badge ' + statusBadgeClass(alert.status) + '" data-alert-status>' + esc(alert.status) + '</span></td>' +
                    '<td>' +
                        '<div style="display:flex;gap:6px;align-items:center;">' +
                            (isOpen ? '<button type="button" class="table-action" data-db-resolve="' + esc(alert.alert_uid) + '">Resolve</button>' : '<span style="color:var(--text-muted);font-size:11px;">Closed</span>') +
                            '<button type="button" class="table-action" data-inspect-alert="' + esc(alert.alert_uid) + '">Inspect</button>' +
                        '</div>' +
                    '</td>';
                tr.addEventListener('click', function (e) {
                    if (e.target.closest('button')) return;
                    openInspector('alert', alert);
                });
                const inspectBtn = tr.querySelector('[data-inspect-alert]');
                if (inspectBtn) inspectBtn.addEventListener('click', function () { openInspector('alert', alert); });
                const resolveBtn = tr.querySelector('[data-db-resolve]');
                if (resolveBtn) {
                    resolveBtn.addEventListener('click', async function () {
                        const res = await sendAlertAction({
                            action: 'UPDATE_ALERT_STATUS',
                            alert_uid: alert.alert_uid,
                            status: 'CONFIRMED',
                        });
                        if (res.status === 'success') {
                            showToast('Alert ' + alert.alert_uid + ' marked as resolved.');
                            loadLiveDatabase();
                        }
                    });
                }
                tbody.appendChild(tr);
            });
        }

        function renderLogsPage(data) {
            const logsBody = document.querySelector('#logs-table tbody');
            if (!logsBody) return;

            const allLogs = data.logs || [];
            const anchorMs = computeAnchorMs(allLogs);
            const parsed = parseQuery(currentQuery);
            const levelSelect = document.getElementById('logs-level-filter');
            const levelVal = levelSelect ? levelSelect.value.toUpperCase() : '';

            const filtered = allLogs.filter(function (log) {
                if (levelVal && String(log.log_level || '').toUpperCase() !== levelVal) return false;
                return matchesTimeRange(log, currentTimeRange, anchorMs) && matchesQuery(log, parsed);
            });

            const countEl = document.getElementById('logs-visible-count');
            if (countEl) countEl.textContent = filtered.length + ' of ' + allLogs.length + ' events';

            logsBody.innerHTML = '';
            const emptyEl = document.getElementById('log-empty');
            if (!filtered.length) {
                if (emptyEl) emptyEl.hidden = false;
                return;
            }
            if (emptyEl) emptyEl.hidden = true;

            filtered.forEach(function (log) {
                const tr = document.createElement('tr');
                tr.className = 'is-clickable';
                tr.innerHTML =
                    '<td class="mono">' + esc(log.event_time) + '</td>' +
                    '<td class="mono">' + pivotButtonHtml('host', log.host || '-') + '</td>' +
                    '<td class="mono">' + pivotButtonHtml('ip', log.source_ip || '-') + '</td>' +
                    '<td>' + pivotButtonHtml('user', log.username || '-') + '</td>' +
                    '<td><span class="badge ' + severityBadgeClass(log.log_level) + '">' + esc(log.log_level) + '</span></td>' +
                    '<td class="mono" style="max-width:440px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(log.message) + '</td>';
                tr.addEventListener('click', function (e) {
                    if (e.target.closest('button')) return;
                    openInspector('log', log);
                });
                logsBody.appendChild(tr);
            });
        }

        function renderBlockedPage(data) {
            const tbody = document.querySelector('#blocked-ip-table tbody');
            if (!tbody) return;

            const allBlocked = (data.blocked_ips || []).filter(function (b) { return b.status === 'ACTIVE'; });
            const anchorMs = computeAnchorMs(allBlocked);
            const parsed = parseQuery(currentQuery);
            const typeSelect = document.getElementById('blocked-type-filter');
            const typeVal = typeSelect ? typeSelect.value : '';

            const filtered = allBlocked.filter(function (item) {
                const isManual = item.blocked_by !== 'AI_AUTOPILOT';
                if (typeVal === 'AI Auto-Pilot' && isManual) return false;
                if (typeVal === 'Manual' && !isManual) return false;
                return matchesTimeRange(item, currentTimeRange, anchorMs) && matchesQuery(item, parsed);
            });

            const blockedCountEl = document.getElementById('blocked-count');
            const manualCountEl = document.getElementById('manual-count');
            const aiCountEl = document.getElementById('ai-blocked-count');
            const manualTotal = allBlocked.filter(function (i) { return i.blocked_by !== 'AI_AUTOPILOT'; }).length;
            const aiTotal = allBlocked.length - manualTotal;

            if (blockedCountEl) blockedCountEl.textContent = String(allBlocked.length);
            if (manualCountEl) manualCountEl.textContent = String(manualTotal);
            if (aiCountEl) aiCountEl.textContent = String(aiTotal);

            tbody.innerHTML = '';
            const emptyEl = document.getElementById('blocked-empty');
            if (!filtered.length) {
                if (emptyEl) emptyEl.hidden = false;
                return;
            }
            if (emptyEl) emptyEl.hidden = true;

            filtered.forEach(function (item) {
                const isManual = item.blocked_by !== 'AI_AUTOPILOT';
                const tr = document.createElement('tr');
                tr.className = 'is-clickable';
                tr.innerHTML =
                    '<td class="table-primary mono">' + pivotButtonHtml('ip', item.ip_address) + '</td>' +
                    '<td>' + esc(item.reason) + '</td>' +
                    '<td class="mono">' + esc(item.created_at || item.blocked_at || 'Active') + '</td>' +
                    '<td>' + esc(item.blocked_by) + '</td>' +
                    '<td><span class="badge ' + (isManual ? 'badge-neutral' : 'badge-sev-high') + '">' + (isManual ? 'Manual' : 'AI Auto-Pilot') + '</span></td>' +
                    '<td>' +
                        '<div style="display:flex;gap:6px;">' +
                            '<button type="button" class="table-action" data-db-unblock="' + esc(item.ip_address) + '">Unblock</button>' +
                            '<button type="button" class="table-action" data-inspect-blocked="' + esc(item.ip_address) + '">Inspect</button>' +
                        '</div>' +
                    '</td>';
                tr.addEventListener('click', function (e) {
                    if (e.target.closest('button')) return;
                    openInspector('blocked', item);
                });
                const inspectBtn = tr.querySelector('[data-inspect-blocked]');
                if (inspectBtn) inspectBtn.addEventListener('click', function () { openInspector('blocked', item); });
                const unblockBtn = tr.querySelector('[data-db-unblock]');
                if (unblockBtn) {
                    unblockBtn.addEventListener('click', async function () {
                        const res = await sendAlertAction({ action: 'UNBLOCK_IP', ip_address: item.ip_address });
                        if (res.status === 'success') {
                            showToast(item.ip_address + ' released from block list.');
                            loadLiveDatabase();
                        }
                    });
                }
                tbody.appendChild(tr);
            });
        }

        function renderPageData(data) {
            renderOverviewPage(data);
            renderAlertsPage(data);
            renderLogsPage(data);
            renderBlockedPage(data);
        }

        ['alerts-sev-filter', 'alerts-status-filter', 'logs-level-filter', 'blocked-type-filter'].forEach(function (id) {
            const el = document.getElementById(id);
            if (el) {
                el.addEventListener('change', function () {
                    if (lastLiveData) renderPageData(lastLiveData);
                });
            }
        });

        async function loadLiveDatabase() {
            const needsLive =
                document.getElementById('overview-alerts-body') ||
                document.getElementById('alerts-table') ||
                document.getElementById('logs-table') ||
                document.getElementById('blocked-ip-table');
            if (!needsLive) return;

            try {
                const response = await fetch('api/dashboard_data.php');
                if (response.status === 401) {
                    sessionStorage.clear();
                    window.location.replace('login.html');
                    return;
                }
                const data = await response.json();
                if (data.status !== 'success') return;
                lastLiveData = data;
                renderPageData(data);
            } catch (err) {
                console.error('Database sync error:', err);
            }
        }
        window.__siemRefreshPage = loadLiveDatabase;

        /* ── Block IP Modal ── */
        const modal = document.getElementById('block-ip-modal');
        const openModalButton = document.querySelector('[data-open-modal]');
        const closeModalButtons = document.querySelectorAll('[data-close-modal]');
        const blockForm = document.getElementById('block-ip-form');

        function closeModal() {
            if (!modal || modal.getAttribute('aria-hidden') === 'true') return;
            modal.classList.remove('open');
            modal.setAttribute('aria-hidden', 'true');
            modal.inert = true;
            if (openModalButton) openModalButton.focus();
        }

        if (modal) modal.inert = true;
        if (modal && openModalButton) {
            openModalButton.addEventListener('click', function () {
                modal.classList.add('open');
                modal.setAttribute('aria-hidden', 'false');
                modal.inert = false;
            });
            closeModalButtons.forEach(function (btn) {
                btn.addEventListener('click', closeModal);
            });
        }

        if (blockForm) {
            blockForm.addEventListener('submit', async function (event) {
                event.preventDefault();
                const ipAddress = blockForm.elements.ip.value.trim();
                const reason = blockForm.elements.reason.value.trim();
                const validIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ipAddress);

                if (!validIp || !reason) {
                    showToast('Enter a valid IPv4 address and containment reason.');
                    return;
                }

                const res = await sendAlertAction({
                    action: 'BLOCK_IP',
                    ip_address: ipAddress,
                    reason: reason,
                });

                if (res.status === 'success') {
                    blockForm.reset();
                    closeModal();
                    showToast(ipAddress + ' added to active containment block list.');
                    loadLiveDatabase();
                } else {
                    showToast(res.message || 'Failed to block IP.');
                }
            });
        }

        /* ── Simulate Attack Button ── */
        const simulateBtn = document.getElementById('simulate-attack-btn') || document.getElementById('refresh-button');
        if (simulateBtn) {
            simulateBtn.addEventListener('click', async function () {
                simulateBtn.disabled = true;
                try {
                    const res = await fetch('api/simulate_attack.php').then(function (r) { return r.json(); });
                    if (res.status === 'success') {
                        const firstAlert = res.alerts_triggered && res.alerts_triggered[0];
                        showToast(firstAlert
                            ? 'Simulated attack: ' + firstAlert.title + ' (' + firstAlert.alert_uid + ')'
                            : 'Simulated security event ingested.');
                        await loadLiveDatabase();
                    }
                } finally {
                    simulateBtn.disabled = false;
                }
            });
        }

        /* ── User Profile Page Controller ── */
        const profileRoot = document.getElementById('profile-page-root');
        if (profileRoot) {
            (async function initProfilePage() {
                const authWarning = document.getElementById('profile-auth-warning');
                const profileGrid = document.getElementById('profile-content-grid');

                try {
                    const res = await fetch('api/profile.php');
                    const data = await res.json();

                    if (!res.ok || data.status !== 'success' || !data.user) {
                        if (authWarning) authWarning.hidden = false;
                        if (profileGrid) profileGrid.hidden = true;
                        return;
                    }

                    const u = data.user;
                    if (authWarning) authWarning.hidden = true;
                    if (profileGrid) profileGrid.hidden = false;

                    const fullEl = document.getElementById('prof-full-name');
                    const userEl = document.getElementById('prof-username');
                    const emailEl = document.getElementById('prof-email');
                    const roleEl = document.getElementById('prof-role');
                    const statusEl = document.getElementById('prof-status');
                    const lastLoginEl = document.getElementById('prof-last-login');
                    const createdEl = document.getElementById('prof-created-at');
                    const headerNameEl = document.getElementById('prof-header-name');
                    const headerSubEl = document.getElementById('prof-header-sub');
                    const headerAvatarEl = document.getElementById('prof-header-avatar');

                    if (fullEl) fullEl.textContent = u.full_name || u.username;
                    if (userEl) userEl.textContent = u.username;
                    if (emailEl) emailEl.textContent = u.email || (u.username + '@corp.local');
                    if (roleEl) roleEl.textContent = roleLabel(u.role) + ' (' + u.role + ')';
                    if (statusEl) {
                        const rawSt = String(u.status || 'ACTIVE').toUpperCase();
                        const isAct = rawSt === 'ACTIVE' || rawSt === 'ACTIVATED';
                        statusEl.textContent = isAct ? 'ACTIVATED' : 'DEACTIVATED';
                        statusEl.className = 'badge ' + (isAct ? 'badge-state-active' : 'badge-state-inactive');
                    }
                    if (lastLoginEl) lastLoginEl.textContent = u.last_login || 'Current session';
                    if (createdEl) createdEl.textContent = u.created_at || '-';
                    if (headerNameEl) headerNameEl.textContent = u.full_name || u.username;
                    if (headerSubEl) headerSubEl.textContent = (u.email || u.username + '@corp.local') + ' · ' + roleLabel(u.role);
                    if (headerAvatarEl) headerAvatarEl.textContent = (u.full_name || u.username).charAt(0).toUpperCase();

                    // Also sync sidebar account labels to live authenticated user
                    const normRole = (u.role === 'SOC_ANALYST' || u.role === 'ANALYST') ? 'soc' : u.role.toLowerCase();
                    sessionStorage.setItem('miniSiemRole', normRole);
                    sessionStorage.setItem('miniSiemUsername', u.username);
                    sessionStorage.setItem('miniSiemFullName', u.full_name || u.username);
                    document.querySelectorAll('[data-account-name]').forEach(function (el) { el.textContent = u.full_name || u.username; });
                    document.querySelectorAll('[data-account-role]').forEach(function (el) { el.textContent = roleLabel(u.role); });
                    document.querySelectorAll('[data-account-initial]').forEach(function (el) { el.textContent = (u.full_name || u.username).charAt(0).toUpperCase(); });
                    document.querySelectorAll('[data-home-link]').forEach(function (el) { el.setAttribute('href', homeFor(normRole)); });
                } catch (err) {
                    if (authWarning) authWarning.hidden = false;
                    if (profileGrid) profileGrid.hidden = true;
                }

                // Password reveal toggles are bound globally on DOMContentLoaded

                const pwdForm = document.getElementById('change-password-form');
                const pwdStateBadge = document.getElementById('password-save-state');
                if (pwdForm) {
                    pwdForm.addEventListener('input', function () {
                        if (pwdStateBadge) {
                            pwdStateBadge.textContent = 'Not Saved';
                            pwdStateBadge.className = 'badge badge-state-inactive';
                        }
                    });
                    pwdForm.addEventListener('submit', async function (e) {
                        e.preventDefault();
                        const currentPassword = document.getElementById('current-password').value;
                        const newPassword = document.getElementById('new-password').value;
                        const confirmPassword = document.getElementById('confirm-password').value;
                        const msgBox = document.getElementById('password-change-message');
                        const submitBtn = pwdForm.querySelector('button[type="submit"]');

                        if (newPassword.length < 6) {
                            msgBox.textContent = 'Not Saved: New password must be at least 6 characters long.';
                            msgBox.className = 'form-message visible';
                            if (pwdStateBadge) { pwdStateBadge.textContent = 'Not Saved'; pwdStateBadge.className = 'badge badge-state-inactive'; }
                            return;
                        }
                        if (newPassword !== confirmPassword) {
                            msgBox.textContent = 'Not Saved: New password and confirmation do not match.';
                            msgBox.className = 'form-message visible';
                            if (pwdStateBadge) { pwdStateBadge.textContent = 'Not Saved'; pwdStateBadge.className = 'badge badge-state-inactive'; }
                            return;
                        }

                        if (submitBtn) submitBtn.disabled = true;
                        msgBox.textContent = 'Saving credentials...';
                        msgBox.className = 'form-message pending visible';

                        try {
                            const res = await fetch('api/change_password.php', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({
                                    current_password: currentPassword,
                                    new_password: newPassword,
                                    confirm_password: confirmPassword,
                                }),
                            });
                            const result = await res.json();
                            if (res.ok && result.status === 'success') {
                                msgBox.textContent = result.message || 'Saved: Password updated successfully.';
                                msgBox.className = 'form-message success visible';
                                if (pwdStateBadge) { pwdStateBadge.textContent = 'Saved'; pwdStateBadge.className = 'badge badge-state-active'; }
                                pwdForm.reset();
                                showToast('Password saved and recorded in audit trail.');
                            } else {
                                msgBox.textContent = result.message || 'Not Saved: Unable to update password.';
                                msgBox.className = 'form-message visible';
                                if (pwdStateBadge) { pwdStateBadge.textContent = 'Not Saved'; pwdStateBadge.className = 'badge badge-state-inactive'; }
                            }
                        } catch (err) {
                            msgBox.textContent = 'Network error while updating password.';
                            msgBox.className = 'form-message visible';
                        } finally {
                            if (submitBtn) submitBtn.disabled = false;
                        }
                    });
                }
            })();
        }

        /* ── Initial Load & Polling ── */
        renderActiveFilterChips();
        loadLiveDatabase();
        if (
            document.getElementById('overview-alerts-body') ||
            document.getElementById('alerts-table') ||
            document.getElementById('logs-table') ||
            document.getElementById('blocked-ip-table')
        ) {
            window.setInterval(function () {
                if (livePollingEnabled) loadLiveDatabase();
            }, 3000);
        }

        initRegisterForm();
    });

    window.ObsidianSiem = {
        esc,
        showToast,
        openInspector,
        closeInspector,
        sendAlertAction,
        severityBadgeClass,
        statusBadgeClass,
        formatStateLabel,
        pivotButtonHtml,
        roleLabel,
        homeFor,
    };
})();