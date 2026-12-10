document.addEventListener('DOMContentLoaded', function() {
    const loginForm = document.getElementById('login-form');

    function homeFor(r) {
        return r === 'admin'   ? 'index.html'
             : r === 'manager' ? 'manager-dashboard.html'
             : r === 'soc'     ? 'soc-dashboard.html'
             : 'login.html';
    }

    if (loginForm) {
        loginForm.addEventListener('submit', async function(event) {
            event.preventDefault();
            event.stopImmediatePropagation();

            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value;
            const message = document.getElementById('login-message');
            const submitBtn = loginForm.querySelector('button[type="submit"]');

            if (message) {
                message.textContent = 'Authenticating with MySQL...';
                message.className = 'form-message visible';
            }
            if (submitBtn) submitBtn.disabled = true;

            try {
                const response = await fetch('api/login.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });

                const result = await response.json();

                if (response.ok && result.status === 'success') {
                    const normalizedRole = result.user.role === 'SOC_ANALYST' || result.user.role === 'ANALYST'
                        ? 'soc'
                        : result.user.role.toLowerCase();

                    sessionStorage.setItem('miniSiemRole', normalizedRole);
                    sessionStorage.setItem('miniSiemUsername', result.user.username);
                    sessionStorage.setItem('miniSiemFullName', result.user.full_name || result.user.username);
                    sessionStorage.setItem('miniSiemLoginAt', new Date().toISOString());

                    if (message) {
                        message.textContent = 'Access granted. Redirecting...';
                        message.className = 'form-message success visible';
                    }

                    const targetPage = homeFor(normalizedRole);
                    window.location.assign(targetPage);
                } else {
                    if (message) {
                        message.textContent = result.message || 'Invalid username or password.';
                        message.className = 'form-message error visible';
                    }
                    if (submitBtn) submitBtn.disabled = false;
                }
            } catch (err) {
                if (message) {
                    message.textContent = 'Server connection error. Make sure Apache & MySQL are running.';
                    message.className = 'form-message error visible';
                }
                if (submitBtn) submitBtn.disabled = false;
            }
        }, true);

        return;
    }

    const role = sessionStorage.getItem('miniSiemRole');
    const sessionUser = sessionStorage.getItem('miniSiemUsername');
    const accessLevel = document.body.dataset.access;

    if (accessLevel && (!role || !sessionUser)) {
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

    const username = sessionUser || 'Admin';
    document.querySelectorAll('[data-account-name]').forEach(function(element) {
        element.textContent = username;
    });
    document.querySelectorAll('[data-account-initial]').forEach(function(element) {
        element.textContent = username.charAt(0).toUpperCase();
    });

    document.querySelectorAll('.logout-link').forEach(function(link) {
        link.addEventListener('click', function(event) {
            event.preventDefault();
            sessionStorage.removeItem('miniSiemRole');
            sessionStorage.removeItem('miniSiemUsername');
            sessionStorage.removeItem('miniSiemFullName');
            sessionStorage.removeItem('miniSiemLoginAt');
            window.location.assign('login.html');
        });
    });

    const menuButton = document.querySelector('.mobile-menu');
    const sidebar = document.querySelector('.sidebar');
    const scrim = document.querySelector('.mobile-scrim');
    function closeMenu() {
        const wasOpen = sidebar && sidebar.classList.contains('open');
        if (sidebar) sidebar.classList.remove('open');
        if (scrim) scrim.classList.remove('open');
        if (menuButton) menuButton.setAttribute('aria-expanded', 'false');
        if (sidebar) sidebar.inert = window.matchMedia('(max-width: 850px)').matches;
        if (wasOpen && menuButton) menuButton.focus();
    }
    if (menuButton && sidebar && scrim) {
        sidebar.inert = window.matchMedia('(max-width: 850px)').matches;
        menuButton.addEventListener('click', function() {
            const isOpen = sidebar.classList.toggle('open');
            scrim.classList.toggle('open', isOpen);
            menuButton.setAttribute('aria-expanded', String(isOpen));
            sidebar.inert = !isOpen && window.matchMedia('(max-width: 850px)').matches;
        });
        scrim.addEventListener('click', closeMenu);
    }

    let toastTimer;
    function showToast(message) {
        const toast = document.getElementById('toast');
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add('visible');
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function() {
            toast.classList.remove('visible');
        }, 3000);
    }

    function escapeHtml(value) {
        const div = document.createElement('div');
        div.textContent = value == null ? '' : String(value);
        return div.innerHTML;
    }

    function refreshTable(table) {
        if (!table) return;
        const search = Array.from(document.querySelectorAll('[data-search-input]')).find(function(input) {
            return input.dataset.searchInput === '#' + table.id;
        });
        const query = search ? search.value.trim().toLowerCase() : '';
        const filters = Array.from(document.querySelectorAll('[data-table-filter]')).filter(function(filter) {
            return filter.dataset.tableFilter === '#' + table.id && filter.value;
        });
        const rows = Array.from(table.querySelectorAll('tbody tr[data-searchable]'));
        let visibleRows = 0;

        rows.forEach(function(row) {
            const matchesSearch = !query || row.textContent.toLowerCase().includes(query);
            const matchesFilters = filters.every(function(filter) {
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

    document.querySelectorAll('[data-search-input]').forEach(function(input) {
        input.addEventListener('input', function() {
            refreshTable(document.querySelector(input.dataset.searchInput));
        });
    });

    document.querySelectorAll('[data-table-filter]').forEach(function(filter) {
        filter.addEventListener('change', function() {
            refreshTable(document.querySelector(filter.dataset.tableFilter));
        });
    });

    async function sendAlertAction(payload) {
        try {
            const response = await fetch('api/alert_action.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            return await response.json();
        } catch (error) {
            return { status: 'error', message: error.message };
        }
    }

    function renderAlerts(alerts) {
        const alertsTableBody = document.querySelector('#alerts-table tbody');
        const threatRowsBody = document.getElementById('threat-rows');

        if (alertsTableBody && Array.isArray(alerts)) {
            alertsTableBody.innerHTML = '';
            alerts.forEach(function(alert) {
                const isOpen = alert.status === 'OPEN';
                const sev = (alert.severity || 'MEDIUM').toLowerCase();
                const tr = document.createElement('tr');
                tr.dataset.searchable = '';
                tr.innerHTML =
                    '<td class="table-primary mono">' + escapeHtml(alert.alert_uid) + '</td>' +
                    '<td><strong>' + escapeHtml(alert.title) + '</strong><div style="font-size:0.8em;opacity:0.75;">' + escapeHtml(alert.mitre_tactic || '') + ' (AI: ' + escapeHtml(alert.ai_confidence) + '%)</div></td>' +
                    '<td class="mono">' + escapeHtml(alert.host || '-') + '</td>' +
                    '<td class="mono">' + escapeHtml(alert.source_ip || '-') + '</td>' +
                    '<td><span class="badge ' + (sev === 'critical' || sev === 'high' ? 'badge-danger' : 'badge-warning') + '">' + escapeHtml(alert.severity) + '</span></td>' +
                    '<td><span class="badge ' + (isOpen ? 'badge-warning' : 'badge-success') + '" data-alert-status>' + escapeHtml(alert.status) + '</span></td>' +
                    '<td>' + (isOpen ? '<button type="button" class="table-action" data-db-resolve="' + escapeHtml(alert.alert_uid) + '">Resolve</button>' : 'Resolved') + '</td>';
                alertsTableBody.appendChild(tr);
            });
            refreshTable(document.getElementById('alerts-table'));
        }

        if (threatRowsBody && Array.isArray(alerts)) {
            threatRowsBody.innerHTML = '';
            alerts.forEach(function(alert) {
                const isOpen = alert.status === 'OPEN';
                const sev = (alert.severity || 'MEDIUM').toLowerCase();
                const tr = document.createElement('tr');
                tr.dataset.searchable = '';
                tr.innerHTML =
                    '<td class="table-primary mono">' + escapeHtml(alert.alert_uid) + '</td>' +
                    '<td>' + escapeHtml(alert.title) + '</td>' +
                    '<td class="mono">' + escapeHtml(alert.source_ip || '-') + '</td>' +
                    '<td><span class="badge ' + (sev === 'critical' || sev === 'high' ? 'badge-danger' : 'badge-warning') + '">' + escapeHtml(alert.severity) + '</span></td>' +
                    '<td><span class="badge ' + (isOpen ? 'badge-warning' : 'badge-success') + '">' + escapeHtml(alert.status) + '</span></td>' +
                    '<td class="mono">' + escapeHtml(alert.created_at) + '</td>' +
                    '<td>' + (isOpen ? '<button type="button" class="table-action" data-db-resolve="' + escapeHtml(alert.alert_uid) + '">Resolve</button>' : '—') + '</td>';
                threatRowsBody.appendChild(tr);
            });
        }

        document.querySelectorAll('[data-db-resolve]').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                const uid = btn.dataset.dbResolve;
                const res = await sendAlertAction({
                    action: 'UPDATE_ALERT_STATUS',
                    alert_uid: uid,
                    status: 'CONFIRMED'
                });
                if (res.status === 'success') {
                    showToast('Alert ' + uid + ' marked as resolved in MySQL.');
                    loadLiveDatabase();
                }
            });
        });

        const openCount = alerts.filter(a => a.status === 'OPEN').length;
        const highCount = alerts.filter(a => a.status === 'OPEN' && (a.severity === 'HIGH' || a.severity === 'CRITICAL')).length;
        const resolvedCount = alerts.filter(a => a.status !== 'OPEN').length;

        const openEl = document.querySelector('[data-alert-metric="open"]');
        const highEl = document.querySelector('[data-alert-metric="high"]');
        const resEl = document.querySelector('[data-alert-metric="resolved-today"]');
        if (openEl) openEl.textContent = String(openCount);
        if (highEl) highEl.textContent = String(highCount);
        if (resEl) resEl.textContent = String(resolvedCount);
    }

    function renderBlockedIps(blockedList) {
        const tableBody = document.querySelector('#blocked-ip-table tbody');
        if (!tableBody || !Array.isArray(blockedList)) return;

        tableBody.innerHTML = '';
        let activeCount = 0;
        let manualCount = 0;

        blockedList.forEach(function(item) {
            if (item.status !== 'ACTIVE') return;
            activeCount += 1;
            const isManual = item.blocked_by !== 'AI_AUTOPILOT';
            if (isManual) manualCount += 1;

            const tr = document.createElement('tr');
            tr.dataset.searchable = '';
            if (isManual) tr.dataset.manual = '';
            tr.innerHTML =
                '<td class="table-primary mono">' + escapeHtml(item.ip_address) + '</td>' +
                '<td>' + escapeHtml(item.reason) + '</td>' +
                '<td class="mono">' + escapeHtml(item.created_at || 'Active') + '</td>' +
                '<td>' + escapeHtml(item.blocked_by) + '</td>' +
                '<td><span class="badge ' + (isManual ? 'badge-warning' : 'badge-danger') + '">' + (isManual ? 'Manual' : 'AI Auto-Pilot') + '</span></td>' +
                '<td><button type="button" class="table-action" data-db-unblock="' + escapeHtml(item.ip_address) + '">Unblock</button></td>';
            tableBody.appendChild(tr);
        });

        const blockedCountEl = document.getElementById('blocked-count');
        const manualCountEl = document.getElementById('manual-count');
        if (blockedCountEl) blockedCountEl.textContent = String(activeCount);
        if (manualCountEl) manualCountEl.textContent = String(manualCount);

        tableBody.querySelectorAll('[data-db-unblock]').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                const ip = btn.dataset.dbUnblock;
                const res = await sendAlertAction({
                    action: 'UNBLOCK_IP',
                    ip_address: ip
                });
                if (res.status === 'success') {
                    showToast(ip + ' unblocked in MySQL.');
                    loadLiveDatabase();
                }
            });
        });

        refreshTable(document.getElementById('blocked-ip-table'));
    }

    function renderLogs(logs) {
        const logsBody = document.querySelector('#logs-table tbody') || document.querySelector('#auth-logs-table tbody');
        if (!logsBody || !Array.isArray(logs)) return;

        logsBody.innerHTML = '';
        logs.forEach(function(log) {
            const tr = document.createElement('tr');
            tr.dataset.searchable = '';
            tr.innerHTML =
                '<td class="mono">' + escapeHtml(log.event_time) + '</td>' +
                '<td class="mono">' + escapeHtml(log.host) + '</td>' +
                '<td class="mono">' + escapeHtml(log.source_ip) + '</td>' +
                '<td>' + escapeHtml(log.username) + '</td>' +
                '<td><span class="badge ' + (log.log_level === 'CRITICAL' || log.log_level === 'ERROR' ? 'badge-danger' : 'badge-success') + '">' + escapeHtml(log.log_level) + '</span></td>' +
                '<td class="mono">' + escapeHtml(log.message) + '</td>';
            logsBody.appendChild(tr);
        });
        refreshTable(logsBody.closest('table'));
    }

    function renderAuditTrail(auditList) {
        const auditBody = document.querySelector('#audit-table tbody');
        const timeline = document.getElementById('timeline');

        if (auditBody && Array.isArray(auditList)) {
            auditBody.innerHTML = '';
            auditList.forEach(function(entry) {
                const tr = document.createElement('tr');
                tr.dataset.searchable = '';
                tr.innerHTML =
                    '<td class="mono">' + escapeHtml(entry.created_at) + '</td>' +
                    '<td>' + escapeHtml(entry.actor) + '</td>' +
                    '<td><span class="badge badge-warning">' + escapeHtml(entry.action_type) + '</span></td>' +
                    '<td>' + escapeHtml(entry.details) + '</td>';
                auditBody.appendChild(tr);
            });
            refreshTable(document.getElementById('audit-table'));
        }

        if (timeline && Array.isArray(auditList)) {
            timeline.innerHTML = '';
            auditList.slice(0, 8).forEach(function(entry) {
                const isAi = entry.action_type === 'AUTO_BLOCK_IP';
                const article = document.createElement('article');
                article.className = 'timeline-event';
                article.innerHTML =
                    '<span class="timeline-marker ' + (isAi ? 'marker-high' : 'marker-low') + '"></span>' +
                    '<div class="timeline-body">' +
                    '<div class="event-top"><strong>' + escapeHtml(entry.action_type) + ' (' + escapeHtml(entry.actor) + ')</strong><time>' + escapeHtml(entry.created_at) + '</time></div>' +
                    '<p>' + escapeHtml(entry.details) + '</p>' +
                    '</div>';
                timeline.appendChild(article);
            });
        }
    }

    async function loadLiveDatabase() {
        try {
            const response = await fetch('api/dashboard_data.php');
            const data = await response.json();
            if (data.status !== 'success') return;

            renderAlerts(data.alerts || []);
            renderBlockedIps(data.blocked_ips || []);
            renderLogs(data.logs || []);
            renderAuditTrail(data.audit_trail || []);
        } catch (err) {
            console.error('Database sync error:', err);
        }
    }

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
        openModalButton.addEventListener('click', function() {
            modal.classList.add('open');
            modal.setAttribute('aria-hidden', 'false');
            modal.inert = false;
        });
        closeModalButtons.forEach(function(btn) {
            btn.addEventListener('click', closeModal);
        });
    }

    if (blockForm) {
        blockForm.addEventListener('submit', async function(event) {
            event.preventDefault();
            const ipAddress = blockForm.elements.ip.value.trim();
            const reason = blockForm.elements.reason.value.trim();
            const validIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ipAddress);

            if (!validIp || !reason) {
                showToast('Enter a valid IPv4 address and reason.');
                return;
            }

            await fetch('api/ingest.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    host: 'firewall-manual',
                    source_ip: ipAddress,
                    username: username,
                    event_dataset: 'manual.block',
                    log_level: 'CRITICAL',
                    message: 'Manual block: UNION SELECT ' + reason
                })
            });

            blockForm.reset();
            closeModal();
            showToast(ipAddress + ' blocked and saved to MySQL.');
            loadLiveDatabase();
        });
    }

    const simulateBtn = document.getElementById('simulate-attack-btn') || document.getElementById('refresh-button');
    if (simulateBtn) {
        simulateBtn.addEventListener('click', async function() {
            const res = await fetch('api/simulate_attack.php').then(r => r.json());
            if (res.status === 'success') {
                showToast('Simulated attack processed by AI Engine.');
                loadLiveDatabase();
            }
        });
    }

    loadLiveDatabase();
    const registerForm = document.getElementById('register-form');
    if (registerForm) {
        registerForm.addEventListener('submit', async function(event) {
            event.preventDefault();
            const fullName = (document.getElementById('full-name') || document.getElementById('fullname') || {}).value?.trim() || '';
            const username = (document.getElementById('username') || {}).value?.trim() || '';
            const email    = (document.getElementById('email') || {}).value?.trim() || '';
            const password = (document.getElementById('password') || {}).value || '';
            const role     = (document.getElementById('role') || {}).value || 'SOC_ANALYST';
            const msgBox   = document.getElementById('register-message') || document.getElementById('login-message');

            try {
                const res = await fetch('api/register.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ full_name: fullName, username, email, password, role })
                });
                const result = await res.json();
                if (res.ok && result.status === 'success') {
                    if (msgBox) {
                        msgBox.textContent = result.message;
                        msgBox.className = 'form-message success visible';
                    }
                    setTimeout(() => window.location.assign('login.html'), 1000);
                } else if (msgBox) {
                    msgBox.textContent = result.message || 'Registration failed.';
                    msgBox.className = 'form-message error visible';
                }
            } catch (err) {
                if (msgBox) {
                    msgBox.textContent = 'Server connection error.';
                    msgBox.className = 'form-message error visible';
                }
            }
        });
    }
});