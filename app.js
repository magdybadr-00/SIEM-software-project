document.addEventListener('DOMContentLoaded', function() {
    const role = sessionStorage.getItem('miniSiemRole');
    const allowedRoles = ['admin', 'manager', 'soc'];
    if (!allowedRoles.includes(role)) {
        window.location.replace('login.html');
        return;
    }

    document.querySelectorAll('*').forEach(function(el) {
        if (el.children.length === 0 && el.textContent.trim() === 'Live MySQL Environment') {
            el.textContent = 'Live MySQL Environment';
        }
    });

    const username = sessionStorage.getItem('miniSiemUsername') || 'Admin';
    document.querySelectorAll('[data-account-name]').forEach(function(element) {
        element.textContent = username;
    });
    document.querySelectorAll('[data-account-initial]').forEach(function(element) {
        element.textContent = username.charAt(0).toUpperCase();
    });
    document.querySelectorAll('[data-profile-username]').forEach(function(element) {
        element.textContent = username;
    });

    function formatUtcTimestamp(date) {
        return [
            date.getUTCFullYear(),
            String(date.getUTCMonth() + 1).padStart(2, '0'),
            String(date.getUTCDate()).padStart(2, '0')
        ].join('-') + ' ' + [
            String(date.getUTCHours()).padStart(2, '0'),
            String(date.getUTCMinutes()).padStart(2, '0'),
            String(date.getUTCSeconds()).padStart(2, '0')
        ].join(':');
    }

    function updateLiveClocks() {
        const now = new Date();
        const timestamp = formatUtcTimestamp(now);
        document.querySelectorAll('[data-live-clock]').forEach(function(clock) {
            clock.textContent = timestamp;
            clock.dateTime = now.toISOString();
        });
    }

    document.querySelectorAll('.page-heading .eyebrow').forEach(function(banner) {
        if (banner.querySelector('[data-live-clock]')) return;
        const separator = document.createElement('span');
        separator.className = 'eyebrow-divider';
        separator.textContent = '/';
        const clock = document.createElement('time');
        clock.dataset.liveClock = '';
        clock.textContent = 'Loading UTC time';
        banner.append(' ', separator, ' ', clock, ' UTC');
    });

    updateLiveClocks();
    window.setInterval(updateLiveClocks, 1000);

    const lastLogin = sessionStorage.getItem('miniSiemLoginAt');
    const lastLoginNode = document.querySelector('[data-profile-last-login]');
    if (lastLoginNode && lastLogin) {
        const parsedLogin = new Date(lastLogin);
        if (!Number.isNaN(parsedLogin.getTime())) {
            lastLoginNode.textContent = formatUtcTimestamp(parsedLogin);
        }
    }

    const demoSecrets = {
        provisioning: 'OBSIDIAN-AGENT-KEY-2026',
        password: 'Stored via Bcrypt in MySQL',
        'api-token': 'API-INGEST-ACTIVE'
    };
    document.querySelectorAll('[data-secret-toggle]').forEach(function(toggle) {
        toggle.addEventListener('click', function() {
            const secretType = toggle.dataset.secretToggle;
            const valueNode = document.querySelector('[data-profile-secret="' + secretType + '"]');
            if (!valueNode || !Object.prototype.hasOwnProperty.call(demoSecrets, secretType)) return;
            const revealed = valueNode.dataset.revealed !== 'true';
            valueNode.textContent = revealed ? demoSecrets[secretType] : '••••••••';
            valueNode.dataset.revealed = String(revealed);
            toggle.textContent = revealed ? 'Mask' : 'Reveal';
            toggle.setAttribute('aria-pressed', String(revealed));
        });
    });

    const timeline = document.getElementById('timeline');
    const tabs = Array.from(document.querySelectorAll('[data-filter]'));
    const globalSearch = document.getElementById('global-search');
    const toast = document.getElementById('toast');
    let activeFilter = 'all';
    let priorityOnly = false;
    let toastTimer;
    let simulationTimer;

    document.querySelectorAll('.logout-link').forEach(function(link) {
        link.addEventListener('click', function(event) {
            event.preventDefault();
            sessionStorage.removeItem('miniSiemRole');
            sessionStorage.removeItem('miniSiemUsername');
            sessionStorage.removeItem('miniSiemLoginAt');
            window.location.assign('login.html');
        });
    });

    function showToast(message) {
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
                const cell = row.cells[Number(filter.dataset.filterColumn)];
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

    function updateCounts() {
        const threatRows = Array.from(document.querySelectorAll('#threat-rows tr[data-searchable]'));
        const openCount = threatRows.filter(function(row) {
            return row.dataset.status === 'open';
        }).length;
        const resolvedCount = threatRows.length - openCount;
        const allEl = document.getElementById('all-count');
        const openEl = document.getElementById('open-count');
        const resolvedEl = document.getElementById('resolved-count');
        const secOpenEl = document.getElementById('secondary-open-count');
        const secResEl = document.getElementById('secondary-resolved-count');
        if (allEl) allEl.textContent = String(threatRows.length);
        if (openEl) openEl.textContent = String(openCount);
        if (resolvedEl) resolvedEl.textContent = String(resolvedCount);
        if (secOpenEl) secOpenEl.textContent = String(openCount);
        if (secResEl) secResEl.textContent = String(resolvedCount);
        applyThreatFilters();
    }

    function applyThreatFilters() {
        const threatRows = Array.from(document.querySelectorAll('#threat-rows tr[data-searchable]'));
        const query = globalSearch ? globalSearch.value.trim().toLowerCase() : '';
        let visibleCount = 0;
        threatRows.forEach(function(row) {
            const statusMatches = activeFilter === 'all' || row.dataset.status === activeFilter;
            const priorityMatches = !priorityOnly || row.dataset.severity === 'critical' || row.dataset.severity === 'high';
            const searchMatches = !query || row.textContent.toLowerCase().includes(query);
            const visible = statusMatches && priorityMatches && searchMatches;
            row.hidden = !visible;
            if (visible) visibleCount += 1;
        });
        const visEl = document.getElementById('visible-threat-count');
        const emptyEl = document.getElementById('threat-empty');
        if (visEl) visEl.textContent = String(visibleCount);
        if (emptyEl) emptyEl.hidden = visibleCount > 0;
    }

    function renderAlertsFromDb(alerts) {
        const threatBody = document.getElementById('threat-rows');
        const alertsTableBody = document.querySelector('#alerts-table tbody');

        if (threatBody && Array.isArray(alerts)) {
            threatBody.innerHTML = '';
            alerts.forEach(function(alert) {
                const isOpen = alert.status === 'OPEN';
                const sevLower = (alert.severity || 'medium').toLowerCase();
                const tr = document.createElement('tr');
                tr.dataset.searchable = '';
                tr.dataset.status = isOpen ? 'open' : 'resolved';
                tr.dataset.severity = sevLower;
                tr.innerHTML =
                    '<td class="table-primary mono">' + escapeHtml(alert.alert_uid) + '</td>' +
                    '<td><strong>' + escapeHtml(alert.title) + '</strong><div class="table-sub">' + escapeHtml(alert.mitre_tactic || '') + ' (AI: ' + escapeHtml(alert.ai_confidence) + '%)</div></td>' +
                    '<td class="mono">' + escapeHtml(alert.source_ip || '-') + '</td>' +
                    '<td><span class="badge badge-' + (sevLower === 'critical' || sevLower === 'high' ? 'danger' : 'warning') + '">' + escapeHtml(alert.severity) + '</span></td>' +
                    '<td><span class="status-badge ' + (isOpen ? 'status-open' : 'status-resolved') + '">' + (isOpen ? '● Open' : '✓ ' + escapeHtml(alert.status)) + '</span></td>' +
                    '<td class="mono">' + escapeHtml(alert.created_at) + '</td>' +
                    '<td>' + (isOpen ? '<button type="button" class="table-action" data-db-resolve="' + escapeHtml(alert.alert_uid) + '">Resolve</button>' : '—') + '</td>';
                threatBody.appendChild(tr);
            });
        }

        if (alertsTableBody && Array.isArray(alerts)) {
            alertsTableBody.innerHTML = '';
            alerts.forEach(function(alert) {
                const isOpen = alert.status === 'OPEN';
                const sevLower = (alert.severity || 'medium').toLowerCase();
                const tr = document.createElement('tr');
                tr.dataset.searchable = '';
                tr.innerHTML =
                    '<td class="table-primary mono">' + escapeHtml(alert.alert_uid) + '</td>' +
                    '<td>' + escapeHtml(alert.title) + '</td>' +
                    '<td class="mono">' + escapeHtml(alert.host || '-') + '</td>' +
                    '<td class="mono">' + escapeHtml(alert.source_ip || '-') + '</td>' +
                    '<td><span class="badge badge-' + (sevLower === 'critical' || sevLower === 'high' ? 'danger' : 'warning') + '">' + escapeHtml(alert.severity) + '</span></td>' +
                    '<td><span class="badge ' + (isOpen ? 'badge-warning' : 'badge-success') + '" data-alert-status>' + escapeHtml(alert.status) + '</span></td>' +
                    '<td>' + (isOpen ? '<button type="button" class="table-action" data-db-resolve="' + escapeHtml(alert.alert_uid) + '">Resolve</button>' : 'Closed') + '</td>';
                alertsTableBody.appendChild(tr);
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
                    showToast('Alert ' + uid + ' confirmed & resolved in MySQL.');
                    loadDashboardData();
                }
            });
        });

        updateCounts();
        refreshTable(document.getElementById('alerts-table'));
    }

    function renderBlockedIpsFromDb(blockedList) {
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
                '<td class="mono">' + escapeHtml(item.created_at || 'Live') + '</td>' +
                '<td>' + escapeHtml(item.blocked_by) + '</td>' +
                '<td><span class="badge ' + (isManual ? 'badge-warning' : 'badge-danger') + '">' + (isManual ? 'Manual' : 'AI Auto-Pilot') + '</span></td>' +
                '<td><button type="button" class="table-action" data-db-unblock="' + escapeHtml(item.ip_address) + '">Unblock</button></td>';
            tableBody.appendChild(tr);
        });

        const blockedEl = document.getElementById('blocked-count');
        const manualEl = document.getElementById('manual-count');
        if (blockedEl) blockedEl.textContent = String(activeCount);
        if (manualEl) manualEl.textContent = String(manualCount);

        tableBody.querySelectorAll('[data-db-unblock]').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                const ip = btn.dataset.dbUnblock;
                const res = await sendAlertAction({
                    action: 'UNBLOCK_IP',
                    ip_address: ip
                });
                if (res.status === 'success') {
                    showToast(ip + ' unblocked in MySQL.');
                    loadDashboardData();
                }
            });
        });

        refreshTable(document.getElementById('blocked-ip-table'));
    }

    function renderAuditTimelineFromDb(auditTrail) {
        if (!timeline || !Array.isArray(auditTrail)) return;
        timeline.innerHTML = '';
        auditTrail.slice(0, 8).forEach(function(entry) {
            const isAiBlock = entry.action_type === 'AUTO_BLOCK_IP';
            const article = document.createElement('article');
            article.className = 'timeline-event';
            article.dataset.searchable = '';
            article.innerHTML =
                '<span class="timeline-marker ' + (isAiBlock ? 'marker-high' : 'marker-low') + '"></span>' +
                '<div class="timeline-body">' +
                '<div class="event-top"><strong>' + escapeHtml(entry.action_type) + ' (' + escapeHtml(entry.actor) + ')</strong><time>' + escapeHtml(entry.created_at) + '</time></div>' +
                '<p>' + escapeHtml(entry.details) + '</p>' +
                '<span class="event-impact ' + (isAiBlock ? 'impact-high' : 'impact-low') + '">' + (isAiBlock ? 'AI AUTONOMOUS RESPONSE' : 'AUDIT LOG') + '</span>' +
                '</div>';
            timeline.appendChild(article);
        });
        renderSecondaryTimeline();
    }

    function renderLogsFromDb(logs) {
        const authTableBody = document.querySelector('#auth-logs-table tbody');
        if (!authTableBody || !Array.isArray(logs)) return;
        authTableBody.innerHTML = '';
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
            authTableBody.appendChild(tr);
        });
        refreshTable(document.getElementById('auth-logs-table'));
    }

    async function loadDashboardData() {
        try {
            const response = await fetch('api/dashboard_data.php');
            const data = await response.json();
            if (data.status !== 'success') return;

            const m = data.metrics || {};
            const activeThreatsEl = document.getElementById('active-threats');
            if (activeThreatsEl) activeThreatsEl.textContent = String(m.open_alerts ?? 0);

            const openMetric = document.querySelector('[data-alert-metric="open"]');
            const resolvedMetric = document.querySelector('[data-alert-metric="resolved-today"]');
            if (openMetric) openMetric.textContent = String(m.open_alerts ?? 0);
            if (resolvedMetric) resolvedMetric.textContent = String(m.resolved_today ?? 0);

            renderAlertsFromDb(data.alerts || []);
            renderBlockedIpsFromDb(data.blocked_ips || []);
            renderAuditTimelineFromDb(data.audit_trail || []);
            renderLogsFromDb(data.logs || []);
        } catch (error) {
            console.error('Dashboard fetch error:', error);
        }
    }

    async function triggerLiveAttackSimulation() {
        try {
            const response = await fetch('api/simulate_attack.php');
            const res = await response.json();
            if (res.status === 'success') {
                if (res.autonomous_actions && res.autonomous_actions.length > 0) {
                    showToast('🚨 ' + res.autonomous_actions[0]);
                } else if (res.alerts_triggered && res.alerts_triggered.length > 0) {
                    showToast('⚠️ Alert detected: ' + res.alerts_triggered[0].title);
                }
                await loadDashboardData();
            }
        } catch (error) {
            console.error('Simulation error:', error);
        }
    }

    tabs.forEach(function(tab) {
        tab.addEventListener('click', function() {
            activeFilter = tab.dataset.filter;
            tabs.forEach(function(otherTab) {
                const isActive = otherTab === tab;
                otherTab.classList.toggle('active', isActive);
                otherTab.setAttribute('aria-selected', String(isActive));
            });
            applyThreatFilters();
        });
    });

    const priorityButton = document.getElementById('severity-filter');
    if (priorityButton) {
        priorityButton.addEventListener('click', function() {
            priorityOnly = !priorityOnly;
            priorityButton.classList.toggle('active', priorityOnly);
            applyThreatFilters();
        });
    }

    if (globalSearch) {
        globalSearch.addEventListener('input', applyThreatFilters);
        globalSearch.addEventListener('keydown', function(event) {
            if (event.key === 'Escape') {
                globalSearch.value = '';
                applyThreatFilters();
                globalSearch.blur();
            }
        });
    }

    const viewNames = {
        dashboard: 'Dashboard',
        vulnerabilities: 'Vulnerabilities',
        incidents: 'Incidents',
        'authentication-logs': 'Authentication logs',
        'security-alerts': 'Security alerts',
        'blocked-ips': 'Blocked IPs',
        'operator-profile': 'Operator profile',
        compliance: 'Compliance',
        settings: 'Settings'
    };

    function showView(viewName) {
        if (!viewNames[viewName]) return;
        document.querySelectorAll('.view-panel').forEach(function(panel) {
            const active = panel.dataset.view === viewName;
            panel.hidden = !active;
            panel.classList.toggle('active', active);
        });
        document.querySelectorAll('[data-view-link]').forEach(function(link) {
            const active = link.dataset.viewLink === viewName && link.classList.contains('nav-link');
            link.classList.toggle('active', active);
            if (link.classList.contains('nav-link')) {
                if (active) link.setAttribute('aria-current', 'page');
                else link.removeAttribute('aria-current');
            }
        });
        const breadcrumb = document.getElementById('view-breadcrumb');
        if (breadcrumb) breadcrumb.textContent = viewNames[viewName];
        if (viewName === 'incidents') renderSecondaryTimeline();
        closeMobileNavigation();
    }

    const alertsShortcut = document.getElementById('alerts-shortcut');
    if (alertsShortcut) {
        alertsShortcut.addEventListener('click', function() {
            showView('security-alerts');
        });
    }

    document.querySelectorAll('[data-view-link]').forEach(function(link) {
        link.addEventListener('click', function(event) {
            event.preventDefault();
            const viewName = link.dataset.viewLink;
            showView(viewName);
            if (link.matches('a')) history.replaceState(null, '', '#' + viewName);
        });
    });

    function closeMobileNavigation() {
        const sidebar = document.getElementById('sidebar');
        const scrim = document.getElementById('mobile-scrim');
        const menu = document.getElementById('mobile-menu');
        if (!sidebar || !scrim || !menu) return;
        const wasOpen = sidebar.classList.contains('open');
        sidebar.classList.remove('open');
        scrim.classList.remove('open');
        menu.setAttribute('aria-expanded', 'false');
        sidebar.inert = window.matchMedia('(max-width: 850px)').matches;
        if (wasOpen) menu.focus();
    }

    const mobileMenu = document.getElementById('mobile-menu');
    const sidebar = document.getElementById('sidebar');
    const mobileScrim = document.getElementById('mobile-scrim');
    if (mobileMenu && sidebar && mobileScrim) {
        sidebar.inert = window.matchMedia('(max-width: 850px)').matches;
        mobileMenu.addEventListener('click', function() {
            const open = sidebar.classList.toggle('open');
            mobileScrim.classList.toggle('open', open);
            mobileMenu.setAttribute('aria-expanded', String(open));
            sidebar.inert = !open && window.matchMedia('(max-width: 850px)').matches;
        });
        mobileScrim.addEventListener('click', closeMobileNavigation);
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

    const modal = document.getElementById('block-ip-modal');
    const blockForm = document.getElementById('block-ip-form');
    const closeModalButtons = document.querySelectorAll('[data-close-modal]');
    const openModalButton = document.querySelector('[data-open-modal]');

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
            const ipInput = modal.querySelector('[name="ip"]');
            if (ipInput) ipInput.focus();
        });
        closeModalButtons.forEach(function(button) {
            button.addEventListener('click', closeModal);
        });
        modal.addEventListener('click', function(event) {
            if (event.target === modal) closeModal();
        });
    }

    if (blockForm) {
        blockForm.addEventListener('submit', async function(event) {
            event.preventDefault();
            const ipAddress = blockForm.elements.ip.value.trim();
            const reason = blockForm.elements.reason.value.trim();
            const validIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ipAddress);

            if (!validIp || !reason) {
                showToast('Please enter a valid IPv4 address and reason.');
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
                    message: 'Manual block triggered: UNION SELECT ' + reason
                })
            });

            blockForm.reset();
            closeModal();
            showToast(ipAddress + ' blocked and saved to MySQL.');
            loadDashboardData();
        });
    }

    function renderSecondaryTimeline() {
        const secondary = document.getElementById('secondary-timeline');
        if (!secondary || !timeline) return;
        secondary.replaceChildren.apply(secondary, Array.from(timeline.children).map(function(event) {
            return event.cloneNode(true);
        }));
    }

    function setSimulationEnabled(enabled) {
        window.clearInterval(simulationTimer);
        simulationTimer = null;
        if (enabled) {
            simulationTimer = window.setInterval(triggerLiveAttackSimulation, 8000);
        }
    }

    const simToggle = document.getElementById('simulation-toggle');
    if (simToggle) {
        simToggle.checked = false;
        simToggle.addEventListener('change', function(event) {
            setSimulationEnabled(event.target.checked);
            if (event.target.checked) {
                triggerLiveAttackSimulation();
                showToast('Live AI attack simulation started (every 8s).');
            } else {
                showToast('Live AI attack simulation paused.');
            }
        });
    }

    const refreshBtn = document.getElementById('refresh-button');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', function() {
            triggerLiveAttackSimulation();
        });
    }

    const initialView = window.location.hash.slice(1);
    if (viewNames[initialView]) showView(initialView);
    loadDashboardData();
});