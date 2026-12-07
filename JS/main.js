(function() {
    const DEFAULT_USERS = [
        { username: 'admin', fullName: 'System Administrator', email: 'admin@corp.local', role: 'admin', password: '123', status: 'Active', lastLogin: '2026-10-20 17:03:11' },
        { username: 'manager', fullName: 'Operations Manager', email: 'manager@corp.local', role: 'manager', password: '123', status: 'Active', lastLogin: '2026-10-20 09:14:52' },
        { username: 'soc', fullName: 'Primary SOC Analyst', email: 'soc@corp.local', role: 'soc', password: '123', status: 'Active', lastLogin: '2026-10-20 14:22:01' },
        { username: 'saliem', fullName: 'Saliem Abuljubien', email: 'saliem@corp.local', role: 'soc', password: '123', status: 'Active', lastLogin: '2026-10-20 14:22:01' },
        { username: 'analyst_02', fullName: 'Ahmed Karim', email: 'ahmed@corp.local', role: 'soc', password: '123', status: 'Inactive', lastLogin: '2026-10-15 11:09:44' },
        { username: 'analyst_03', fullName: 'Nour El-Sayed', email: 'nour@corp.local', role: 'soc', password: '123', status: 'Active', lastLogin: '2026-10-20 08:55:33' }
    ];

    function getSiemUsers() {
        try {
            const raw = localStorage.getItem('siem_users');
            if (raw) {
                const parsed = JSON.parse(raw);
                if (Array.isArray(parsed) && parsed.length > 0) return parsed;
            }
        } catch (e) {}
        localStorage.setItem('siem_users', JSON.stringify(DEFAULT_USERS));
        return DEFAULT_USERS;
    }

    function saveSiemUsers(users) {
        localStorage.setItem('siem_users', JSON.stringify(users));
    }

    const DEFAULT_AUDIT_LOGS = [
        { timestamp: '2026-10-20 17:03:11', actor: 'admin', role: 'admin', action: 'LOGIN', resource: 'SIEM Console', result: 'Success' },
        { timestamp: '2026-10-20 16:58:44', actor: 'admin', role: 'admin', action: 'RULE_DISABLE', resource: 'DNS tunnelling pattern', result: 'Success' },
        { timestamp: '2026-10-20 16:55:02', actor: 'admin', role: 'admin', action: 'CONFIG_UPDATE', resource: 'Alert threshold → 500/hr', result: 'Success' },
        { timestamp: '2026-10-20 14:22:01', actor: 'saliem', role: 'soc', action: 'LOGIN', resource: 'SOC Dashboard', result: 'Success' },
        { timestamp: '2026-10-20 14:23:00', actor: 'saliem', role: 'soc', action: 'ALERT_CLASSIFY', resource: 'ALT-501 → True Positive', result: 'Success' },
        { timestamp: '2026-10-20 12:55:10', actor: 'saliem', role: 'soc', action: 'ALERT_CLASSIFY', resource: 'ALT-503 → False Positive', result: 'Success' },
        { timestamp: '2026-10-20 09:14:52', actor: 'manager', role: 'manager', action: 'LOGIN', resource: 'Manager Dashboard', result: 'Success' },
        { timestamp: '2026-10-20 09:18:30', actor: 'manager', role: 'manager', action: 'REPORT_GENERATE', resource: 'Weekly Security Report', result: 'Success' },
        { timestamp: '2026-10-20 09:20:05', actor: 'manager', role: 'manager', action: 'ALERT_ASSIGN', resource: 'ALT-502 → saliem', result: 'Success' },
        { timestamp: '2026-10-20 08:01:14', actor: 'admin', role: 'admin', action: 'USER_CREATE', resource: 'analyst_03 (SOC Analyst)', result: 'Success' },
        { timestamp: '2026-10-19 23:30:02', actor: 'admin', role: 'admin', action: 'SOURCE_EDIT', resource: 'Cisco AnyConnect VPN', result: 'Warning' },
        { timestamp: '2026-10-19 22:45:11', actor: 'unknown', role: '—', action: 'LOGIN_FAIL', resource: 'SIEM Console', result: 'Failed' },
        { timestamp: '2026-10-19 18:10:55', actor: 'admin', role: 'admin', action: 'CONFIG_UPDATE', resource: 'Retention policy → 30 d hot', result: 'Success' }
    ];

    function getAuditLogs() {
        try {
            const raw = localStorage.getItem('siem_audit_trail');
            if (raw) {
                const parsed = JSON.parse(raw);
                if (Array.isArray(parsed) && parsed.length > 0) return parsed;
            }
        } catch (e) {}
        localStorage.setItem('siem_audit_trail', JSON.stringify(DEFAULT_AUDIT_LOGS));
        return DEFAULT_AUDIT_LOGS;
    }

    function logAudit(actor, role, action, resource, result) {
        const pad = function(n) { return String(n).padStart(2, '0'); };
        const now = new Date();
        const timestamp = now.getUTCFullYear() + '-' + pad(now.getUTCMonth()+1) + '-' + pad(now.getUTCDate()) + ' ' + pad(now.getUTCHours()) + ':' + pad(now.getUTCMinutes()) + ':' + pad(now.getUTCSeconds());
        
        const logs = getAuditLogs();
        logs.unshift({
            timestamp: timestamp,
            actor: actor || 'unknown',
            role: role || '—',
            action: action,
            resource: resource,
            result: result || 'Success'
        });
        if (logs.length > 250) logs.pop();
        localStorage.setItem('siem_audit_trail', JSON.stringify(logs));
    }

    window.SiemAuth = {
        getUsers: getSiemUsers,
        saveUsers: saveSiemUsers
    };

    window.SiemAudit = {
        getLogs: getAuditLogs,
        log: logAudit
    };
})();

document.addEventListener('DOMContentLoaded', function() {
    const basePath = window.location.pathname.indexOf('/pages/') !== -1 ? '../' : '';
    const loginForm = document.getElementById('login-form');
    const getSiemUsers = window.SiemAuth.getUsers;
    const saveSiemUsers = window.SiemAuth.saveUsers;
    const logAudit = window.SiemAudit.log;

    if (loginForm) {
        loginForm.addEventListener('submit', function(event) {
            event.preventDefault();

            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value;
            const message = document.getElementById('login-message');
            message.textContent = '';
            message.classList.remove('visible');

            const users = getSiemUsers();
            const account = users.find(function(u) {
                return u.username.toLowerCase() === username.toLowerCase();
            });

            if (!account || account.password !== password) {
                logAudit(username || 'unknown', '—', 'LOGIN_FAIL', 'SIEM Console (' + (username || 'unknown') + ')', 'Failed');
                message.textContent = 'Those credentials do not match an account. Please try again.';
                message.classList.add('visible');
                return;
            }

            if (account.status === 'Inactive') {
                logAudit(account.username, account.role, 'LOGIN_BLOCK', 'Disabled account login rejected', 'Blocked');
                message.textContent = 'This account has been disabled by an administrator. Access is denied.';
                message.classList.add('visible');
                return;
            }

            // Record login timestamp
            const now = new Date();
            const pad = function(n) { return String(n).padStart(2, '0'); };
            account.lastLogin = now.getUTCFullYear() + '-' + pad(now.getUTCMonth()+1) + '-' + pad(now.getUTCDate()) + ' ' + pad(now.getUTCHours()) + ':' + pad(now.getUTCMinutes()) + ':' + pad(now.getUTCSeconds());
            saveSiemUsers(users);

            var dest = account.role === 'admin' ? 'index.html'
                     : account.role === 'manager' ? 'manager-dashboard.html'
                     : account.role === 'soc' ? 'soc-dashboard.html'
                     : 'no-access.html';
            var destName = account.role === 'admin' ? 'SIEM Console'
                         : account.role === 'manager' ? 'Manager Dashboard'
                         : 'SOC Dashboard';

            logAudit(account.username, account.role, 'LOGIN', destName, 'Success');

            sessionStorage.setItem('miniSiemRole', account.role);
            sessionStorage.setItem('miniSiemUsername', account.username);
            sessionStorage.setItem('miniSiemLoginAt', new Date().toISOString());
            window.location.assign(basePath + dest);
        });

        loginForm.querySelectorAll('input').forEach(function(input) {
            input.addEventListener('input', function() {
                const message = document.getElementById('login-message');
                message.textContent = '';
                message.classList.remove('visible');
            });
        });
    }

    const role = sessionStorage.getItem('miniSiemRole');
    const sessionUser = sessionStorage.getItem('miniSiemUsername');
    const accessLevel = document.body.dataset.access;

    if (role && sessionUser) {
        const allUsers = getSiemUsers();
        const activeAcc = allUsers.find(function(u) {
            return u.username.toLowerCase() === sessionUser.toLowerCase();
        });
        if (activeAcc && activeAcc.status === 'Inactive') {
            sessionStorage.removeItem('miniSiemRole');
            sessionStorage.removeItem('miniSiemUsername');
            sessionStorage.removeItem('miniSiemLoginAt');
            window.location.replace(basePath + 'login.html');
            return;
        }
    }

    function homeFor(r) {
        return basePath + (r === 'admin'   ? 'index.html'
             : r === 'manager' ? 'manager-dashboard.html'
             : r === 'soc'     ? 'soc-dashboard.html'
             : 'login.html');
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

    if (accessLevel === 'authenticated') {
        if (!role || role === 'guest') {
            window.location.replace(basePath + 'login.html');
            return;
        }
        window.location.replace(homeFor(role));
        return;
    }

    const username = sessionStorage.getItem('miniSiemUsername') || 'Admin';
    document.querySelectorAll('[data-account-name]').forEach(function(element) {
        element.textContent = username;
    });
    document.querySelectorAll('[data-account-initial]').forEach(function(element) {
        element.textContent = username.charAt(0).toUpperCase();
    });

    document.querySelectorAll('.logout-link').forEach(function(link) {
        link.addEventListener('click', function(event) {
            event.preventDefault();
            const currU = sessionStorage.getItem('miniSiemUsername');
            const currR = sessionStorage.getItem('miniSiemRole');
            if (currU && window.SiemAudit) {
                window.SiemAudit.log(currU, currR || '—', 'LOGOUT', 'User signed out', 'Success');
            }
            sessionStorage.removeItem('miniSiemRole');
            sessionStorage.removeItem('miniSiemUsername');
            sessionStorage.removeItem('miniSiemLoginAt');
            window.location.assign(basePath + 'login.html');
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
        sidebar.querySelectorAll('a').forEach(function(link) {
            link.addEventListener('click', closeMenu);
        });
        window.addEventListener('resize', function() {
            if (window.matchMedia('(max-width: 850px)').matches) {
                sidebar.inert = !sidebar.classList.contains('open');
            } else {
                sidebar.inert = false;
                closeMenu();
            }
        });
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

        const searchInput = search;
        const emptyState = searchInput && searchInput.dataset.emptyState
            ? document.querySelector(searchInput.dataset.emptyState)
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

    document.querySelectorAll('[data-search-input]').forEach(function(input) {
        refreshTable(document.querySelector(input.dataset.searchInput));
    });

    let toastTimer;
    function showToast(message) {
        const toast = document.getElementById('toast');
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add('visible');
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function() {
            toast.classList.remove('visible');
        }, 2800);
    }

    document.querySelectorAll('[data-resolve]').forEach(function(button) {
        button.addEventListener('click', function() {
            const row = button.closest('tr');
            const status = row && row.querySelector('[data-alert-status]');
            if (!status) return;
            status.className = 'badge badge-success';
            status.textContent = 'Resolved';
            button.remove();
            updateAlertMetrics();
            refreshTable(document.getElementById('alerts-table'));
            showToast('Alert ' + button.dataset.resolve + ' marked as resolved.');
        });
    });

    function updateAlertMetrics() {
        const rows = Array.from(document.querySelectorAll('#alerts-table tbody tr[data-searchable]'));
        const openRows = rows.filter(function(row) {
            const status = row.querySelector('[data-alert-status]');
            return status && status.textContent.trim() !== 'Resolved';
        });
        const resolvedMetric = document.querySelector('[data-alert-metric="resolved-today"]');
        const counts = {
            open: openRows.length,
            high: openRows.filter(function(row) {
                return row.cells[4] && row.cells[4].textContent.trim().toLowerCase() === 'high';
            }).length,
            investigating: openRows.filter(function(row) {
                const status = row.querySelector('[data-alert-status]');
                return status && status.textContent.trim() === 'Investigating';
            }).length,
            'resolved-today': Number(resolvedMetric ? resolvedMetric.dataset.alertBase : 0)
                + rows.filter(function(row) {
                    const status = row.querySelector('[data-alert-status]');
                    return status && status.textContent.trim() === 'Resolved';
                }).length
        };

        Object.keys(counts).forEach(function(name) {
            const metric = document.querySelector('[data-alert-metric="' + name + '"]');
            if (metric) metric.textContent = String(counts[name]);
        });
    }

    updateAlertMetrics();

    document.querySelectorAll('[data-unblock]').forEach(function(button) {
        button.addEventListener('click', function() {
            const row = button.closest('tr');
            if (!row) return;
            const ipAddress = button.dataset.unblock;
            row.remove();
            updateBlockedCounts();
            showToast(ipAddress + ' removed from the blocked IP list.');
        });
    });

    const modal = document.getElementById('block-ip-modal');
    const openModalButton = document.querySelector('[data-open-modal]');
    const closeModalButtons = document.querySelectorAll('[data-close-modal]');
    const blockForm = document.getElementById('block-ip-form');

    function updateBlockedCounts() {
        const rows = document.querySelectorAll('#blocked-ip-table tbody tr');
        const blockedCount = document.getElementById('blocked-count');
        const manualCount = document.getElementById('manual-count');
        if (blockedCount) blockedCount.textContent = String(rows.length);
        if (manualCount) {
            manualCount.textContent = String(document.querySelectorAll('#blocked-ip-table [data-manual]').length);
        }
        refreshTable(document.getElementById('blocked-ip-table'));
    }

    function closeModal() {
        if (!modal) return;
        if (modal.getAttribute('aria-hidden') === 'true') return;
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
        document.addEventListener('keydown', function(event) {
            if (!modal.classList.contains('open')) return;
            if (event.key === 'Escape') {
                closeModal();
                return;
            }
            if (event.key !== 'Tab') return;

            const focusable = Array.from(modal.querySelectorAll('button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), a[href]'));
            if (!focusable.length) return;
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
    }

    if (blockForm) {
        blockForm.elements.ip.addEventListener('input', function() {
            blockForm.elements.ip.setCustomValidity('');
        });
        blockForm.elements.reason.addEventListener('input', function() {
            blockForm.elements.reason.setCustomValidity('');
        });
        blockForm.addEventListener('submit', function(event) {
            event.preventDefault();
            const ipInput = blockForm.elements.ip;
            const reasonInput = blockForm.elements.reason;
            const ipAddress = ipInput.value.trim();
            const reason = reasonInput.value.trim();
            const validIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ipAddress);
            const tableBody = document.querySelector('#blocked-ip-table tbody');

            if (!validIp) {
                ipInput.setCustomValidity('Enter a valid IPv4 address.');
                ipInput.reportValidity();
                return;
            }
            ipInput.setCustomValidity('');

            if (!reason) {
                reasonInput.setCustomValidity('Enter a reason for blocking this address.');
                reasonInput.reportValidity();
                return;
            }
            reasonInput.setCustomValidity('');

            if (!tableBody) {
                showToast('The block list is unavailable. Reload the page and try again.');
                return;
            }

            const duplicate = Array.from(tableBody.querySelectorAll('tr')).some(function(existingRow) {
                const existingIp = existingRow.querySelector('td');
                return existingIp && existingIp.textContent.trim() === ipAddress;
            });
            if (duplicate) {
                ipInput.setCustomValidity('This IP address is already on the block list.');
                ipInput.reportValidity();
                return;
            }

            const row = document.createElement('tr');
            row.dataset.searchable = '';
            row.dataset.manual = '';
            [ipAddress, reason, new Date().toLocaleString(), username].forEach(function(value, index) {
                const cell = document.createElement('td');
                cell.textContent = value;
                if (index === 0) cell.className = 'table-primary mono';
                row.appendChild(cell);
            });
            const typeCell = document.createElement('td');
            const typeBadge = document.createElement('span');
            typeBadge.className = 'badge badge-warning';
            typeBadge.textContent = 'Manual';
            typeCell.appendChild(typeBadge);
            row.appendChild(typeCell);
            const actionCell = document.createElement('td');
            const unblockButton = document.createElement('button');
            unblockButton.type = 'button';
            unblockButton.className = 'table-action';
            unblockButton.dataset.unblock = ipAddress;
            unblockButton.textContent = 'Unblock';
            unblockButton.addEventListener('click', function() {
                row.remove();
                updateBlockedCounts();
                showToast(ipAddress + ' removed from the blocked IP list.');
            });
            actionCell.appendChild(unblockButton);
            row.appendChild(actionCell);
            tableBody.prepend(row);
            updateBlockedCounts();
            blockForm.reset();
            closeModal();
            showToast(ipAddress + ' added to the blocked IP list.');
        });
    }
});
