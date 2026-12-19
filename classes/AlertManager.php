<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../api/_helpers.php';

/**
 * AlertManager (Phase II SDD Figure 5).
 * Retrieves dashboard KPIs and executes CRUD actions on alerts, blocked IPs, and audit logs.
 */
final class AlertManager
{
    private PDO $pdo;
    private ?string $alertId = null;
    private ?string $targetIp = null;
    private ?string $actionType = null;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? DatabaseConnection::getConnection();
    }

    /**
     * @return array<string, mixed>
     */
    public function getDashboardStats(): array
    {
        expireStaleBlocks($this->pdo);

        $openAlerts     = (int)$this->pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")->fetchColumn();
        $investigating  = (int)$this->pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'INVESTIGATING'")->fetchColumn();
        $truePositives  = (int)$this->pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'CONFIRMED'")->fetchColumn();
        $falsePositives = (int)$this->pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'FALSE_POSITIVE'")->fetchColumn();
        $resolvedToday  = (int)$this->pdo->query("SELECT COUNT(*) FROM alerts WHERE status IN ('RESOLVED','CONFIRMED','FALSE_POSITIVE') AND DATE(created_at) = CURDATE()")->fetchColumn();
        $totalLogs      = (int)$this->pdo->query('SELECT COUNT(*) FROM security_logs')->fetchColumn();
        $activeBlocks   = (int)$this->pdo->query("SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE'")->fetchColumn();

        $alerts  = $this->pdo->query('SELECT * FROM alerts ORDER BY COALESCE(last_seen, created_at) DESC, id DESC LIMIT 60')->fetchAll(PDO::FETCH_ASSOC);
        $logs    = $this->pdo->query('SELECT * FROM security_logs ORDER BY event_time DESC, id DESC LIMIT 120')->fetchAll(PDO::FETCH_ASSOC);
        $audit   = $this->pdo->query('SELECT * FROM audit_trail ORDER BY created_at DESC, id DESC LIMIT 50')->fetchAll(PDO::FETCH_ASSOC);
        $rules   = $this->pdo->query('SELECT * FROM detection_rules ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        $blocked = $this->pdo->query('SELECT id, ip_address, reason, blocked_by, status, expires_at, blocked_at, blocked_at AS created_at FROM blocked_ips ORDER BY blocked_at DESC, id DESC')->fetchAll(PDO::FETCH_ASSOC);
        $reports = $this->pdo->query('SELECT * FROM incident_reports ORDER BY created_at DESC, id DESC LIMIT 25')->fetchAll(PDO::FETCH_ASSOC);

        $analysts = $this->pdo->query(
            "SELECT u.id, u.username, u.full_name, u.status, u.shift,
                    (SELECT COUNT(*) FROM alerts a WHERE a.assigned_to = u.username AND a.status IN ('OPEN','INVESTIGATING')) AS open_alert_count
             FROM users u
             WHERE UPPER(u.role) IN ('SOC_ANALYST', 'ANALYST')
             ORDER BY u.id ASC"
        )->fetchAll(PDO::FETCH_ASSOC);

        $activeAnalysts = count(array_filter($analysts, static fn(array $a): bool => strtoupper((string)$a['status']) === 'ACTIVE'));

        return [
            'status'              => 'success',
            'ai_available'        => (getenv('GEMINI_API_KEY') ?: '') !== '',
            'automation_settings' => getAutomationSettings($this->pdo),
            'metrics' => [
                'open_alerts'          => $openAlerts,
                'investigating_alerts' => $investigating,
                'true_positives'       => $truePositives,
                'false_positives'      => $falsePositives,
                'resolved_today'       => $resolvedToday,
                'total_logs'           => $totalLogs,
                'blocked_ips'          => $activeBlocks,
                'active_analysts'      => $activeAnalysts,
            ],
            'alerts'           => $alerts,
            'logs'             => $logs,
            'audit_trail'      => $audit,
            'rules'            => $rules,
            'blocked_ips'      => $blocked,
            'analysts'         => $analysts,
            'incident_reports' => $reports,
        ];
    }

    /**
     * Supports both numeric alerts.id (SDD signature) and string alert_uid (frontend).
     *
     * @param int|string $idOrUid
     * @return array{code: int, body: array<string, mixed>}
     */
    public function updateAlertStatus(int|string $idOrUid, string $status, string $actor = 'SYSTEM'): array
    {
        $allowed    = ['OPEN', 'INVESTIGATING', 'CONFIRMED', 'RESOLVED', 'FALSE_POSITIVE'];
        $nextStatus = strtoupper(trim($status));
        if (!in_array($nextStatus, $allowed, true)) {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Unsupported alert status.']];
        }

        $ref = trim((string)$idOrUid);
        if ($ref === '') {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Alert identifier is required.']];
        }

        $this->alertId    = $ref;
        $this->actionType = 'UPDATE_ALERT_STATUS';

        if (ctype_digit($ref)) {
            $find = $this->pdo->prepare('SELECT id, alert_uid FROM alerts WHERE id = ? LIMIT 1');
            $find->execute([(int)$ref]);
        } else {
            $find = $this->pdo->prepare('SELECT id, alert_uid FROM alerts WHERE alert_uid = ? LIMIT 1');
            $find->execute([$ref]);
        }
        $alert = $find->fetch(PDO::FETCH_ASSOC);
        if (!$alert) {
            return ['code' => 404, 'body' => ['status' => 'error', 'message' => "Alert {$ref} not found."]];
        }

        $uid = (string)$alert['alert_uid'];
        $this->pdo->prepare('UPDATE alerts SET status = ? WHERE id = ?')->execute([$nextStatus, (int)$alert['id']]);
        $this->pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'ALERT_TRIAGE', ?)")
            ->execute([$actor, "Alert {$uid} marked as {$nextStatus} by {$actor}."]);

        return [
            'code' => 200,
            'body' => ['status' => 'success', 'message' => 'Alert updated.', 'alert_uid' => $uid, 'new_status' => $nextStatus],
        ];
    }

    /**
     * @return array{code: int, body: array<string, mixed>}
     */
    public function escalateAlert(string $uid, bool $flag, string $actor): array
    {
        $uid       = trim($uid);
        $escalated = $flag ? 1 : 0;
        if ($uid === '') {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Alert UID is required.']];
        }

        $find = $this->pdo->prepare('SELECT id FROM alerts WHERE alert_uid = ? LIMIT 1');
        $find->execute([$uid]);
        if (!$find->fetch()) {
            return ['code' => 404, 'body' => ['status' => 'error', 'message' => "Alert {$uid} not found."]];
        }

        $this->alertId    = $uid;
        $this->actionType = 'ESCALATE_ALERT';

        $this->pdo->prepare(
            "UPDATE alerts
             SET escalated = ?,
                 priority = CASE WHEN ? = 1 THEN 'P1' ELSE priority END,
                 status = CASE WHEN ? = 1 AND status = 'OPEN' THEN 'INVESTIGATING' ELSE status END
             WHERE alert_uid = ?"
        )->execute([$escalated, $escalated, $escalated, $uid]);

        $this->pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)')
            ->execute([
                $actor,
                $escalated ? 'INCIDENT_ESCALATE' : 'INCIDENT_DEESCALATE',
                $escalated
                    ? "Incident {$uid} escalated to Tier-3 IR by {$actor}."
                    : "Incident {$uid} escalation recalled by {$actor}.",
            ]);

        return [
            'code' => 200,
            'body' => [
                'status'  => 'success',
                'message' => $escalated ? "Escalated {$uid} to IR team." : "Recalled escalation for {$uid}.",
            ],
        ];
    }

    /**
     * @return array{code: int, body: array<string, mixed>}
     */
    public function assignAlert(string $uid, string $assignedTo, string $priority, string $notes, string $actor): array
    {
        $uid        = trim($uid);
        $assignedTo = trim($assignedTo);
        if ($uid === '') {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Alert UID is required.']];
        }

        $chk = $this->pdo->prepare("SELECT username FROM users WHERE username = ? AND status = 'ACTIVE' LIMIT 1");
        $chk->execute([$assignedTo]);
        if (!$chk->fetch()) {
            return ['code' => 404, 'body' => ['status' => 'error', 'message' => "Active assignee \"{$assignedTo}\" not found."]];
        }

        $find = $this->pdo->prepare('SELECT id FROM alerts WHERE alert_uid = ? LIMIT 1');
        $find->execute([$uid]);
        if (!$find->fetch()) {
            return ['code' => 404, 'body' => ['status' => 'error', 'message' => "Alert {$uid} not found."]];
        }

        $this->alertId    = $uid;
        $this->actionType = 'ASSIGN_ALERT';

        $this->pdo->prepare(
            "UPDATE alerts
             SET assigned_to = ?,
                 priority = COALESCE(NULLIF(?, ''), priority),
                 notes = COALESCE(NULLIF(?, ''), notes),
                 status = CASE WHEN status = 'OPEN' THEN 'INVESTIGATING' ELSE status END
             WHERE alert_uid = ?"
        )->execute([$assignedTo, trim($priority), trim($notes), $uid]);

        $this->pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'ALERT_ASSIGN', ?)")
            ->execute([$actor, "Alert {$uid} assigned to {$assignedTo} by {$actor}."]);

        return [
            'code' => 200,
            'body' => ['status' => 'success', 'message' => "Alert {$uid} assigned to {$assignedTo}."],
        ];
    }

    /**
     * @return array{code: int, body: array<string, mixed>}
     */
    public function blockIP(string $ip, string $reason = 'Manual containment block', string $actor = 'SYSTEM', int $ttlMin = 0): array
    {
        $ip = trim($ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Invalid IP address format.']];
        }

        $reason           = trim($reason) ?: 'Manual containment block';
        $ttlMin           = max(0, $ttlMin);
        $this->targetIp   = $ip;
        $this->actionType = 'BLOCK_IP';

        $this->pdo->prepare(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status, expires_at, blocked_at)
             VALUES (?, ?, ?, 'ACTIVE', CASE WHEN ? > 0 THEN DATE_ADD(NOW(), INTERVAL ? MINUTE) ELSE NULL END, NOW())
             ON DUPLICATE KEY UPDATE
               reason = VALUES(reason), blocked_by = VALUES(blocked_by),
               status = 'ACTIVE', expires_at = VALUES(expires_at), blocked_at = NOW()"
        )->execute([$ip, $reason, $actor, $ttlMin, $ttlMin]);

        $this->pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'BLOCK_IP', ?)")
            ->execute([$actor, "IP {$ip} blocked by {$actor}: {$reason}"]);

        return ['code' => 200, 'body' => ['status' => 'success', 'message' => 'IP blocked.']];
    }

    /**
     * @return array{code: int, body: array<string, mixed>}
     */
    public function unblockIP(string $ip, string $actor = 'SYSTEM'): array
    {
        $ip = trim($ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['code' => 400, 'body' => ['status' => 'error', 'message' => 'Invalid IP address format.']];
        }

        $this->targetIp   = $ip;
        $this->actionType = 'UNBLOCK_IP';

        $this->pdo->prepare("UPDATE blocked_ips SET status = 'RELEASED', expires_at = NULL WHERE ip_address = ?")
            ->execute([$ip]);
        $this->pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'UNBLOCK_IP', ?)")
            ->execute([$actor, "IP {$ip} unblocked by {$actor}."]);

        return ['code' => 200, 'body' => ['status' => 'success', 'message' => 'IP unblocked.', 'ip_address' => $ip]];
    }
}
