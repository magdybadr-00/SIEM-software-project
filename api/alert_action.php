<?php
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";
require_once __DIR__ . "/_helpers.php";

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$sessionUser = requireActiveSession($pdo);
$actor       = $sessionUser['username'];
$data        = readJsonBody();
$action      = strtoupper(trim((string)($data['action'] ?? '')));

if ($action === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'Invalid action payload.']);
}

try {
    if ($action === 'UPDATE_ALERT_STATUS' && !empty($data['alert_uid']) && !empty($data['status'])) {
        $allowed    = ['OPEN', 'INVESTIGATING', 'CONFIRMED', 'RESOLVED', 'FALSE_POSITIVE'];
        $nextStatus = strtoupper(trim((string)$data['status']));
        if (!in_array($nextStatus, $allowed, true)) {
            jsonResponse(400, ['status' => 'error', 'message' => 'Unsupported alert status.']);
        }
        $uid = trim((string)$data['alert_uid']);
        $pdo->prepare('UPDATE alerts SET status = ? WHERE alert_uid = ?')->execute([$nextStatus, $uid]);
        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'ALERT_TRIAGE', ?)")
            ->execute([$actor, "Alert {$uid} marked as {$nextStatus} by {$actor}."]);
        jsonResponse(200, ['status' => 'success', 'message' => 'Alert updated.']);
    }

    if ($action === 'ESCALATE_ALERT' && !empty($data['alert_uid'])) {
        $uid  = trim((string)$data['alert_uid']);
        $flag = (isset($data['escalated']) && $data['escalated'] === false) ? 0 : 1;
        $pdo->prepare(
            "UPDATE alerts
             SET escalated = ?,
                 priority = CASE WHEN ? = 1 THEN 'P1' ELSE priority END,
                 status = CASE WHEN ? = 1 AND status = 'OPEN' THEN 'INVESTIGATING' ELSE status END
             WHERE alert_uid = ?"
        )->execute([$flag, $flag, $flag, $uid]);

        $pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)')
            ->execute([
                $actor,
                $flag ? 'INCIDENT_ESCALATE' : 'INCIDENT_DEESCALATE',
                $flag ? "Incident {$uid} escalated to Tier-3 IR by {$actor}." : "Incident {$uid} escalation recalled by {$actor}."
            ]);
        jsonResponse(200, ['status' => 'success', 'message' => $flag ? "Escalated {$uid} to IR team." : "Recalled escalation for {$uid}."]);
    }

    if ($action === 'ASSIGN_ALERT' && !empty($data['alert_uid']) && !empty($data['assigned_to'])) {
        requireRole($sessionUser, ['ADMIN', 'MANAGER']);
        $uid        = trim((string)$data['alert_uid']);
        $assignedTo = trim((string)$data['assigned_to']);
        $priority   = trim((string)($data['priority'] ?? ''));
        $notes      = trim((string)($data['notes'] ?? ''));

        $chk = $pdo->prepare("SELECT username FROM users WHERE username = ? AND status = 'ACTIVE' LIMIT 1");
        $chk->execute([$assignedTo]);
        if (!$chk->fetch()) {
            jsonResponse(404, ['status' => 'error', 'message' => "Active assignee \"{$assignedTo}\" not found."]);
        }

        $pdo->prepare(
            "UPDATE alerts
             SET assigned_to = ?,
                 priority = COALESCE(NULLIF(?, ''), priority),
                 notes = COALESCE(NULLIF(?, ''), notes),
                 status = CASE WHEN status = 'OPEN' THEN 'INVESTIGATING' ELSE status END
             WHERE alert_uid = ?"
        )->execute([$assignedTo, $priority, $notes, $uid]);

        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'ALERT_ASSIGN', ?)")
            ->execute([$actor, "Alert {$uid} assigned to {$assignedTo} by {$actor}."]);
        jsonResponse(200, ['status' => 'success', 'message' => "Alert {$uid} assigned to {$assignedTo}."]);
    }

    if ($action === 'BLOCK_IP' && !empty($data['ip_address'])) {
        $ip = trim((string)$data['ip_address']);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            jsonResponse(400, ['status' => 'error', 'message' => 'Invalid IP address format.']);
        }
        $reason = trim((string)($data['reason'] ?? '')) ?: 'Manual containment block';
        $ttlMin = max(0, (int)($data['ttl_minutes'] ?? 0));

        $pdo->prepare(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status, expires_at, blocked_at)
             VALUES (?, ?, ?, 'ACTIVE', CASE WHEN ? > 0 THEN DATE_ADD(NOW(), INTERVAL ? MINUTE) ELSE NULL END, NOW())
             ON DUPLICATE KEY UPDATE
               reason = VALUES(reason), blocked_by = VALUES(blocked_by),
               status = 'ACTIVE', expires_at = VALUES(expires_at), blocked_at = NOW()"
        )->execute([$ip, $reason, $actor, $ttlMin, $ttlMin]);

        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'BLOCK_IP', ?)")
            ->execute([$actor, "IP {$ip} blocked by {$actor}: {$reason}"]);
        jsonResponse(200, ['status' => 'success', 'message' => 'IP blocked.']);
    }

    if ($action === 'UNBLOCK_IP' && !empty($data['ip_address'])) {
        $ip = trim((string)$data['ip_address']);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            jsonResponse(400, ['status' => 'error', 'message' => 'Invalid IP address format.']);
        }
        $pdo->prepare("UPDATE blocked_ips SET status = 'RELEASED', expires_at = NULL WHERE ip_address = ?")->execute([$ip]);
        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'UNBLOCK_IP', ?)")
            ->execute([$actor, "IP {$ip} unblocked by {$actor}."]);
        jsonResponse(200, ['status' => 'success', 'message' => 'IP unblocked.']);
    }

    jsonResponse(400, ['status' => 'error', 'message' => 'Unsupported action.']);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM alert_action error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'message' => 'Unable to execute alert action.']);
}
