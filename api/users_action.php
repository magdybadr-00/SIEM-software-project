<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor = requireActiveSession($pdo);
requireRole($actor, ['ADMIN', 'MANAGER']);
$actorRole = $actor['role'];

$data   = readJsonBody();
$action = strtoupper(trim((string)($data['action'] ?? '')));
$userId = (int)($data['user_id'] ?? 0);

if ($userId <= 0 || $action === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'Valid user_id and action are required.']);
}

$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
$stmt->execute([$userId]);
$target = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$target) {
    jsonResponse(404, ['status' => 'error', 'message' => 'Target user account not found.']);
}

$targetRole = normalizeRole((string)$target['role']);
if ($actorRole === 'MANAGER' && $targetRole !== 'SOC_ANALYST') {
    jsonResponse(403, ['status' => 'error', 'message' => 'Security Managers can only manage or remove SOC Analyst accounts.']);
}

if ($action === 'SET_STATUS') {
    $nextStatus = strtoupper(trim((string)($data['status'] ?? '')));
    if (!in_array($nextStatus, ['ACTIVE', 'DEACTIVATED'], true)) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Status must be ACTIVE or DEACTIVATED.']);
    }

    if ($nextStatus === 'DEACTIVATED') {
        if ((int)$target['id'] === (int)$actor['id']) {
            jsonResponse(400, ['status' => 'error', 'message' => 'You cannot deactivate your own active session account.']);
        }
        if ($targetRole === 'ADMIN') {
            $activeAdmins = (int)$pdo->query("SELECT COUNT(*) FROM users WHERE UPPER(role) = 'ADMIN' AND status = 'ACTIVE'")->fetchColumn();
            if ($activeAdmins <= 1) {
                jsonResponse(400, ['status' => 'error', 'message' => 'At least one active System Administrator must remain.']);
            }
        }
    }

    $pdo->prepare('UPDATE users SET status = ? WHERE id = ?')->execute([$nextStatus, $userId]);
    $auditType = ($nextStatus === 'DEACTIVATED') ? 'USER_DEACTIVATE' : 'USER_REACTIVATE';
    $pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)')
        ->execute([$actor['username'], $auditType, "{$actorRole} {$actor['username']} set account \"{$target['username']}\" ({$targetRole}) status to {$nextStatus}."]);

    jsonResponse(200, [
        'status'  => 'success',
        'message' => $nextStatus === 'DEACTIVATED'
            ? "Account \"{$target['username']}\" deactivated and active sessions revoked."
            : "Account \"{$target['username']}\" reactivated.",
    ]);
}

if ($action === 'UPDATE_PERMISSIONS') {
    $nextShift = trim((string)($data['shift'] ?? '')) ?: ($target['shift'] ?? 'Morning (08:00 - 16:00 UTC)');
    $incoming  = is_array($data['permissions'] ?? null) ? $data['permissions'] : [];
    $clean     = DEFAULT_ANALYST_PERMS;
    foreach ($clean as $k => $v) {
        if (isset($incoming[$k])) {
            $clean[$k] = (bool)$incoming[$k];
        }
    }
    if ($actorRole !== 'ADMIN') {
        $clean['tune_rules'] = false;
    }

    $pdo->prepare('UPDATE users SET shift = ?, permissions_json = ? WHERE id = ?')
        ->execute([$nextShift, json_encode($clean), $userId]);
    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'PERMISSION_UPDATE', ?)")
        ->execute([$actor['username'], "{$actorRole} {$actor['username']} updated shift ({$nextShift}) and permissions for \"{$target['username']}\"."]);

    jsonResponse(200, ['status' => 'success', 'message' => "Saved settings for \"{$target['username']}\"."]);
}

jsonResponse(400, ['status' => 'error', 'message' => 'Unsupported user management action.']);
