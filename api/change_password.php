<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor   = requireActiveSession($pdo);
$input   = readJsonBody();
$current = (string)($input['current_password'] ?? '');
$next    = (string)($input['new_password'] ?? '');
$confirm = (string)($input['confirm_password'] ?? '');

if ($current === '' || $next === '' || $confirm === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'All password fields are required.']);
}
if (strlen($next) < 6) {
    jsonResponse(400, ['status' => 'error', 'message' => 'New password must be at least 6 characters long.']);
}
if ($next !== $confirm) {
    jsonResponse(400, ['status' => 'error', 'message' => 'New password and confirmation do not match.']);
}
if ($current === $next) {
    jsonResponse(400, ['status' => 'error', 'message' => 'New password must differ from your current password.']);
}

try {
    $stmt = $pdo->prepare('SELECT id, username, role, password_hash FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$actor['id']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user || !password_verify($current, $user['password_hash'])) {
        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'PASSWORD_CHANGE_FAILED', ?)")
            ->execute([$actor['username'], 'Failed password change attempt: incorrect current password.']);
        jsonResponse(403, ['status' => 'error', 'message' => 'Current password is incorrect.']);
    }

    $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
        ->execute([password_hash($next, PASSWORD_DEFAULT), $user['id']]);

    $normRole = normalizeRole((string)$user['role']);
    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'PASSWORD_CHANGE', ?)")
        ->execute([$user['username'], "Password updated for user {$user['username']} ({$normRole})."]);

    jsonResponse(200, ['status' => 'success', 'message' => 'Password updated successfully.']);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM change_password error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'message' => 'Unable to update password right now.']);
}
