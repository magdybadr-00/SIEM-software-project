<?php
header('Content-Type: application/json; charset=UTF-8');
session_start();
require_once __DIR__ . '/../config/db.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed.']);
    exit;
}

$userId = $_SESSION['user_id'] ?? null;
$username = $_SESSION['username'] ?? null;

if (!$userId && !$username) {
    http_response_code(401);
    echo json_encode(['status' => 'error', 'message' => 'Please sign in before changing your password.']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true) ?? [];
$current = (string)($input['current_password'] ?? '');
$next    = (string)($input['new_password'] ?? '');
$confirm = (string)($input['confirm_password'] ?? '');

if ($current === '' || $next === '' || $confirm === '') {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'All password fields are required.']);
    exit;
}
if (strlen($next) < 6) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'New password must be at least 6 characters long.']);
    exit;
}
if ($next !== $confirm) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'New password and confirmation do not match.']);
    exit;
}
if ($current === $next) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'New password must differ from your current password.']);
    exit;
}

try {
    $stmt = $userId
        ? $pdo->prepare('SELECT id, username, role, password_hash FROM users WHERE id = ? LIMIT 1')
        : $pdo->prepare('SELECT id, username, role, password_hash FROM users WHERE username = ? LIMIT 1');
    $stmt->execute([$userId ?: $username]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user || !password_verify($current, $user['password_hash'])) {
        $audit = $pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)');
        $audit->execute([
            $user['username'] ?? ($username ?? 'unknown'),
            'PASSWORD_CHANGE_FAILED',
            'Failed password change attempt: incorrect current password.'
        ]);
        http_response_code(403);
        echo json_encode(['status' => 'error', 'message' => 'Current password is incorrect.']);
        exit;
    }

    $newHash = password_hash($next, PASSWORD_DEFAULT);
    $upd = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
    $upd->execute([$newHash, $user['id']]);

    $audit = $pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)');
    $audit->execute([
        $user['username'],
        'PASSWORD_CHANGE',
        "Password updated for user {$user['username']} ({$user['role']})."
    ]);

    echo json_encode(['status' => 'success', 'message' => 'Password updated successfully.']);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM change_password error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Unable to update password right now.']);
}
