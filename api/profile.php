<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

$actor = requireActiveSession($pdo);

try {
    $stmt = $pdo->prepare('SELECT id, username, full_name, email, role, status, shift, permissions_json, last_login, created_at FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$actor['id']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        jsonResponse(404, ['status' => 'error', 'authenticated' => false, 'message' => 'User account not found.']);
    }

    $user['role']        = normalizeRole((string)$user['role']);
    $user['permissions'] = parseUserPermissions($user['permissions_json'] ?? null, $user['role']);
    unset($user['permissions_json']);

    jsonResponse(200, [
        'status'        => 'success',
        'authenticated' => true,
        'user'          => $user,
    ]);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM profile error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'authenticated' => false, 'message' => 'Unable to load operator profile.']);
}
