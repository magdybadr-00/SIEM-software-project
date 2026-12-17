<?php
header('Content-Type: application/json; charset=UTF-8');
session_start();
require_once __DIR__ . '/../config/db.php';

$userId = $_SESSION['user_id'] ?? null;
$username = $_SESSION['username'] ?? null;

if (!$userId && !$username) {
    http_response_code(401);
    echo json_encode([
        'status' => 'error',
        'authenticated' => false,
        'message' => 'Authentication required.'
    ]);
    exit;
}

try {
    $stmt = $userId
        ? $pdo->prepare('SELECT id, username, full_name, email, role, status, last_login, created_at FROM users WHERE id = ? LIMIT 1')
        : $pdo->prepare('SELECT id, username, full_name, email, role, status, last_login, created_at FROM users WHERE username = ? LIMIT 1');

    $stmt->execute([$userId ?: $username]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        http_response_code(404);
        echo json_encode([
            'status' => 'error',
            'authenticated' => false,
            'message' => 'User account not found.'
        ]);
        exit;
    }

    echo json_encode([
        'status' => 'success',
        'authenticated' => true,
        'user' => $user
    ]);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM profile error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'status' => 'error',
        'authenticated' => false,
        'message' => 'Unable to load operator profile.'
    ]);
}
