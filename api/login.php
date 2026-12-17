<?php
session_start();
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(["status" => "error", "message" => "Method not allowed."]);
    exit;
}

$data = json_decode(file_get_contents("php://input"), true) ?? [];
$username = trim((string)($data['username'] ?? ''));
$password = (string)($data['password'] ?? '');

if ($username === '' || $password === '') {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Please enter both username and password."]);
    exit;
}

$clientIp = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

try {
    $stmt = $pdo->prepare(
        "SELECT id, username, full_name, email, password_hash, role, status, last_login, created_at
         FROM users
         WHERE username = :username
         LIMIT 1"
    );
    $stmt->execute(['username' => $username]);
    $user = $stmt->fetch();

    $isValidPassword = false;
    if ($user && password_verify($password, $user['password_hash'])) {
        $isValidPassword = true;
    }

    if (!$user || !$isValidPassword) {
        $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'FAILED_LOGIN', :details)");
        $audit->execute([
            'actor'   => $username !== '' ? $username : 'UNKNOWN',
            'details' => "Failed login attempt from IP: {$clientIp}"
        ]);

        http_response_code(401);
        echo json_encode(["status" => "error", "message" => "Invalid username or password."]);
        exit;
    }

    if (strtoupper((string)($user['status'] ?? 'ACTIVE')) !== 'ACTIVE') {
        http_response_code(403);
        echo json_encode(["status" => "error", "message" => "Account is deactivated. Contact Administrator."]);
        exit;
    }

    $update = $pdo->prepare("UPDATE users SET last_login = NOW() WHERE id = :id");
    $update->execute(['id' => $user['id']]);

    session_regenerate_id(true);
    $_SESSION['user_id']   = (int)$user['id'];
    $_SESSION['username']  = $user['username'];
    $_SESSION['full_name'] = $user['full_name'];
    $_SESSION['role']      = $user['role'];

    $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'USER_LOGIN', :details)");
    $audit->execute([
        'actor'   => $user['username'],
        'details' => "Successful login as {$user['role']} from IP: {$clientIp}"
    ]);

    $redirect = "index.html";
    if ($user['role'] === 'SOC_ANALYST' || $user['role'] === 'ANALYST') {
        $redirect = "soc-dashboard.html";
    } elseif ($user['role'] === 'MANAGER') {
        $redirect = "manager-dashboard.html";
    }

    echo json_encode([
        "status" => "success",
        "message" => "Login successful",
        "user" => [
            "id"        => (int)$user['id'],
            "username"  => $user['username'],
            "full_name" => $user['full_name'],
            "email"     => $user['email'] ?: ($user['username'] . '@corp.local'),
            "role"      => $user['role'],
            "status"    => $user['status']
        ],
        "redirect" => $redirect
    ]);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM login error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Authentication service error."]);
}
