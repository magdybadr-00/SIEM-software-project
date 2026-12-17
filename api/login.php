<?php
session_start();
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";
require_once __DIR__ . "/_helpers.php";

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    jsonResponse(405, ["status" => "error", "message" => "Method not allowed."]);
}

$data     = readJsonBody();
$username = trim((string)($data['username'] ?? ''));
$password = (string)($data['password'] ?? '');

if ($username === '' || $password === '') {
    jsonResponse(400, ["status" => "error", "message" => "Please enter both username and password."]);
}

$clientIp = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

try {
    $stmt = $pdo->prepare(
        "SELECT id, username, full_name, email, password_hash, role, status, shift, permissions_json, last_login, created_at
         FROM users
         WHERE username = :username
         LIMIT 1"
    );
    $stmt->execute(['username' => $username]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password_hash'])) {
        $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'FAILED_LOGIN', :details)")
            ->execute([
                'actor'   => $username !== '' ? $username : 'UNKNOWN',
                'details' => "Failed login attempt from IP: {$clientIp}"
            ]);
        jsonResponse(401, ["status" => "error", "message" => "Invalid username or password."]);
    }

    if (strtoupper((string)($user['status'] ?? 'ACTIVE')) !== 'ACTIVE') {
        jsonResponse(403, ["status" => "error", "message" => "Account is deactivated. Contact an Administrator or Manager."]);
    }

    $normRole = normalizeRole((string)$user['role']);
    $pdo->prepare("UPDATE users SET last_login = NOW() WHERE id = :id")->execute(['id' => $user['id']]);

    session_regenerate_id(true);
    $_SESSION['user_id']   = (int)$user['id'];
    $_SESSION['username']  = $user['username'];
    $_SESSION['full_name'] = $user['full_name'];
    $_SESSION['role']      = $normRole;

    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'USER_LOGIN', :details)")
        ->execute([
            'actor'   => $user['username'],
            'details' => "Successful login as {$normRole} from IP: {$clientIp}"
        ]);

    $redirect = "index.html";
    if ($normRole === 'SOC_ANALYST') {
        $redirect = "soc-dashboard.html";
    } elseif ($normRole === 'MANAGER') {
        $redirect = "manager-dashboard.html";
    }

    jsonResponse(200, [
        "status"   => "success",
        "message"  => "Login successful",
        "user"     => [
            "id"          => (int)$user['id'],
            "username"    => $user['username'],
            "full_name"   => $user['full_name'],
            "email"       => $user['email'] ?: ($user['username'] . '@corp.local'),
            "role"        => $normRole,
            "status"      => $user['status'],
            "shift"       => $user['shift'] ?: 'Morning (08:00 - 16:00 UTC)',
            "permissions" => parseUserPermissions($user['permissions_json'] ?? null, $normRole)
        ],
        "redirect" => $redirect
    ]);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM login error: " . $e->getMessage());
    jsonResponse(500, ["status" => "error", "message" => "Authentication service error."]);
}
