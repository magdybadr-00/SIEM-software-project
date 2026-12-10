<?php
header('Content-Type: application/json; charset=utf-8');
require_once '../config/db.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

$data = json_decode(file_get_contents('php://input'), true);
$fullName = trim($data['full_name'] ?? '');
$username = trim($data['username'] ?? '');
$email    = trim($data['email'] ?? '');
$password = $data['password'] ?? '';
$roleInput = strtoupper(trim($data['role'] ?? 'SOC_ANALYST'));

$allowedRoles = ['ADMIN', 'MANAGER', 'SOC_ANALYST'];
$role = in_array($roleInput, $allowedRoles, true) ? $roleInput : 'SOC_ANALYST';

if ($fullName === '' || $username === '' || $password === '') {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Full name, username, and password are required.']);
    exit;
}

try {
    $check = $pdo->prepare("SELECT id FROM users WHERE username = ? LIMIT 1");
    $check->execute([$username]);
    if ($check->fetch()) {
        http_response_code(409);
        echo json_encode(['status' => 'error', 'message' => 'Username already exists. Choose another one.']);
        exit;
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    $stmt = $pdo->prepare("INSERT INTO users (username, full_name, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?, 'Active')");
    $stmt->execute([$username, $fullName, $email !== '' ? $email : $username . '@corp.local', $hash, $role]);

    $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'USER_REGISTER', ?)");
    $audit->execute([$username, "New account registered with role: $role"]);

    echo json_encode(['status' => 'success', 'message' => 'Account created successfully! Redirecting to login...']);
} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Database error: ' . $e->getMessage()]);
}