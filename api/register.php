<?php
header('Content-Type: application/json; charset=utf-8');
require_once __DIR__ . '/../config/db.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

$data = json_decode(file_get_contents('php://input'), true) ?? [];
$fullName  = trim((string)($data['full_name'] ?? ''));
$username  = trim((string)($data['username'] ?? ''));
$email     = trim((string)($data['email'] ?? ''));
$password  = (string)($data['password'] ?? '');
$roleInput = strtoupper(trim((string)($data['role'] ?? 'SOC_ANALYST')));

$allowedRoles = ['ADMIN', 'MANAGER', 'SOC_ANALYST'];
$role = in_array($roleInput, $allowedRoles, true) ? $roleInput : 'SOC_ANALYST';

if ($fullName === '' || $username === '' || $password === '') {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Full name, username, and password are required.']);
    exit;
}

if (strlen($password) < 6) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Password must be at least 6 characters long.']);
    exit;
}

if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Please enter a valid email address.']);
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
    $normalizedEmail = $email !== '' ? $email : ($username . '@corp.local');

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, full_name, email, password_hash, role, status)
         VALUES (?, ?, ?, ?, ?, 'ACTIVE')"
    );
    $stmt->execute([$username, $fullName, $normalizedEmail, $hash, $role]);

    $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'USER_REGISTER', ?)");
    $audit->execute([$username, "New account registered with role: {$role}"]);

    echo json_encode(['status' => 'success', 'message' => 'Account created successfully! Redirecting to sign in...']);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM register error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Unable to register account at this time.']);
}
