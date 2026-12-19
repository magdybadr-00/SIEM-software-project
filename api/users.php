<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

$actor = requireActiveSession($pdo);
requireRole($actor, ['ADMIN', 'MANAGER']);
$actorRole = $actor['role'];

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    $rows = $pdo->query(
        "SELECT u.id, u.username, u.full_name, u.email, u.role, u.status, u.shift, u.permissions_json, u.last_login, u.created_at,
                (SELECT COUNT(*) FROM alerts a WHERE a.assigned_to = u.username AND a.status IN ('OPEN','INVESTIGATING')) AS open_alert_count
         FROM users u
         ORDER BY FIELD(UPPER(u.role), 'ADMIN', 'MANAGER', 'SOC_ANALYST', 'ANALYST'), u.id ASC"
    )->fetchAll(PDO::FETCH_ASSOC);

    $visible = [];
    foreach ($rows as $u) {
        $norm = normalizeRole((string)$u['role']);
        if ($actorRole !== 'ADMIN' && $norm !== 'SOC_ANALYST') {
            continue;
        }
        $visible[] = [
            'id'               => (int)$u['id'],
            'username'         => $u['username'],
            'full_name'        => $u['full_name'],
            'email'            => $u['email'] ?: ($u['username'] . '@corp.local'),
            'role'             => $norm,
            'status'           => $u['status'],
            'shift'            => $u['shift'] ?: 'Morning (08:00 - 16:00 UTC)',
            'permissions'      => parseUserPermissions($u['permissions_json'] ?? null, $norm),
            'last_login'       => $u['last_login'],
            'created_at'       => $u['created_at'],
            'open_alert_count' => (int)$u['open_alert_count'],
            'can_manage'       => ($actorRole === 'ADMIN' || $norm === 'SOC_ANALYST'),
        ];
    }

    jsonResponse(200, [
        'status'           => 'success',
        'actor_role'       => $actorRole,
        'assignable_roles' => $actorRole === 'ADMIN' ? ['SOC_ANALYST', 'MANAGER', 'ADMIN'] : ['SOC_ANALYST'],
        'users'            => $visible,
    ]);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $data     = readJsonBody();
    $username = trim((string)($data['username'] ?? ''));
    $password = (string)($data['password'] ?? '');
    $fullName = trim((string)($data['full_name'] ?? $username));
    $email    = trim((string)($data['email'] ?? ''));
    $shift    = trim((string)($data['shift'] ?? 'Morning (08:00 - 16:00 UTC)'));
    $role     = normalizeRole((string)($data['role'] ?? 'SOC_ANALYST'));

    if (!preg_match('/^[a-zA-Z0-9._-]{2,40}$/', $username)) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Username must be 2–40 characters (letters, numbers, dot, underscore, hyphen).']);
    }
    if (strlen($password) < 6) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Password must be at least 6 characters long.']);
    }
    if (strlen($fullName) < 2) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Full name is required.']);
    }
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Please enter a valid email address.']);
    }
    if (!in_array($role, ['ADMIN', 'MANAGER', 'SOC_ANALYST'], true)) {
        jsonResponse(400, ['status' => 'error', 'message' => 'Unsupported role specified.']);
    }
    if ($actorRole === 'MANAGER' && $role !== 'SOC_ANALYST') {
        jsonResponse(403, ['status' => 'error', 'message' => 'Security Managers can only create SOC Analyst accounts.']);
    }

    $dup = $pdo->prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1');
    $dup->execute([$username]);
    if ($dup->fetch()) {
        jsonResponse(409, ['status' => 'error', 'message' => "Username \"{$username}\" already exists."]);
    }

    $finalEmail = $email !== '' ? $email : "{$username}@corp.local";
    $perms      = parseUserPermissions(null, $role);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, full_name, email, password_hash, role, status, shift, permissions_json)
         VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)"
    );
    $stmt->execute([$username, $fullName, $finalEmail, password_hash($password, PASSWORD_DEFAULT), $role, $shift, json_encode($perms)]);
    $newId = (int)$pdo->lastInsertId();

    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'USER_CREATE', ?)")
        ->execute([$actor['username'], "{$actorRole} {$actor['username']} created user \"{$username}\" with role {$role}."]);

    jsonResponse(201, [
        'status'  => 'success',
        'message' => "Created {$role} account \"{$username}\".",
        'user'    => [
            'id' => $newId, 'username' => $username, 'full_name' => $fullName,
            'email' => $finalEmail, 'role' => $role, 'status' => 'ACTIVE',
            'shift' => $shift, 'permissions' => $perms,
        ],
    ]);
}

jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
