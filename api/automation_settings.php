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
$data  = readJsonBody();

$allowed = ($actor['role'] === 'ADMIN')
    ? ['live_stream_enabled', 'soar_auto_block_enabled', 'auto_assign_enabled', 'ai_auto_triage_enabled', 'safe_allowlist_ips']
    : ['live_stream_enabled'];

$upsert  = $pdo->prepare('INSERT INTO automation_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)');
$changed = [];

foreach ($data as $k => $rawVal) {
    if (!in_array($k, $allowed, true)) {
        continue;
    }
    if ($k === 'safe_allowlist_ips') {
        $valid = array_filter(array_map('trim', explode(',', (string)$rawVal)), fn($ip) => (bool)filter_var($ip, FILTER_VALIDATE_IP));
        $val   = implode(',', $valid);
    } else {
        $val = ($rawVal === true || $rawVal === 1 || $rawVal === '1') ? '1' : '0';
    }
    $upsert->execute([$k, $val]);
    $changed[] = "{$k}={$val}";
}

if (empty($changed)) {
    jsonResponse(403, ['status' => 'error', 'message' => 'No permitted automation settings provided.']);
}

$pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'AUTOMATION_CONFIG', ?)")
    ->execute([$actor['username'], 'Updated SIEM automation settings: ' . implode(', ', $changed)]);

jsonResponse(200, [
    'status'   => 'success',
    'message'  => 'Automation settings updated.',
    'settings' => getAutomationSettings($pdo),
]);
