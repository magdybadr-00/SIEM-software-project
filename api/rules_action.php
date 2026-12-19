<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor = requireActiveSession($pdo);
requireRole($actor, ['ADMIN']);

$data   = readJsonBody();
$ruleId = (int)($data['rule_id'] ?? 0);
if ($ruleId <= 0) {
    jsonResponse(400, ['status' => 'error', 'message' => 'Valid rule_id is required.']);
}

$stmt = $pdo->prepare('SELECT * FROM detection_rules WHERE id = ? LIMIT 1');
$stmt->execute([$ruleId]);
$rule = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$rule) {
    jsonResponse(404, ['status' => 'error', 'message' => 'Detection rule not found.']);
}

$threshold = min(100, max(1, (int)($data['threshold_count'] ?? $rule['threshold_count'])));
$windowSec = min(86400, max(10, (int)($data['time_window_sec'] ?? $rule['time_window_sec'])));
$ttlMin    = min(10080, max(5, (int)($data['block_ttl_minutes'] ?? $rule['block_ttl_minutes'])));
$enabled   = isset($data['enabled']) ? ($data['enabled'] ? 1 : 0) : (int)$rule['enabled'];
$autoBlock = isset($data['auto_block']) ? ($data['auto_block'] ? 1 : 0) : (int)$rule['auto_block'];

$pdo->prepare(
    'UPDATE detection_rules
     SET threshold_count = ?, time_window_sec = ?, block_ttl_minutes = ?, enabled = ?, is_enabled = ?, auto_block = ?
     WHERE id = ?'
)->execute([$threshold, $windowSec, $ttlMin, $enabled, $enabled, $autoBlock, $ruleId]);

$pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'RULE_UPDATE', ?)")
    ->execute([$actor['username'], "Tuned rule [{$rule['rule_name']}]: threshold={$threshold}/{$windowSec}s, enabled={$enabled}, auto_block={$autoBlock}, TTL={$ttlMin}m."]);

jsonResponse(200, ['status' => 'success', 'message' => "Saved configuration for \"{$rule['rule_name']}\"."]);
