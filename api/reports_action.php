<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor   = requireActiveSession($pdo);
$data    = readJsonBody();
$uid     = trim((string)($data['alert_uid'] ?? ''));
$pattern = trim((string)($data['pattern'] ?? ''));
$summary = trim((string)($data['summary'] ?? ''));
$suggest = trim((string)($data['rule_suggestion'] ?? ''));

if ($uid === '' || $summary === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'Alert ID and incident summary are required.']);
}

$pdo->prepare('INSERT INTO incident_reports (alert_uid, pattern, summary, rule_suggestion, filed_by) VALUES (?, ?, ?, ?, ?)')
    ->execute([$uid, $pattern, $summary, $suggest, $actor['username']]);

$pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'REPORT_FILE', ?)")
    ->execute([$actor['username'], "Incident report filed for {$uid}" . ($pattern ? " ({$pattern})" : '') . " by {$actor['username']}."]);

jsonResponse(200, ['status' => 'success', 'message' => 'Incident report saved to database.']);
