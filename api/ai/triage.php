<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor = requireActiveSession($pdo);
$data  = readJsonBody();
$uid   = trim((string)($data['alert_uid'] ?? ''));
if ($uid === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'alert_uid is required.']);
}

try {
    $result = triageAlertWithGemini($pdo, $uid, $actor['username']);
    jsonResponse(200, ['status' => 'success'] + $result);
} catch (Throwable $e) {
    $code = ($e->getCode() >= 400 && $e->getCode() < 600) ? $e->getCode() : 500;
    jsonResponse($code, ['status' => 'error', 'message' => $e->getMessage()]);
}
