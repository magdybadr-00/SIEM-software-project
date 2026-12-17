<?php
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";
require_once __DIR__ . "/_helpers.php";

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

$authorized = false;
if (!empty($_SESSION['user_id'])) {
    requireActiveSession($pdo);
    $authorized = true;
} else {
    $apiKey = $_SERVER['HTTP_X_API_KEY'] ?? '';
    if ($apiKey !== '') {
        $stmt = $pdo->prepare("SELECT id FROM data_sources WHERE api_key = ? AND status = 'ACTIVE' LIMIT 1");
        $stmt->execute([$apiKey]);
        if ($src = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $pdo->prepare('UPDATE data_sources SET last_seen = NOW() WHERE id = ?')->execute([$src['id']]);
            $authorized = true;
        }
    }
}

if (!$authorized) {
    jsonResponse(401, ['status' => 'error', 'message' => 'Valid X-API-Key or operator session required.']);
}

$payload = readJsonBody();
if (empty($payload)) {
    jsonResponse(400, ['status' => 'error', 'message' => 'Invalid JSON payload.']);
}

$logs = isset($payload[0]) ? $payload : [$payload];
jsonResponse(200, ingestLogs($pdo, $logs));
