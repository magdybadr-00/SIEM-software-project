<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../classes/LogIngestionEngine.php';
require_once __DIR__ . '/_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

$engine     = new LogIngestionEngine();
$apiKey     = (string)($_SERVER['HTTP_X_API_KEY'] ?? '');
$authorized = false;

if (!empty($_SESSION['user_id'])) {
    requireActiveSession(DatabaseConnection::getConnection());
    $authorized = true;
} elseif ($apiKey !== '' && $engine->verifyApiKey($apiKey)) {
    $authorized = true;
}

if (!$authorized) {
    jsonResponse(401, ['status' => 'error', 'message' => 'Valid X-API-Key or operator session required.']);
}

$payload = readJsonBody();
if (empty($payload)) {
    jsonResponse(400, ['status' => 'error', 'message' => 'Invalid JSON payload.']);
}

jsonResponse(200, $engine->ingestLog($payload, $apiKey));
