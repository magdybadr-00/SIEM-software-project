<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../classes/AuthController.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$data = readJsonBody();
$auth = new AuthController();
$res  = $auth->login((string)($data['username'] ?? ''), (string)($data['password'] ?? ''));

jsonResponse($res['code'], $res['body']);
