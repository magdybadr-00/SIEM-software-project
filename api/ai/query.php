<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

requireActiveSession($pdo);
$data     = readJsonBody();
$question = trim((string)($data['question'] ?? ''));
if ($question === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'Please enter a natural-language question.']);
}

try {
    $schema = [
        'type' => 'OBJECT',
        'properties' => [
            'kql_query'   => ['type' => 'STRING'],
            'explanation' => ['type' => 'STRING'],
        ],
        'required' => ['kql_query', 'explanation'],
    ];

    $res = runGeminiJson(
        'Translate the user request into an OBSIDIAN SIEM filter query string. Supported prefixes: severity: (CRITICAL/HIGH/MEDIUM/LOW), level: (INFO/ERROR/CRITICAL), status: (OPEN/INVESTIGATING/CONFIRMED/FALSE_POSITIVE), ip:, host:, user:, tactic: (e.g. TA0006), dataset:, type: (ai/manual).',
        $question,
        $schema
    );
    jsonResponse(200, ['status' => 'success'] + $res);
} catch (Throwable $e) {
    $code = ($e->getCode() >= 400 && $e->getCode() < 600) ? $e->getCode() : 500;
    jsonResponse($code, ['status' => 'error', 'message' => $e->getMessage()]);
}
