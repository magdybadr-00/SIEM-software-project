<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../_helpers.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$actor = requireActiveSession($pdo);
requireRole($actor, ['ADMIN', 'MANAGER']);
$data     = readJsonBody();
$template = trim((string)($data['template'] ?? 'executive'));
$period   = trim((string)($data['period'] ?? 'last-7d'));

try {
    expireStaleBlocks($pdo);
    $metrics = [
        'open_alerts'          => (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")->fetchColumn(),
        'investigating_alerts' => (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'INVESTIGATING'")->fetchColumn(),
        'confirmed_threats'    => (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'CONFIRMED'")->fetchColumn(),
        'false_positives'      => (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'FALSE_POSITIVE'")->fetchColumn(),
        'total_logs'           => (int)$pdo->query('SELECT COUNT(*) FROM security_logs')->fetchColumn(),
        'active_blocked_ips'   => (int)$pdo->query("SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE'")->fetchColumn(),
        'top_alerts'           => $pdo->query('SELECT alert_uid, title, severity, status, source_ip, host, assigned_to, mitre_tactic, event_count FROM alerts ORDER BY id DESC LIMIT 10')->fetchAll(PDO::FETCH_ASSOC),
        'active_analysts'      => $pdo->query("SELECT username, full_name, shift FROM users WHERE status = 'ACTIVE' AND UPPER(role) IN ('SOC_ANALYST','ANALYST')")->fetchAll(PDO::FETCH_ASSOC),
    ];

    $schema = [
        'type' => 'OBJECT',
        'properties' => [
            'headline'             => ['type' => 'STRING'],
            'risk_posture'         => ['type' => 'STRING'],
            'strategic_assessment' => ['type' => 'STRING'],
            'key_recommendations'  => ['type' => 'ARRAY', 'items' => ['type' => 'STRING']],
        ],
        'required' => ['headline', 'risk_posture', 'strategic_assessment', 'key_recommendations'],
    ];

    $report = runGeminiJson(
        'You are generating an executive cybersecurity report for OBSIDIAN SIEM management. Rely strictly on the metrics JSON provided and avoid fabricated statistics.',
        json_encode(['template' => $template, 'period' => $period, 'metrics' => $metrics]),
        $schema
    );

    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'AI_REPORT_GENERATE', ?)")
        ->execute([$actor['username'], "Generated AI {$template} report brief ({$period}) by {$actor['username']}."]);

    jsonResponse(200, ['status' => 'success', 'report' => $report, 'metrics' => $metrics]);
} catch (Throwable $e) {
    $code = ($e->getCode() >= 400 && $e->getCode() < 600) ? $e->getCode() : 500;
    jsonResponse($code, ['status' => 'error', 'message' => $e->getMessage()]);
}
