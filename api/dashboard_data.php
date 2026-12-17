<?php
session_start();
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";

$userId = $_SESSION['user_id'] ?? null;
$username = $_SESSION['username'] ?? null;

if (!$userId && !$username) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Authentication required."]);
    exit;
}

try {
    $openAlerts     = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")->fetchColumn();
    $truePositives  = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'CONFIRMED'")->fetchColumn();
    $falsePositives = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'FALSE_POSITIVE'")->fetchColumn();
    $resolvedToday  = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status IN ('RESOLVED', 'CONFIRMED', 'FALSE_POSITIVE') AND DATE(created_at) = CURDATE()")->fetchColumn();
    $totalLogs      = $pdo->query("SELECT COUNT(*) FROM security_logs")->fetchColumn();
    $activeBlocks   = $pdo->query("SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE'")->fetchColumn();

    $alertsStmt = $pdo->query("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 50");
    $alerts = $alertsStmt->fetchAll();

    $logsStmt = $pdo->query("SELECT * FROM security_logs ORDER BY event_time DESC LIMIT 100");
    $logs = $logsStmt->fetchAll();

    $auditStmt = $pdo->query("SELECT * FROM audit_trail ORDER BY created_at DESC LIMIT 40");
    $audit = $auditStmt->fetchAll();

    $rulesStmt = $pdo->query("SELECT * FROM detection_rules ORDER BY id ASC");
    $rules = $rulesStmt->fetchAll();

    $blockedStmt = $pdo->query("SELECT id, ip_address, reason, blocked_by, status, blocked_at, blocked_at AS created_at FROM blocked_ips ORDER BY blocked_at DESC");
    $blockedIps = $blockedStmt->fetchAll();

    echo json_encode([
        "status" => "success",
        "metrics" => [
            "open_alerts"     => (int)$openAlerts,
            "true_positives"  => (int)$truePositives,
            "false_positives" => (int)$falsePositives,
            "resolved_today"  => (int)$resolvedToday,
            "total_logs"      => (int)$totalLogs,
            "blocked_ips"     => (int)$activeBlocks
        ],
        "alerts"      => $alerts,
        "logs"        => $logs,
        "audit_trail" => $audit,
        "rules"       => $rules,
        "blocked_ips" => $blockedIps
    ]);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM dashboard_data error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Failed to fetch SIEM telemetry."]);
}
