<?php
header("Content-Type: application/json; charset=UTF-8");
require_once "../config/db.php";

try {
    $openAlerts = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")->fetchColumn();
    $truePositives = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'CONFIRMED'")->fetchColumn();
    $falsePositives = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'FALSE_POSITIVE'")->fetchColumn();
    $resolvedToday = $pdo->query("SELECT COUNT(*) FROM alerts WHERE status IN ('RESOLVED', 'CONFIRMED', 'FALSE_POSITIVE') AND DATE(created_at) = CURDATE()")->fetchColumn();
    $totalLogs = $pdo->query("SELECT COUNT(*) FROM security_logs")->fetchColumn();

    $alertsStmt = $pdo->query("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 25");
    $alerts = $alertsStmt->fetchAll();

    $logsStmt = $pdo->query("SELECT * FROM security_logs ORDER BY event_time DESC LIMIT 50");
    $logs = $logsStmt->fetchAll();

    $auditStmt = $pdo->query("SELECT * FROM audit_trail ORDER BY created_at DESC LIMIT 20");
    $audit = $auditStmt->fetchAll();

    $rulesStmt = $pdo->query("SELECT * FROM detection_rules ORDER BY id ASC");
    $rules = $rulesStmt->fetchAll();

    echo json_encode([
        "status" => "success",
        "metrics" => [
            "open_alerts"     => (int)$openAlerts,
            "true_positives"  => (int)$truePositives,
            "false_positives" => (int)$falsePositives,
            "resolved_today"  => (int)$resolvedToday,
            "total_logs"      => (int)$totalLogs
        ],
        "alerts"      => $alerts,
        "logs"        => $logs,
        "audit_trail" => $audit,
        "rules"       => $rules
    ]);

} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Fetch error: " . $e->getMessage()]);
}
?>
