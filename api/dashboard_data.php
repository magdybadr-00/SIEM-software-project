<?php
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";
require_once __DIR__ . "/_helpers.php";

requireActiveSession($pdo);

try {
    expireStaleBlocks($pdo);

    $openAlerts     = (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")->fetchColumn();
    $investigating  = (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'INVESTIGATING'")->fetchColumn();
    $truePositives  = (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'CONFIRMED'")->fetchColumn();
    $falsePositives = (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'FALSE_POSITIVE'")->fetchColumn();
    $resolvedToday  = (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE status IN ('RESOLVED','CONFIRMED','FALSE_POSITIVE') AND DATE(created_at) = CURDATE()")->fetchColumn();
    $totalLogs      = (int)$pdo->query('SELECT COUNT(*) FROM security_logs')->fetchColumn();
    $activeBlocks   = (int)$pdo->query("SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE'")->fetchColumn();

    $alerts  = $pdo->query('SELECT * FROM alerts ORDER BY COALESCE(last_seen, created_at) DESC, id DESC LIMIT 60')->fetchAll(PDO::FETCH_ASSOC);
    $logs    = $pdo->query('SELECT * FROM security_logs ORDER BY event_time DESC, id DESC LIMIT 120')->fetchAll(PDO::FETCH_ASSOC);
    $audit   = $pdo->query('SELECT * FROM audit_trail ORDER BY created_at DESC, id DESC LIMIT 50')->fetchAll(PDO::FETCH_ASSOC);
    $rules   = $pdo->query('SELECT * FROM detection_rules ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
    $blocked = $pdo->query('SELECT id, ip_address, reason, blocked_by, status, expires_at, blocked_at, blocked_at AS created_at FROM blocked_ips ORDER BY blocked_at DESC, id DESC')->fetchAll(PDO::FETCH_ASSOC);
    $reports = $pdo->query('SELECT * FROM incident_reports ORDER BY created_at DESC, id DESC LIMIT 25')->fetchAll(PDO::FETCH_ASSOC);

    $analysts = $pdo->query(
        "SELECT u.id, u.username, u.full_name, u.status, u.shift,
                (SELECT COUNT(*) FROM alerts a WHERE a.assigned_to = u.username AND a.status IN ('OPEN','INVESTIGATING')) AS open_alert_count
         FROM users u
         WHERE UPPER(u.role) IN ('SOC_ANALYST', 'ANALYST')
         ORDER BY u.id ASC"
    )->fetchAll(PDO::FETCH_ASSOC);

    $activeAnalysts = count(array_filter($analysts, fn($a) => strtoupper((string)$a['status']) === 'ACTIVE'));

    jsonResponse(200, [
        'status'              => 'success',
        'ai_available'        => (getenv('GEMINI_API_KEY') ?: '') !== '',
        'automation_settings' => getAutomationSettings($pdo),
        'metrics' => [
            'open_alerts'          => $openAlerts,
            'investigating_alerts' => $investigating,
            'true_positives'       => $truePositives,
            'false_positives'      => $falsePositives,
            'resolved_today'       => $resolvedToday,
            'total_logs'           => $totalLogs,
            'blocked_ips'          => $activeBlocks,
            'active_analysts'      => $activeAnalysts,
        ],
        'alerts'           => $alerts,
        'logs'             => $logs,
        'audit_trail'      => $audit,
        'rules'            => $rules,
        'blocked_ips'      => $blocked,
        'analysts'         => $analysts,
        'incident_reports' => $reports,
    ]);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM dashboard_data error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'message' => 'Failed to fetch SIEM telemetry.']);
}
