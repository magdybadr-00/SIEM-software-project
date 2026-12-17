<?php
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";

$rawInput = file_get_contents("php://input");
$payload = json_decode($rawInput, true);

if (!$payload || !is_array($payload)) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Invalid JSON payload."]);
    exit;
}

$logs = isset($payload[0]) ? $payload : [$payload];

try {
    $rulesStmt = $pdo->query("SELECT * FROM detection_rules WHERE enabled = 1");
    $activeRules = $rulesStmt->fetchAll();

    $ingestedCount = 0;
    $alertsTriggered = [];
    $autonomousActions = [];

    $insertLog = $pdo->prepare(
        "INSERT INTO security_logs (event_time, host, source_ip, username, event_dataset, log_level, message, raw_json)
         VALUES (NOW(), :host, :source_ip, :username, :dataset, :level, :message, :raw_json)"
    );

    $insertAlert = $pdo->prepare(
        "INSERT INTO alerts (alert_uid, title, severity, status, host, source_ip, username, mitre_tactic, ai_confidence, ai_summary)
         VALUES (:uid, :title, :severity, 'OPEN', :host, :source_ip, :username, :mitre, :confidence, :summary)"
    );

    $insertAudit = $pdo->prepare(
        "INSERT INTO audit_trail (actor, action_type, details)
         VALUES (:actor, :action_type, :details)"
    );

    $upsertBlock = $pdo->prepare(
        "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status)
         VALUES (:ip, :reason, 'AI_AUTOPILOT', 'ACTIVE')
         ON DUPLICATE KEY UPDATE
            reason = VALUES(reason),
            blocked_by = 'AI_AUTOPILOT',
            status = 'ACTIVE',
            blocked_at = CURRENT_TIMESTAMP"
    );

    foreach ($logs as $log) {
        if (!is_array($log)) {
            continue;
        }
        $host     = (string)($log['host'] ?? 'unknown-host');
        $sourceIp = (string)($log['source_ip'] ?? '0.0.0.0');
        $username = (string)($log['username'] ?? 'SYSTEM');
        $dataset  = (string)($log['event_dataset'] ?? 'system.syslog');
        $level    = strtoupper((string)($log['log_level'] ?? 'INFO'));
        $message  = (string)($log['message'] ?? '');

        $insertLog->execute([
            'host'      => $host,
            'source_ip' => $sourceIp,
            'username'  => $username,
            'dataset'   => $dataset,
            'level'     => $level,
            'message'   => $message,
            'raw_json'  => json_encode($log)
        ]);
        $ingestedCount++;

        foreach ($activeRules as $rule) {
            $pattern = (string)($rule['pattern_keyword'] ?? '');
            if ($pattern !== '' && stripos($message, $pattern) !== false) {
                $alertUid   = 'ALT-' . strtoupper(bin2hex(random_bytes(3)));
                $confidence = ($rule['severity'] === 'CRITICAL') ? 96 : (($rule['severity'] === 'HIGH') ? 88 : 75);
                $aiSummary  = "AI Engine matched rule [{$rule['rule_name']}] on host {$host} from IP {$sourceIp}. Pattern '{$pattern}' detected.";

                $insertAlert->execute([
                    'uid'        => $alertUid,
                    'title'      => $rule['rule_name'],
                    'severity'   => $rule['severity'],
                    'host'       => $host,
                    'source_ip'  => $sourceIp,
                    'username'   => $username,
                    'mitre'      => $rule['mitre_tactic'] ?? 'TA0001 - Initial Access',
                    'confidence' => $confidence,
                    'summary'    => $aiSummary
                ]);

                $alertsTriggered[] = [
                    "alert_uid"  => $alertUid,
                    "title"      => $rule['rule_name'],
                    "severity"   => $rule['severity'],
                    "confidence" => $confidence . "%"
                ];

                if ($confidence >= 85 && $sourceIp !== '0.0.0.0' && $sourceIp !== '127.0.0.1') {
                    $actionDetails = "AI Auto-Pilot blocked malicious IP {$sourceIp} (Confidence: {$confidence}%) following alert {$alertUid}.";
                    $insertAudit->execute([
                        'actor'       => 'AI_AUTOPILOT',
                        'action_type' => 'AUTO_BLOCK_IP',
                        'details'     => $actionDetails
                    ]);
                    $upsertBlock->execute([
                        'ip'     => $sourceIp,
                        'reason' => $actionDetails
                    ]);
                    $autonomousActions[] = $actionDetails;
                }
            }
        }
    }

    echo json_encode([
        "status"             => "success",
        "ingested_logs"      => $ingestedCount,
        "alerts_triggered"   => $alertsTriggered,
        "autonomous_actions" => $autonomousActions
    ]);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM ingest error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Log ingestion error."]);
}
