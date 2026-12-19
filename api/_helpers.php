<?php
declare(strict_types=1);

const DEFAULT_ANALYST_PERMS = [
    'view_logs'      => true,
    'triage_alerts'  => true,
    'block_ips'      => true,
    'tune_rules'     => false,
    'export_reports' => true,
];

function jsonResponse(int $code, array $payload): never {
    http_response_code($code);
    echo json_encode($payload);
    exit;
}

function readJsonBody(): array {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw ?: '', true);
    return is_array($data) ? $data : [];
}

function normalizeRole(string $role): string {
    $r = strtoupper(trim($role));
    return ($r === 'ANALYST' || $r === 'SOC' || $r === 'SOC_ANALYST') ? 'SOC_ANALYST' : $r;
}

function parseUserPermissions(?string $json, string $role = 'SOC_ANALYST'): array {
    $perms = DEFAULT_ANALYST_PERMS;
    if (normalizeRole($role) === 'ADMIN') {
        $perms['tune_rules'] = true;
    }
    if ($json) {
        $decoded = json_decode($json, true);
        if (is_array($decoded)) {
            $perms = array_merge($perms, $decoded);
        }
    }
    return $perms;
}

/**
 * Validates PHP session AND checks live DB status so deactivated users are kicked out immediately.
 */
function requireActiveSession(PDO $pdo): array {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $userId = (int)($_SESSION['user_id'] ?? 0);
    if ($userId <= 0) {
        jsonResponse(401, ['status' => 'error', 'authenticated' => false, 'message' => 'Authentication required.']);
    }

    $stmt = $pdo->prepare('SELECT id, username, full_name, email, role, status, shift, permissions_json FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$userId]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user || strtoupper((string)$user['status']) !== 'ACTIVE') {
        $_SESSION = [];
        session_destroy();
        jsonResponse(401, ['status' => 'error', 'authenticated' => false, 'message' => 'Session expired or account deactivated.']);
    }

    $user['role'] = normalizeRole((string)$user['role']);
    $_SESSION['username']  = $user['username'];
    $_SESSION['full_name'] = $user['full_name'];
    $_SESSION['role']      = $user['role'];
    return $user;
}

function requireRole(array $user, array $allowedRoles): void {
    if (!in_array($user['role'], $allowedRoles, true)) {
        jsonResponse(403, ['status' => 'error', 'message' => 'Insufficient role permissions for this operation.']);
    }
}

function getAutomationSettings(PDO $pdo): array {
    $defaults = [
        'live_stream_enabled'     => '1',
        'soar_auto_block_enabled' => '1',
        'auto_assign_enabled'     => '1',
        'ai_auto_triage_enabled'  => '1',
        'safe_allowlist_ips'      => '127.0.0.1,::1,10.0.0.1',
    ];
    $rows = $pdo->query('SELECT setting_key, setting_value FROM automation_settings')->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $row) {
        $defaults[$row['setting_key']] = (string)$row['setting_value'];
    }
    return $defaults;
}

function expireStaleBlocks(PDO $pdo): void {
    $expired = $pdo->query(
        "SELECT ip_address FROM blocked_ips WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= NOW()"
    )->fetchAll(PDO::FETCH_COLUMN);

    if (!$expired) {
        return;
    }

    $pdo->exec("UPDATE blocked_ips SET status = 'RELEASED', expires_at = NULL WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= NOW()");
    $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES ('AI_AUTOPILOT', 'AUTO_BLOCK_EXPIRED', ?)");
    foreach ($expired as $ip) {
        $audit->execute(["Temporary SOAR block on IP {$ip} expired and was automatically released."]);
    }
}

function isProtectedAllowlistIp(string $ip, string $allowlistCsv): bool {
    $ip = trim($ip);
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return true;
    }
    if ($ip === '0.0.0.0' || $ip === '127.0.0.1' || $ip === '::1') {
        return true;
    }
    $list = array_filter(array_map('trim', explode(',', $allowlistCsv)));
    return in_array($ip, $list, true);
}

function pickLeastLoadedAnalyst(PDO $pdo): ?string {
    $stmt = $pdo->query(
        "SELECT u.username
         FROM users u
         WHERE u.status = 'ACTIVE' AND UPPER(u.role) IN ('SOC_ANALYST', 'ANALYST')
         ORDER BY (
             SELECT COUNT(*) FROM alerts a
             WHERE a.assigned_to = u.username AND a.status IN ('OPEN', 'INVESTIGATING')
         ) ASC, u.id ASC
         LIMIT 1"
    );
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ? (string)$row['username'] : null;
}

function runGeminiJson(string $systemInstruction, string $prompt, array $schema): array {
    $apiKey = getenv('GEMINI_API_KEY') ?: '';
    if ($apiKey === '') {
        throw new RuntimeException('AI features require GEMINI_API_KEY configured on the server.', 503);
    }

    $url = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=' . urlencode($apiKey);
    $body = [
        'systemInstruction' => ['parts' => [['text' => $systemInstruction]]],
        'contents' => [['role' => 'user', 'parts' => [['text' => $prompt]]]],
        'generationConfig' => [
            'responseMimeType' => 'application/json',
            'responseSchema'   => $schema,
        ],
    ];

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_POSTFIELDS     => json_encode($body),
        CURLOPT_TIMEOUT        => 25,
    ]);
    $raw  = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($raw === false) {
        throw new RuntimeException("Gemini request failed: {$err}", 502);
    }
    $decoded = json_decode($raw, true);
    if ($code >= 400) {
        $msg = $decoded['error']['message'] ?? "Gemini API returned HTTP {$code}.";
        throw new RuntimeException($msg, $code);
    }
    $text = $decoded['candidates'][0]['content']['parts'][0]['text'] ?? '';
    $json = json_decode((string)$text, true);
    if (!is_array($json)) {
        throw new RuntimeException('Invalid JSON returned from Gemini.', 502);
    }
    return $json;
}

function triageAlertWithGemini(PDO $pdo, string $alertUid, string $actor = 'AI_AUTOPILOT'): array {
    $stmt = $pdo->prepare('SELECT * FROM alerts WHERE alert_uid = ? LIMIT 1');
    $stmt->execute([$alertUid]);
    $alert = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$alert) {
        throw new RuntimeException("Alert {$alertUid} not found.", 404);
    }

    $logStmt = $pdo->prepare(
        'SELECT event_time, host, source_ip, username, event_dataset, log_level, message
         FROM security_logs WHERE source_ip = ? OR host = ? ORDER BY event_time DESC, id DESC LIMIT 12'
    );
    $logStmt->execute([$alert['source_ip'] ?? '', $alert['host'] ?? '']);
    $relatedLogs = $logStmt->fetchAll(PDO::FETCH_ASSOC);

    $blockState = null;
    if (!empty($alert['source_ip'])) {
        $bStmt = $pdo->prepare('SELECT ip_address, status, blocked_by, expires_at, reason FROM blocked_ips WHERE ip_address = ? LIMIT 1');
        $bStmt->execute([$alert['source_ip']]);
        $blockState = $bStmt->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    $schema = [
        'type' => 'OBJECT',
        'properties' => [
            'executive_summary'         => ['type' => 'STRING'],
            'likely_root_cause'         => ['type' => 'STRING'],
            'mitre_technique'           => ['type' => 'STRING'],
            'false_positive_likelihood' => ['type' => 'STRING'],
            'recommended_actions'       => ['type' => 'ARRAY', 'items' => ['type' => 'STRING']],
            'suggested_kql_pivot'       => ['type' => 'STRING'],
        ],
        'required' => [
            'executive_summary', 'likely_root_cause', 'mitre_technique',
            'false_positive_likelihood', 'recommended_actions', 'suggested_kql_pivot',
        ],
    ];

    $triage = runGeminiJson(
        'You are a Principal Tier-3 SOC Analyst inside OBSIDIAN SIEM. Analyze the correlated alert and logs strictly and return actionable structured triage JSON.',
        json_encode(['alert' => $alert, 'related_logs' => $relatedLogs, 'block_state' => $blockState]),
        $schema
    );

    $upd = $pdo->prepare('UPDATE alerts SET ai_summary = ?, ai_playbook_json = ? WHERE alert_uid = ?');
    $upd->execute([$triage['executive_summary'], json_encode($triage), $alertUid]);

    $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (?, 'AI_TRIAGE_RUN', ?)")
        ->execute([$actor, "Gemini AI triage completed for {$alertUid} ({$triage['mitre_technique']}, FP risk: {$triage['false_positive_likelihood']})."]);

    $stmt->execute([$alertUid]);
    return ['alert' => $stmt->fetch(PDO::FETCH_ASSOC), 'triage' => $triage];
}

function ingestLogs(PDO $pdo, array $entries): array {
    expireStaleBlocks($pdo);
    $settings      = getAutomationSettings($pdo);
    $soarEnabled   = ($settings['soar_auto_block_enabled'] ?? '1') !== '0';
    $autoAssign    = ($settings['auto_assign_enabled'] ?? '1') !== '0';
    $aiAutoTriage  = ($settings['ai_auto_triage_enabled'] ?? '1') !== '0';
    $safeAllowlist = (string)($settings['safe_allowlist_ips'] ?? '');

    $activeRules = $pdo->query('SELECT * FROM detection_rules WHERE enabled = 1 AND is_enabled = 1')->fetchAll(PDO::FETCH_ASSOC);

    $insertLog = $pdo->prepare(
        'INSERT INTO security_logs (event_time, host, source_ip, username, event_dataset, log_level, message, raw_json)
         VALUES (NOW(), ?, ?, ?, ?, ?, ?, ?)'
    );
    $insertAlert = $pdo->prepare(
        'INSERT INTO alerts (rule_id, alert_uid, title, severity, status, host, source_ip, username, mitre_tactic, ai_confidence, ai_summary, ai_action_taken, assigned_to, priority, event_count, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())'
    );
    $insertAudit = $pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)');
    $upsertBlock = $pdo->prepare(
        "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status, expires_at, blocked_at)
         VALUES (?, ?, 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL ? MINUTE), NOW())
         ON DUPLICATE KEY UPDATE
           reason = VALUES(reason),
           blocked_by = 'AI_AUTOPILOT',
           status = 'ACTIVE',
           expires_at = VALUES(expires_at),
           blocked_at = NOW()"
    );

    $ingestedCount       = 0;
    $alertsTriggered     = [];
    $autonomousActions   = [];
    $correlationProgress = [];
    $criticalToTriage    = [];

    foreach ($entries as $log) {
        if (!is_array($log)) {
            continue;
        }
        $host     = substr((string)($log['host'] ?? 'unknown-host'), 0, 100);
        $sourceIp = substr((string)($log['source_ip'] ?? '0.0.0.0'), 0, 45);
        $username = substr((string)($log['username'] ?? 'SYSTEM'), 0, 100);
        $dataset  = substr((string)($log['event_dataset'] ?? 'system.syslog'), 0, 100);
        $level    = substr(strtoupper((string)($log['log_level'] ?? 'INFO')), 0, 20);
        $message  = (string)($log['message'] ?? '');

        $insertLog->execute([$host, $sourceIp, $username, $dataset, $level, $message, json_encode($log)]);
        $ingestedCount++;

        foreach ($activeRules as $rule) {
            $patterns = array_values(array_filter(array_map('trim', explode(',', (string)($rule['pattern_keyword'] ?? '')))));
            $matched  = false;
            foreach ($patterns as $pat) {
                if (stripos($message, $pat) !== false) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                continue;
            }

            $windowSec   = max(10, (int)($rule['time_window_sec'] ?? 60));
            $threshold   = max(1, (int)($rule['threshold_count'] ?? 1));
            $cooldownSec = max(30, (int)($rule['cooldown_sec'] ?? 300));
            $blockTtlMin = max(5, (int)($rule['block_ttl_minutes'] ?? 120));

            // Sliding-window correlation
            $matchCount = 1;
            if ($threshold > 1) {
                $winStmt = $pdo->prepare(
                    'SELECT message FROM security_logs WHERE source_ip = ? AND event_time >= DATE_SUB(NOW(), INTERVAL ? SECOND)'
                );
                $winStmt->execute([$sourceIp, $windowSec]);
                $recent = $winStmt->fetchAll(PDO::FETCH_COLUMN);
                $matchCount = 0;
                foreach ($recent as $msg) {
                    foreach ($patterns as $pat) {
                        if (stripos((string)$msg, $pat) !== false) {
                            $matchCount++;
                            break;
                        }
                    }
                }
                if ($matchCount < $threshold) {
                    $correlationProgress[] = [
                        'rule_name'       => $rule['rule_name'],
                        'current_count'   => $matchCount,
                        'threshold_count' => $threshold,
                    ];
                    continue;
                }
            }

            // Cooldown deduplication
            $dupStmt = $pdo->prepare(
                "SELECT * FROM alerts
                 WHERE rule_id = ? AND source_ip = ? AND host = ?
                   AND status IN ('OPEN', 'INVESTIGATING')
                   AND COALESCE(last_seen, created_at) >= DATE_SUB(NOW(), INTERVAL ? SECOND)
                 ORDER BY id DESC LIMIT 1"
            );
            $dupStmt->execute([$rule['id'], $sourceIp, $host, $cooldownSec]);
            $existingOpen = $dupStmt->fetch(PDO::FETCH_ASSOC);

            if ($existingOpen) {
                $nextCount = max($matchCount, (int)($existingOpen['event_count'] ?? 1) + 1);
                $baseConf  = ($rule['severity'] === 'CRITICAL') ? 96 : 88;
                $bumped    = min(99, max((int)($existingOpen['ai_confidence'] ?? 80), $baseConf) + 1);
                $summary   = "Correlated {$nextCount} matching events for [{$rule['rule_name']}] on {$host} from {$sourceIp} (deduplicated within {$cooldownSec}s cooldown).";
                $pdo->prepare('UPDATE alerts SET event_count = ?, last_seen = NOW(), ai_confidence = ?, ai_summary = ? WHERE id = ?')
                    ->execute([$nextCount, $bumped, $summary, $existingOpen['id']]);

                $alertsTriggered[] = [
                    'alert_uid'    => $existingOpen['alert_uid'],
                    'title'        => $existingOpen['title'],
                    'severity'     => $existingOpen['severity'],
                    'confidence'   => "{$bumped}%",
                    'deduplicated' => true,
                    'assigned_to'  => $existingOpen['assigned_to'],
                ];
                $autonomousActions[] = "Deduplicated repeat hit into existing incident {$existingOpen['alert_uid']} (count: {$nextCount}).";
                continue;
            }

            // New alert + Auto-assign + Guarded SOAR block
            $alertUid   = 'ALT-' . strtoupper(bin2hex(random_bytes(3)));
            $confidence = ($rule['severity'] === 'CRITICAL') ? 96 : (($rule['severity'] === 'HIGH') ? 88 : 75);
            $actionTags = [];
            $assignee   = null;
            $nextStatus = 'OPEN';
            $priority   = ($rule['severity'] === 'CRITICAL') ? 'P1' : (($rule['severity'] === 'HIGH') ? 'P2' : 'P3');

            if ($autoAssign && in_array($rule['severity'], ['CRITICAL', 'HIGH'], true)) {
                $assignee = pickLeastLoadedAnalyst($pdo);
                if ($assignee) {
                    $nextStatus   = 'INVESTIGATING';
                    $actionTags[] = "AUTO_ASSIGN:{$assignee}";
                    $msg = "Auto-assigned {$rule['severity']} incident {$alertUid} ({$rule['rule_name']}) to lowest-workload SOC Analyst {$assignee}.";
                    $insertAudit->execute(['AI_AUTOPILOT', 'AUTO_ASSIGN_ANALYST', $msg]);
                    $autonomousActions[] = $msg;
                }
            }

            if ($soarEnabled && (int)$rule['auto_block'] === 1 && $confidence >= 85) {
                if (isProtectedAllowlistIp($sourceIp, $safeAllowlist)) {
                    $skipMsg = "SOAR allowlist guardrail protected IP {$sourceIp} during {$alertUid}; escalated to SOC queue without perimeter block.";
                    $insertAudit->execute(['AI_AUTOPILOT', 'SOAR_ALLOWLIST_SKIP', $skipMsg]);
                    $actionTags[] = 'ALLOWLIST_GUARDED';
                    $autonomousActions[] = $skipMsg;
                } else {
                    $blockMsg = "SOAR Auto-Block enforced on {$sourceIp} ({$blockTtlMin}m TTL, Confidence: {$confidence}%) following {$alertUid}.";
                    $insertAudit->execute(['AI_AUTOPILOT', 'AUTO_BLOCK_IP', $blockMsg]);
                    $upsertBlock->execute([$sourceIp, $blockMsg, $blockTtlMin]);
                    $actionTags[] = 'AUTO_BLOCK_IP';
                    $autonomousActions[] = $blockMsg;
                }
            }

            $aiSummary = $threshold > 1
                ? "Correlated {$matchCount} matching events within {$windowSec}s for [{$rule['rule_name']}] on host {$host} from IP {$sourceIp}."
                : "Detection engine matched [{$rule['rule_name']}] on host {$host} from IP {$sourceIp}. Pattern '" . ($patterns[0] ?? '') . "' observed.";

            $insertAlert->execute([
                $rule['id'], $alertUid, $rule['rule_name'], $rule['severity'], $nextStatus,
                $host, $sourceIp, $username, $rule['mitre_tactic'] ?: 'TA0001 - Initial Access',
                $confidence, $aiSummary, implode(' · ', $actionTags) ?: null, $assignee, $priority, $matchCount
            ]);

            $alertsTriggered[] = [
                'alert_uid'   => $alertUid,
                'title'       => $rule['rule_name'],
                'severity'    => $rule['severity'],
                'confidence'  => "{$confidence}%",
                'assigned_to' => $assignee,
            ];

            if ($aiAutoTriage && $rule['severity'] === 'CRITICAL' && (getenv('GEMINI_API_KEY') ?: '') !== '') {
                $criticalToTriage[] = $alertUid;
            }
        }
    }

    if (!empty($criticalToTriage)) {
        try {
            triageAlertWithGemini($pdo, $criticalToTriage[0], 'AI_AUTOPILOT');
        } catch (Throwable $e) {
            error_log('Auto Gemini triage skipped: ' . $e->getMessage());
        }
    }

    return [
        'status'               => 'success',
        'ingested_logs'        => $ingestedCount,
        'alerts_triggered'     => $alertsTriggered,
        'autonomous_actions'   => $autonomousActions,
        'correlation_progress' => $correlationProgress,
    ];
}
