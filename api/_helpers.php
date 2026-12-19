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
            foreach (DEFAULT_ANALYST_PERMS as $k => $_default) {
                if (array_key_exists($k, $decoded) && is_bool($decoded[$k])) {
                    $perms[$k] = $decoded[$k];
                }
            }
        }
    }
    return $perms;
}

/**
 * Verifies same-origin header on cookie-authenticated mutating requests when Origin is present.
 */
function verifySameOrigin(): void {
    $method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    if (!in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
        return;
    }
    $origin = trim((string)($_SERVER['HTTP_ORIGIN'] ?? ''));
    if ($origin === '') {
        return;
    }
    $originHost = strtolower((string)(parse_url($origin, PHP_URL_HOST) ?? ''));
    $originPort = parse_url($origin, PHP_URL_PORT);
    $originAuthority = $originPort ? "{$originHost}:{$originPort}" : $originHost;
    $expectedHost = strtolower(trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? ''))[0]));

    if ($expectedHost !== '' && $originAuthority !== $expectedHost && $originHost !== $expectedHost) {
        jsonResponse(403, ['status' => 'error', 'message' => 'Cross-origin request rejected.']);
    }
}

/**
 * Validates PHP session AND checks live DB status so deactivated users are kicked out immediately.
 */
function requireActiveSession(PDO $pdo): array {
    verifySameOrigin();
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
    require_once __DIR__ . '/../classes/LogIngestionEngine.php';
    $engine = new LogIngestionEngine($pdo);
    return $engine->ingestLog($entries);
}
