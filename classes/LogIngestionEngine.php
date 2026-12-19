<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../api/_helpers.php';
require_once __DIR__ . '/strategies/StrategyRegistry.php';

/**
 * LogIngestionEngine (Phase II SDD Figure 5).
 * Validates X-API-Key, persists incoming JSON security logs, evaluates detection
 * rules using the Strategy pattern, deduplicates repeat hits within cooldown,
 * and triggers autonomous AI Auto-Pilot containment with allowlist guardrails.
 */
final class LogIngestionEngine
{
    private PDO $pdo;
    private StrategyRegistry $strategyRegistry;
    /** @var array<string, mixed>|array<int, mixed> */
    private array $rawPayload = [];
    /** @var array<int, array<string, mixed>> */
    private array $detectionRules = [];

    public function __construct(?PDO $pdo = null, ?StrategyRegistry $strategyRegistry = null)
    {
        $this->pdo              = $pdo ?? DatabaseConnection::getConnection();
        $this->strategyRegistry = $strategyRegistry ?? new StrategyRegistry();
        $this->reloadRules();
    }

    public function reloadRules(): void
    {
        $this->detectionRules = $this->pdo
            ->query('SELECT * FROM detection_rules WHERE enabled = 1 AND is_enabled = 1')
            ->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Verifies X-API-Key against SIEM_INGEST_API_KEY env var or active data_sources
     * using constant-time comparison.
     */
    public function verifyApiKey(string $apiKey): bool
    {
        $apiKey = trim($apiKey);
        if ($apiKey === '') {
            return false;
        }

        $envKey = trim((string)(getenv('SIEM_INGEST_API_KEY') ?: ''));
        if ($envKey !== '' && hash_equals($envKey, $apiKey)) {
            return true;
        }

        $rows = $this->pdo->query("SELECT id, api_key FROM data_sources WHERE status = 'ACTIVE'")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $src) {
            $storedKey = (string)($src['api_key'] ?? '');
            if ($storedKey !== '' && hash_equals($storedKey, $apiKey)) {
                $this->pdo->prepare('UPDATE data_sources SET last_seen = NOW() WHERE id = ?')->execute([(int)$src['id']]);
                return true;
            }
        }
        return false;
    }

    /**
     * Evaluates a log message against all active detection_rules using StrategyRegistry.
     *
     * @param array<string, mixed> $log
     * @return array<int, array{rule: array<string, mixed>, result: array<string, mixed>}>
     */
    public function evaluateRules(string $message, array $log = []): array
    {
        if (empty($this->detectionRules)) {
            $this->reloadRules();
        }
        $normalizedLog = array_merge($log, ['message' => $message]);
        $evaluations   = [];

        foreach ($this->detectionRules as $rule) {
            $strategy      = $this->strategyRegistry->resolve($rule);
            $evaluations[] = [
                'rule'   => $rule,
                'result' => $strategy->evaluate($normalizedLog, $rule, $this->pdo),
            ];
        }
        return $evaluations;
    }

    /**
     * Executes AI Auto-Pilot containment (workload auto-assign + guarded TTL IP block).
     *
     * @param array<string, mixed> $context
     */
    public function triggerAutoPilot(string $ip, array $context = []): bool
    {
        $alertUid      = (string)($context['alert_uid'] ?? '');
        $confidence    = (int)($context['confidence'] ?? 96);
        $rule          = is_array($context['rule'] ?? null) ? $context['rule'] : [];
        $soarEnabled   = (bool)($context['soar_enabled'] ?? true);
        $safeAllowlist = (string)($context['safe_allowlist'] ?? '');
        $blockTtlMin   = max(5, (int)($rule['block_ttl_minutes'] ?? 120));

        if (!$soarEnabled || (int)($rule['auto_block'] ?? 1) !== 1 || $confidence < 85) {
            return false;
        }

        $insertAudit = $this->pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)');
        if (isProtectedAllowlistIp($ip, $safeAllowlist)) {
            $skipMsg = "SOAR allowlist guardrail protected IP {$ip} during {$alertUid}; escalated to SOC queue without perimeter block.";
            $insertAudit->execute(['AI_AUTOPILOT', 'SOAR_ALLOWLIST_SKIP', $skipMsg]);
            return false;
        }

        $blockMsg = "SOAR Auto-Block enforced on {$ip} ({$blockTtlMin}m TTL, Confidence: {$confidence}%) following {$alertUid}.";
        $insertAudit->execute(['AI_AUTOPILOT', 'AUTO_BLOCK_IP', $blockMsg]);

        $this->pdo->prepare(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status, expires_at, blocked_at)
             VALUES (?, ?, 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL ? MINUTE), NOW())
             ON DUPLICATE KEY UPDATE
               reason = VALUES(reason),
               blocked_by = 'AI_AUTOPILOT',
               status = 'ACTIVE',
               expires_at = VALUES(expires_at),
               blocked_at = NOW()"
        )->execute([$ip, $blockMsg, $blockTtlMin]);

        return true;
    }

    /**
     * @param array<string, mixed>|array<int, mixed> $payload
     * @return array<string, mixed>
     */
    public function ingestLog(array $payload, string $apiKey = ''): array
    {
        $this->rawPayload = $payload;
        expireStaleBlocks($this->pdo);
        $this->reloadRules();

        $settings      = getAutomationSettings($this->pdo);
        $soarEnabled   = ($settings['soar_auto_block_enabled'] ?? '1') !== '0';
        $autoAssign    = ($settings['auto_assign_enabled'] ?? '1') !== '0';
        $aiAutoTriage  = ($settings['ai_auto_triage_enabled'] ?? '1') !== '0';
        $safeAllowlist = (string)($settings['safe_allowlist_ips'] ?? '');

        $entries     = array_is_list($payload) ? $payload : [$payload];
        $insertLog   = $this->pdo->prepare(
            'INSERT INTO security_logs (host, source_ip, username, event_dataset, log_level, message, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );
        $insertAlert = $this->pdo->prepare(
            'INSERT INTO alerts
             (rule_id, alert_uid, title, severity, status, host, source_ip, username, mitre_tactic, ai_confidence, ai_summary, ai_action_taken, assigned_to, priority, event_count, last_seen)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())'
        );
        $insertAudit = $this->pdo->prepare('INSERT INTO audit_trail (actor, action_type, details) VALUES (?, ?, ?)');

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

            $evaluations = $this->evaluateRules($message, [
                'host'      => $host,
                'source_ip' => $sourceIp,
                'username'  => $username,
            ]);

            foreach ($evaluations as $eval) {
                $rule   = $eval['rule'];
                $result = $eval['result'];

                if (!empty($result['pending_threshold'])) {
                    $correlationProgress[] = [
                        'rule_name'       => $rule['rule_name'],
                        'current_count'   => $result['match_count'],
                        'threshold_count' => $result['threshold'],
                    ];
                    continue;
                }
                if (empty($result['matched'])) {
                    continue;
                }

                $matchCount  = (int)$result['match_count'];
                $windowSec   = max(10, (int)($rule['time_window_sec'] ?? 60));
                $threshold   = max(1, (int)($rule['threshold_count'] ?? 1));
                $cooldownSec = max(30, (int)($rule['cooldown_sec'] ?? 300));
                $blockTtlMin = max(5, (int)($rule['block_ttl_minutes'] ?? 120));
                $patterns    = $result['patterns'] ?? [];

                // Cooldown deduplication
                $dupStmt = $this->pdo->prepare(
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
                    $this->pdo->prepare('UPDATE alerts SET event_count = ?, last_seen = NOW(), ai_confidence = ?, ai_summary = ? WHERE id = ?')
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
                    $assignee = pickLeastLoadedAnalyst($this->pdo);
                    if ($assignee) {
                        $nextStatus   = 'INVESTIGATING';
                        $actionTags[] = "AUTO_ASSIGN:{$assignee}";
                        $msg = "Auto-assigned {$rule['severity']} incident {$alertUid} ({$rule['rule_name']}) to lowest-workload SOC Analyst {$assignee}.";
                        $insertAudit->execute(['AI_AUTOPILOT', 'AUTO_ASSIGN_ANALYST', $msg]);
                        $autonomousActions[] = $msg;
                    }
                }

                if ($soarEnabled && (int)$rule['auto_block'] === 1 && $confidence >= 85) {
                    $wasBlocked = $this->triggerAutoPilot($sourceIp, [
                        'alert_uid'      => $alertUid,
                        'confidence'     => $confidence,
                        'rule'           => $rule,
                        'soar_enabled'   => $soarEnabled,
                        'safe_allowlist' => $safeAllowlist,
                    ]);
                    if ($wasBlocked) {
                        $actionTags[]        = 'AUTO_BLOCK_IP';
                        $autonomousActions[] = "SOAR Auto-Block enforced on {$sourceIp} ({$blockTtlMin}m TTL, Confidence: {$confidence}%) following {$alertUid}.";
                    } elseif (isProtectedAllowlistIp($sourceIp, $safeAllowlist)) {
                        $actionTags[]        = 'ALLOWLIST_GUARDED';
                        $autonomousActions[] = "SOAR allowlist guardrail protected IP {$sourceIp} during {$alertUid}; escalated to SOC queue without perimeter block.";
                    }
                }

                $aiSummary = $threshold > 1
                    ? "Correlated {$matchCount} matching events within {$windowSec}s for [{$rule['rule_name']}] on host {$host} from IP {$sourceIp}."
                    : "Detection engine matched [{$rule['rule_name']}] on host {$host} from IP {$sourceIp}. Pattern '" . ($patterns[0] ?? '') . "' observed.";

                $insertAlert->execute([
                    $rule['id'], $alertUid, $rule['rule_name'], $rule['severity'], $nextStatus,
                    $host, $sourceIp, $username, $rule['mitre_tactic'] ?: 'TA0001 - Initial Access',
                    $confidence, $aiSummary, implode(' · ', $actionTags) ?: null, $assignee, $priority, $matchCount,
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
                triageAlertWithGemini($this->pdo, $criticalToTriage[0], 'AI_AUTOPILOT');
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
}
