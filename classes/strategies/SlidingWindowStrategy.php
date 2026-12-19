<?php
declare(strict_types=1);

require_once __DIR__ . '/RuleStrategy.php';

/**
 * Sliding-window correlation strategy (e.g. N failed SSH logins in T seconds).
 */
final class SlidingWindowStrategy implements RuleStrategy
{
    /**
     * @param array<string, mixed> $rule
     * @return string[]
     */
    public function extractPatterns(array $rule): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string)($rule['pattern_keyword'] ?? '')))));
    }

    public function evaluate(array $log, array $rule, PDO $pdo): array
    {
        $patterns = $this->extractPatterns($rule);
        if (empty($patterns)) {
            return [
                'matched'           => false,
                'match_count'       => 0,
                'pending_threshold' => false,
                'patterns'          => [],
            ];
        }

        $message = (string)($log['message'] ?? '');
        $currentHit = false;
        foreach ($patterns as $pat) {
            if (stripos($message, $pat) !== false) {
                $currentHit = true;
                break;
            }
        }

        if (!$currentHit) {
            return [
                'matched'           => false,
                'match_count'       => 0,
                'pending_threshold' => false,
                'patterns'          => $patterns,
            ];
        }

        $windowSec = max(10, (int)($rule['time_window_sec'] ?? 60));
        $threshold = max(1, (int)($rule['threshold_count'] ?? 1));
        $sourceIp  = (string)($log['source_ip'] ?? '0.0.0.0');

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
            return [
                'matched'           => false,
                'match_count'       => $matchCount,
                'pending_threshold' => true,
                'threshold'         => $threshold,
                'window_sec'        => $windowSec,
                'patterns'          => $patterns,
            ];
        }

        return [
            'matched'           => true,
            'match_count'       => $matchCount,
            'pending_threshold' => false,
            'threshold'         => $threshold,
            'window_sec'        => $windowSec,
            'patterns'          => $patterns,
        ];
    }
}
