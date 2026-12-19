<?php
declare(strict_types=1);

require_once __DIR__ . '/RuleStrategy.php';

/**
 * Single-event case-insensitive comma-separated keyword match strategy.
 */
final class KeywordMatchStrategy implements RuleStrategy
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
        $matched = false;
        foreach ($patterns as $pat) {
            if (stripos($message, $pat) !== false) {
                $matched = true;
                break;
            }
        }

        return [
            'matched'           => $matched,
            'match_count'       => $matched ? 1 : 0,
            'pending_threshold' => false,
            'patterns'          => $patterns,
        ];
    }
}
