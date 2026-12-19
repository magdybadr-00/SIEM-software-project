<?php
declare(strict_types=1);

/**
 * Strategy interface for rule-driven log evaluation (Phase II SDD Section 2).
 */
interface RuleStrategy
{
    /**
     * Evaluate a normalized security log against a detection_rules row.
     *
     * @param array<string, mixed> $log
     * @param array<string, mixed> $rule
     * @param PDO $pdo
     * @return array{matched: bool, match_count: int, pending_threshold: bool, patterns: string[], threshold?: int, window_sec?: int}
     */
    public function evaluate(array $log, array $rule, PDO $pdo): array;
}
