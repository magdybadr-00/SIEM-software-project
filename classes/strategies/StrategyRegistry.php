<?php
declare(strict_types=1);

require_once __DIR__ . '/RuleStrategy.php';
require_once __DIR__ . '/KeywordMatchStrategy.php';
require_once __DIR__ . '/SlidingWindowStrategy.php';

/**
 * Resolves detection_rules rows to their concrete RuleStrategy implementation.
 */
final class StrategyRegistry
{
    /** @var array<string, RuleStrategy> */
    private array $strategies = [];

    public function __construct()
    {
        $this->register('keyword', new KeywordMatchStrategy());
        $this->register('sliding_window', new SlidingWindowStrategy());
    }

    public function register(string $name, RuleStrategy $strategy): void
    {
        $this->strategies[strtolower($name)] = $strategy;
    }

    /**
     * @param array<string, mixed> $rule
     */
    public function resolve(array $rule): RuleStrategy
    {
        $threshold = max(1, (int)($rule['threshold_count'] ?? 1));
        if ($threshold > 1) {
            return $this->strategies['sliding_window'];
        }
        return $this->strategies['keyword'];
    }
}
