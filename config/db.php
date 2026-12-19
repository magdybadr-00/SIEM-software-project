<?php
declare(strict_types=1);

/**
 * Singleton / Shared Connection (Phase II SDD Section 2 & Figure 5).
 * Ensures a single reusable PDO database connection with unified error handling
 * (PDO::ERRMODE_EXCEPTION) and safe .env loading across all backend APIs.
 */
final class DatabaseConnection
{
    private static ?PDO $instance = null;
    private static bool $envLoaded = false;

    private string $host;
    private string $db_name;
    private string $username;
    private string $password;

    private function __construct()
    {
        self::loadEnv();
        $this->host     = getenv('DB_HOST') ?: 'localhost';
        $this->db_name  = getenv('DB_NAME') ?: 'obsidian_siem';
        $this->username = getenv('DB_USER') ?: 'root';
        $passEnv        = getenv('DB_PASS');
        $this->password = ($passEnv !== false) ? $passEnv : '';
    }

    private function __clone() {}

    public function __wakeup(): void
    {
        throw new RuntimeException('Cannot unserialize singleton DatabaseConnection.');
    }

    public static function loadEnv(): void
    {
        if (self::$envLoaded) {
            return;
        }
        self::$envLoaded = true;

        $envFile = __DIR__ . '/../.env';
        if (!is_file($envFile)) {
            return;
        }

        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) {
                continue;
            }
            [$k, $v] = explode('=', $line, 2);
            $k = trim($k);
            $v = trim($v, " \t\n\r\0\x0B\"'");
            if ($k !== '' && getenv($k) === false) {
                putenv("{$k}={$v}");
            }
        }
    }

    public static function getConnection(): PDO
    {
        if (self::$instance instanceof PDO) {
            return self::$instance;
        }

        $config = new self();
        $dsn = "mysql:host={$config->host};dbname={$config->db_name};charset=utf8mb4";

        self::$instance = new PDO($dsn, $config->username, $config->password, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);

        return self::$instance;
    }

    public static function getInstance(): PDO
    {
        return self::getConnection();
    }
}

try {
    $pdo = DatabaseConnection::getConnection();
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM DB connection failed: ' . $e->getMessage());
    if (!headers_sent()) {
        header('Content-Type: application/json; charset=UTF-8');
        http_response_code(500);
    }
    echo json_encode([
        'status'  => 'error',
        'message' => 'Database connection failed. Please contact the system administrator.',
    ]);
    exit;
}
