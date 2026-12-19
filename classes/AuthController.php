<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../api/_helpers.php';

/**
 * AuthController (Phase II SDD Figure 5).
 * Handles user login, RBAC session creation, disabled public registration, and logout.
 */
final class AuthController
{
    private PDO $pdo;
    private ?string $username = null;
    private ?string $password_hash = null;
    private ?string $role = null;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? DatabaseConnection::getConnection();
    }

    /**
     * @return array{code: int, body: array<string, mixed>}
     */
    public function login(string $username, string $password): array
    {
        $username = trim($username);
        if ($username === '' || $password === '') {
            return [
                'code' => 400,
                'body' => ['status' => 'error', 'message' => 'Please enter both username and password.'],
            ];
        }

        $clientIp = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

        try {
            $stmt = $this->pdo->prepare(
                'SELECT id, username, full_name, email, password_hash, role, status, shift, permissions_json, last_login, created_at
                 FROM users
                 WHERE username = :username
                 LIMIT 1'
            );
            $stmt->execute(['username' => $username]);
            $user = $stmt->fetch();

            if (!$user || !password_verify($password, (string)$user['password_hash'])) {
                $this->pdo->prepare(
                    "INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'FAILED_LOGIN', :details)"
                )->execute([
                    'actor'   => $username !== '' ? $username : 'UNKNOWN',
                    'details' => "Failed login attempt from IP: {$clientIp}",
                ]);
                return [
                    'code' => 401,
                    'body' => ['status' => 'error', 'message' => 'Invalid username or password.'],
                ];
            }

            if (strtoupper((string)($user['status'] ?? 'ACTIVE')) !== 'ACTIVE') {
                return [
                    'code' => 403,
                    'body' => ['status' => 'error', 'message' => 'Account is deactivated. Contact an Administrator or Manager.'],
                ];
            }

            $normRole            = normalizeRole((string)$user['role']);
            $this->username      = (string)$user['username'];
            $this->password_hash = (string)$user['password_hash'];
            $this->role          = $normRole;

            $this->pdo->prepare('UPDATE users SET last_login = NOW() WHERE id = :id')->execute(['id' => $user['id']]);

            if (session_status() === PHP_SESSION_NONE) {
                session_start();
            }
            session_regenerate_id(true);
            $_SESSION['user_id']   = (int)$user['id'];
            $_SESSION['username']  = $this->username;
            $_SESSION['full_name'] = $user['full_name'];
            $_SESSION['role']      = $normRole;

            $this->pdo->prepare(
                "INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'USER_LOGIN', :details)"
            )->execute([
                'actor'   => $this->username,
                'details' => "Successful login as {$normRole} from IP: {$clientIp}",
            ]);

            $redirect = 'index.html';
            if ($normRole === 'SOC_ANALYST') {
                $redirect = 'soc-dashboard.html';
            } elseif ($normRole === 'MANAGER') {
                $redirect = 'manager-dashboard.html';
            }

            return [
                'code' => 200,
                'body' => [
                    'status'   => 'success',
                    'message'  => 'Login successful',
                    'user'     => [
                        'id'          => (int)$user['id'],
                        'username'    => $this->username,
                        'full_name'   => $user['full_name'],
                        'email'       => $user['email'] ?: ($this->username . '@corp.local'),
                        'role'        => $normRole,
                        'status'      => $user['status'],
                        'shift'       => $user['shift'] ?: 'Morning (08:00 - 16:00 UTC)',
                        'permissions' => parseUserPermissions($user['permissions_json'] ?? null, $normRole),
                    ],
                    'redirect' => $redirect,
                ],
            ];
        } catch (PDOException $e) {
            error_log('OBSIDIAN SIEM login error: ' . $e->getMessage());
            return [
                'code' => 500,
                'body' => ['status' => 'error', 'message' => 'Authentication service error.'],
            ];
        }
    }

    /**
     * Public self-registration is intentionally disabled per RBAC policy.
     * Accounts are provisioned by Administrators or SOC Managers via api/users.php.
     *
     * @param array<string, mixed> $data
     * @return array{code: int, body: array<string, mixed>}
     */
    public function register(array $data = []): array
    {
        return [
            'code' => 403,
            'body' => [
                'status'  => 'error',
                'message' => 'Public self-registration is disabled. Accounts can only be created by an Administrator or SOC Manager.',
            ],
        ];
    }

    public function logout(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        $username = $_SESSION['username'] ?? null;
        if ($username) {
            try {
                $audit = $this->pdo->prepare(
                    "INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'USER_LOGOUT', :details)"
                );
                $audit->execute([
                    'actor'   => $username,
                    'details' => "User {$username} signed out of the security console.",
                ]);
            } catch (PDOException $e) {
                error_log('OBSIDIAN SIEM logout audit error: ' . $e->getMessage());
            }
        }

        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,
                $params['path'],
                $params['domain'],
                $params['secure'],
                $params['httponly']
            );
        }
        session_destroy();
    }
}
