<?php
session_start();
header("Content-Type: application/json; charset=UTF-8");
require_once __DIR__ . "/../config/db.php";

$username = $_SESSION['username'] ?? null;

if ($username) {
    try {
        $audit = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'USER_LOGOUT', :details)");
        $audit->execute([
            'actor'   => $username,
            'details' => "User {$username} signed out of the security console."
        ]);
    } catch (PDOException $e) {
        error_log("OBSIDIAN SIEM logout audit error: " . $e->getMessage());
    }
}

$_SESSION = [];

if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params["path"],
        $params["domain"],
        $params["secure"],
        $params["httponly"]
    );
}

session_destroy();

echo json_encode(["status" => "success", "message" => "Signed out."]);
