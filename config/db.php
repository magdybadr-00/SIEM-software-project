<?php
header("Content-Type: application/json; charset=UTF-8");

$host = getenv('DB_HOST') ?: "localhost";
$db_name = getenv('DB_NAME') ?: "obsidian_siem";
$username = getenv('DB_USER') ?: "root";
$passwordEnv = getenv('DB_PASS');
$password = ($passwordEnv !== false) ? $passwordEnv : "";

try {
    $pdo = new PDO(
        "mysql:host={$host};dbname={$db_name};charset=utf8mb4",
        $username,
        $password,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM DB connection failed: " . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        "status" => "error",
        "message" => "Database connection failed. Please contact the system administrator."
    ]);
    exit;
}
