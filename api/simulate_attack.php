<?php
session_start();
header("Content-Type: application/json; charset=UTF-8");

if (empty($_SESSION['user_id']) && empty($_SESSION['username'])) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Authentication required."]);
    exit;
}

$attacks = [
    [
        "host" => "prod-db-01",
        "source_ip" => "185.220.101.45",
        "username" => "www-data",
        "event_dataset" => "nginx.access",
        "log_level" => "CRITICAL",
        "message" => "GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1"
    ],
    [
        "host" => "linux-gateway-02",
        "source_ip" => "45.33.32.156",
        "username" => "root",
        "event_dataset" => "system.auth",
        "log_level" => "ERROR",
        "message" => "Failed password for invalid user root from 45.33.32.156 port 49210 ssh2"
    ],
    [
        "host" => "win-finance-04",
        "source_ip" => "91.240.118.172",
        "username" => "corp\\ahmed.ali",
        "event_dataset" => "windows.powershell",
        "log_level" => "CRITICAL",
        "message" => "Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA="
    ],
    [
        "host" => "app-server-01",
        "source_ip" => "10.0.14.22",
        "username" => "deploy",
        "event_dataset" => "system.sudo",
        "log_level" => "ALERT",
        "message" => "pam_unix(sudo:session): session opened for user root; COMMAND=/bin/bash"
    ],
    [
        "host" => "web-edge-01",
        "source_ip" => "198.51.100.89",
        "username" => "SYSTEM",
        "event_dataset" => "network.firewall",
        "log_level" => "CRITICAL",
        "message" => "Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe"
    ]
];

$randomAttack = $attacks[array_rand($attacks)];

$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$host = $_SERVER['HTTP_HOST'] ?? 'localhost';
$dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/api/simulate_attack.php')), '/');
$ingestUrl = "{$scheme}://{$host}{$dir}/ingest.php";

$ch = curl_init($ingestUrl);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, ["Content-Type: application/json"]);
curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($randomAttack));
curl_setopt($ch, CURLOPT_TIMEOUT, 5);

$response = curl_exec($ch);
$curlError = curl_error($ch);
$httpStatus = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

if ($response === false || $httpStatus >= 400) {
    error_log("OBSIDIAN SIEM simulate_attack error ({$httpStatus}): {$curlError}");
    http_response_code(502);
    echo json_encode(["status" => "error", "message" => "Unable to forward simulated attack to ingestion pipeline."]);
    exit;
}

echo $response;
