<?php
header("Content-Type: application/json; charset=UTF-8");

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

$ch = curl_init("http://localhost/obsidian-siem/api/ingest.php");
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, ["Content-Type: application/json"]);
curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($randomAttack));

$response = curl_exec($ch);
curl_close($ch);

echo $response;
?>
