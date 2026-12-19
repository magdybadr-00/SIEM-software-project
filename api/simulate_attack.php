<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/_helpers.php';

requireActiveSession($pdo);

$bruteBurst = [];
for ($i = 0; $i < 5; $i++) {
    $usr = ($i % 2 === 0) ? 'root' : 'admin';
    $bruteBurst[] = [
        'host'          => 'linux-gateway-02',
        'source_ip'     => '45.33.32.156',
        'username'      => $usr,
        'event_dataset' => 'system.auth',
        'log_level'     => 'ERROR',
        'message'       => "Failed password for invalid user {$usr} from 45.33.32.156 port " . (49210 + $i) . ' ssh2',
    ];
}

$scenarios = [
    'brute_force' => $bruteBurst,
    'sqli' => [[
        'host'          => 'prod-db-01',
        'source_ip'     => '185.220.101.45',
        'username'      => 'www-data',
        'event_dataset' => 'nginx.access',
        'log_level'     => 'CRITICAL',
        'message'       => 'GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1',
    ]],
    'powershell' => [[
        'host'          => 'win-finance-04',
        'source_ip'     => '91.240.118.172',
        'username'      => 'corp\\ahmed.ali',
        'event_dataset' => 'windows.powershell',
        'log_level'     => 'CRITICAL',
        'message'       => 'Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=',
    ]],
    'sudo' => [[
        'host'          => 'app-server-01',
        'source_ip'     => '10.0.14.22',
        'username'      => 'deploy',
        'event_dataset' => 'system.sudo',
        'log_level'     => 'ALERT',
        'message'       => 'pam_unix(sudo:session): session opened for user root; COMMAND=/bin/bash',
    ]],
    'c2' => [[
        'host'          => 'web-edge-01',
        'source_ip'     => '198.51.100.89',
        'username'      => 'SYSTEM',
        'event_dataset' => 'network.firewall',
        'log_level'     => 'CRITICAL',
        'message'       => 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe',
    ]],
];

$reqScenario = strtolower(trim((string)($_GET['scenario'] ?? '')));
$chosenKey   = isset($scenarios[$reqScenario]) ? $reqScenario : array_rand($scenarios);

jsonResponse(200, ingestLogs($pdo, $scenarios[$chosenKey]));
