<?php
header("Content-Type: application/json; charset=UTF-8");
session_start();
require_once "../config/db.php";

$rawInput = file_get_contents("php://input");
$data = json_decode($rawInput, true);

if (!$data || empty($data['action'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Invalid action payload."]);
    exit;
}

$actor = $_SESSION['username'] ?? 'SOC_ANALYST';
$action = $data['action'];

try {
    if ($action === 'UPDATE_ALERT_STATUS' && !empty($data['alert_uid']) && !empty($data['status'])) {
        $stmt = $pdo->prepare("UPDATE alerts SET status = :status WHERE alert_uid = :uid");
        $stmt->execute([
            'status' => $data['status'],
            'uid'    => $data['alert_uid']
        ]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'ALERT_TRIAGE', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "Alert {$data['alert_uid']} marked as {$data['status']} by {$actor}."
        ]);

        echo json_encode(["status" => "success", "message" => "Alert updated."]);
        exit;
    }

    if ($action === 'UNBLOCK_IP' && !empty($data['ip_address'])) {
        $stmt = $pdo->prepare("UPDATE blocked_ips SET status = 'RELEASED' WHERE ip_address = :ip");
        $stmt->execute(['ip' => $data['ip_address']]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'UNBLOCK_IP', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "IP {$data['ip_address']} unblocked by {$actor}."
        ]);

        echo json_encode(["status" => "success", "message" => "IP unblocked."]);
        exit;
    }

    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Unsupported action."]);

} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => $e->getMessage()]);
}
?>
