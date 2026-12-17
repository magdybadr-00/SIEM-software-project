<?php
header("Content-Type: application/json; charset=UTF-8");
session_start();
require_once __DIR__ . "/../config/db.php";

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(["status" => "error", "message" => "Method not allowed."]);
    exit;
}

$userId = $_SESSION['user_id'] ?? null;
$username = $_SESSION['username'] ?? null;

if (!$userId && !$username) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Authentication required."]);
    exit;
}

$rawInput = file_get_contents("php://input");
$data = json_decode($rawInput, true);

if (!$data || empty($data['action'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Invalid action payload."]);
    exit;
}

$actor = $username ?: 'SOC_ANALYST';
$action = (string)$data['action'];

try {
    if ($action === 'UPDATE_ALERT_STATUS' && !empty($data['alert_uid']) && !empty($data['status'])) {
        $allowedStatuses = ['OPEN', 'INVESTIGATING', 'CONFIRMED', 'RESOLVED', 'FALSE_POSITIVE'];
        $nextStatus = strtoupper(trim((string)$data['status']));
        if (!in_array($nextStatus, $allowedStatuses, true)) {
            http_response_code(400);
            echo json_encode(["status" => "error", "message" => "Unsupported alert status."]);
            exit;
        }

        $alertUid = trim((string)$data['alert_uid']);
        $stmt = $pdo->prepare("UPDATE alerts SET status = :status WHERE alert_uid = :uid");
        $stmt->execute([
            'status' => $nextStatus,
            'uid'    => $alertUid
        ]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'ALERT_TRIAGE', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "Alert {$alertUid} marked as {$nextStatus} by {$actor}."
        ]);

        echo json_encode(["status" => "success", "message" => "Alert updated."]);
        exit;
    }

    if ($action === 'ASSIGN_ALERT' && !empty($data['alert_uid']) && !empty($data['assigned_to'])) {
        $alertUid   = trim((string)$data['alert_uid']);
        $assignedTo = trim((string)$data['assigned_to']);
        $priority   = trim((string)($data['priority'] ?? ''));
        $notes      = trim((string)($data['notes'] ?? ''));

        $stmt = $pdo->prepare(
            "UPDATE alerts
             SET assigned_to = :assigned_to,
                 priority = COALESCE(NULLIF(:priority, ''), priority),
                 notes = COALESCE(NULLIF(:notes, ''), notes),
                 status = CASE WHEN status = 'OPEN' THEN 'INVESTIGATING' ELSE status END
             WHERE alert_uid = :uid"
        );
        $stmt->execute([
            'assigned_to' => $assignedTo,
            'priority'    => $priority,
            'notes'       => $notes,
            'uid'         => $alertUid
        ]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'ALERT_ASSIGN', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "Alert {$alertUid} assigned to {$assignedTo} by {$actor}."
        ]);

        echo json_encode(["status" => "success", "message" => "Alert {$alertUid} assigned to {$assignedTo}."]);
        exit;
    }

    if ($action === 'BLOCK_IP' && !empty($data['ip_address'])) {
        $ipAddress = trim((string)$data['ip_address']);
        if (!filter_var($ipAddress, FILTER_VALIDATE_IP)) {
            http_response_code(400);
            echo json_encode(["status" => "error", "message" => "Invalid IP address format."]);
            exit;
        }
        $reason = trim((string)($data['reason'] ?? 'Manual block'));
        if ($reason === '') {
            $reason = 'Manual block';
        }

        $stmt = $pdo->prepare(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_by, status)
             VALUES (:ip, :reason, :actor, 'ACTIVE')
             ON DUPLICATE KEY UPDATE
                reason = VALUES(reason),
                blocked_by = VALUES(blocked_by),
                status = 'ACTIVE',
                blocked_at = CURRENT_TIMESTAMP"
        );
        $stmt->execute([
            'ip'     => $ipAddress,
            'reason' => $reason,
            'actor'  => $actor
        ]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'BLOCK_IP', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "IP {$ipAddress} blocked by {$actor}: {$reason}"
        ]);

        echo json_encode(["status" => "success", "message" => "IP blocked."]);
        exit;
    }

    if ($action === 'UNBLOCK_IP' && !empty($data['ip_address'])) {
        $ipAddress = trim((string)$data['ip_address']);
        if (!filter_var($ipAddress, FILTER_VALIDATE_IP)) {
            http_response_code(400);
            echo json_encode(["status" => "error", "message" => "Invalid IP address format."]);
            exit;
        }

        $stmt = $pdo->prepare("UPDATE blocked_ips SET status = 'RELEASED' WHERE ip_address = :ip");
        $stmt->execute(['ip' => $ipAddress]);

        $auditStmt = $pdo->prepare("INSERT INTO audit_trail (actor, action_type, details) VALUES (:actor, 'UNBLOCK_IP', :details)");
        $auditStmt->execute([
            'actor'   => $actor,
            'details' => "IP {$ipAddress} unblocked by {$actor}."
        ]);

        echo json_encode(["status" => "success", "message" => "IP unblocked."]);
        exit;
    }

    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Unsupported action."]);
} catch (PDOException $e) {
    error_log("OBSIDIAN SIEM alert_action error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Unable to execute alert action."]);
}
