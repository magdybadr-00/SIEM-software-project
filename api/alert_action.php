<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../classes/AlertManager.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['status' => 'error', 'message' => 'Method not allowed.']);
}

$sessionUser = requireActiveSession(DatabaseConnection::getConnection());
$actor       = (string)$sessionUser['username'];
$data        = readJsonBody();
$action      = strtoupper(trim((string)($data['action'] ?? '')));

if ($action === '') {
    jsonResponse(400, ['status' => 'error', 'message' => 'Invalid action payload.']);
}

$manager = new AlertManager();

try {
    if ($action === 'UPDATE_ALERT_STATUS') {
        $idOrUid = $data['alert_uid'] ?? $data['alert_id'] ?? $data['id'] ?? '';
        $res     = $manager->updateAlertStatus($idOrUid, (string)($data['status'] ?? ''), $actor);
        jsonResponse($res['code'], $res['body']);
    }

    if ($action === 'ESCALATE_ALERT') {
        $flag = !(isset($data['escalated']) && $data['escalated'] === false);
        $res  = $manager->escalateAlert((string)($data['alert_uid'] ?? ''), $flag, $actor);
        jsonResponse($res['code'], $res['body']);
    }

    if ($action === 'ASSIGN_ALERT') {
        requireRole($sessionUser, ['ADMIN', 'MANAGER']);
        $res = $manager->assignAlert(
            (string)($data['alert_uid'] ?? ''),
            (string)($data['assigned_to'] ?? ''),
            (string)($data['priority'] ?? ''),
            (string)($data['notes'] ?? ''),
            $actor
        );
        jsonResponse($res['code'], $res['body']);
    }

    // Supports both frontend ({ action: "BLOCK_IP", ip_address }) and SDD UT-04 ({ action: "block", ip })
    if ($action === 'BLOCK_IP' || $action === 'BLOCK') {
        $ip  = (string)($data['ip_address'] ?? $data['ip'] ?? '');
        $res = $manager->blockIP($ip, (string)($data['reason'] ?? ''), $actor, (int)($data['ttl_minutes'] ?? 0));
        jsonResponse($res['code'], $res['body']);
    }

    if ($action === 'UNBLOCK_IP' || $action === 'UNBLOCK') {
        $ip  = (string)($data['ip_address'] ?? $data['ip'] ?? '');
        $res = $manager->unblockIP($ip, $actor);
        jsonResponse($res['code'], $res['body']);
    }

    jsonResponse(400, ['status' => 'error', 'message' => 'Unsupported action.']);
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM alert_action error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'message' => 'Unable to execute alert action.']);
}
