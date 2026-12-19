<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../classes/AlertManager.php';

requireActiveSession(DatabaseConnection::getConnection());

try {
    $manager = new AlertManager();
    jsonResponse(200, $manager->getDashboardStats());
} catch (PDOException $e) {
    error_log('OBSIDIAN SIEM dashboard_data error: ' . $e->getMessage());
    jsonResponse(500, ['status' => 'error', 'message' => 'Failed to fetch SIEM telemetry.']);
}
