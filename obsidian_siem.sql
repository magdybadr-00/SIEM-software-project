-- OBSIDIAN SIEM — Full Synchronized Database Schema & Seed Data
-- MariaDB / MySQL 8+ (XAMPP / phpMyAdmin Compatible)

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET FOREIGN_KEY_CHECKS = 0;
START TRANSACTION;
SET time_zone = "+00:00";

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

-- --------------------------------------------------------
-- Clean reset for fresh import
-- --------------------------------------------------------
DROP TRIGGER IF EXISTS `prevent_audit_delete`;
DROP TRIGGER IF EXISTS `prevent_audit_update`;

DROP TABLE IF EXISTS `alerts`;
DROP TABLE IF EXISTS `logs`;
DROP TABLE IF EXISTS `incident_reports`;
DROP TABLE IF EXISTS `automation_settings`;
DROP TABLE IF EXISTS `audit_trail`;
DROP TABLE IF EXISTS `blocked_ips`;
DROP TABLE IF EXISTS `data_sources`;
DROP TABLE IF EXISTS `detection_rules`;
DROP TABLE IF EXISTS `security_logs`;
DROP TABLE IF EXISTS `users`;

-- --------------------------------------------------------
-- Table structure for table `users`
-- --------------------------------------------------------

CREATE TABLE `users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `username` varchar(50) NOT NULL,
  `full_name` varchar(100) NOT NULL,
  `email` varchar(150) DEFAULT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` varchar(30) NOT NULL DEFAULT 'SOC_ANALYST',
  `status` enum('ACTIVE','DEACTIVATED','INACTIVE') NOT NULL DEFAULT 'ACTIVE',
  `shift` varchar(100) DEFAULT 'Morning (08:00 - 16:00 UTC)',
  `permissions_json` text DEFAULT NULL,
  `last_login` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`)
) ENGINE=InnoDB AUTO_INCREMENT=13 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Default accounts (password for all three: 123)
INSERT INTO `users` (`id`, `username`, `full_name`, `email`, `password_hash`, `role`, `status`, `shift`, `permissions_json`, `last_login`, `created_at`) VALUES
(10, 'admin', 'System Administrator', 'admin@corp.local', '$2y$10$djHVNG8pYvujVFrqA604SuwoFmTAnySqVWTLhIbI28wq9d5rPf/im', 'ADMIN', 'ACTIVE', '24x7 Command', '{"view_logs":true,"triage_alerts":true,"block_ips":true,"tune_rules":true,"export_reports":true}', '2026-12-10 21:27:17', '2026-12-10 17:55:04'),
(11, 'manager', 'SOC Manager', 'manager@corp.local', '$2y$10$5hLbQfp8g6wVlp8ZZyf8DeP4VaBRGaQ7mrCJjdS7H12CTnsjsB8o2', 'MANAGER', 'ACTIVE', 'Day Operations', '{"view_logs":true,"triage_alerts":true,"block_ips":true,"tune_rules":false,"export_reports":true}', '2026-12-10 20:19:34', '2026-12-10 17:55:04'),
(12, 'soc', 'SOC Analyst', 'soc@corp.local', '$2y$10$mtHVHGBUOgc6PK18hvCOg.bUnJsKCasO.I9IVxRPCZuqrD/t7HFq.', 'SOC_ANALYST', 'ACTIVE', 'Morning (08:00 - 16:00 UTC)', '{"view_logs":true,"triage_alerts":true,"block_ips":true,"tune_rules":false,"export_reports":true}', '2026-12-10 20:29:18', '2026-12-10 17:55:04');

-- --------------------------------------------------------
-- Table structure for table `data_sources`
-- --------------------------------------------------------

CREATE TABLE `data_sources` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `source_name` varchar(100) NOT NULL,
  `source_type` varchar(50) NOT NULL,
  `api_key` varchar(128) NOT NULL,
  `status` enum('ACTIVE','DEGRADED') DEFAULT 'ACTIVE',
  `eps` int(11) DEFAULT 0,
  `last_seen` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `api_key` (`api_key`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `data_sources` (`id`, `source_name`, `source_type`, `api_key`, `status`, `eps`, `last_seen`) VALUES
(1, 'Windows Domain Controller', 'WinEventLog', 'sc_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c', 'ACTIVE', 1840, NULL),
(2, 'FortiGate Firewall', 'Syslog', 'sc_live_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d', 'ACTIVE', 1020, NULL);

-- --------------------------------------------------------
-- Table structure for table `detection_rules`
-- --------------------------------------------------------

CREATE TABLE `detection_rules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `rule_name` varchar(150) NOT NULL,
  `mitre_id` varchar(20) DEFAULT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  `threshold_count` int(11) DEFAULT 5,
  `time_window_sec` int(11) DEFAULT 60,
  `is_enabled` tinyint(1) DEFAULT 1,
  `pattern_keyword` varchar(150) NOT NULL DEFAULT '',
  `mitre_tactic` varchar(100) DEFAULT 'TA0001 - Initial Access',
  `enabled` tinyint(1) DEFAULT 1,
  `auto_block` tinyint(1) NOT NULL DEFAULT 1,
  `cooldown_sec` int(11) NOT NULL DEFAULT 300,
  `block_ttl_minutes` int(11) NOT NULL DEFAULT 120,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=6 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `detection_rules` (`id`, `rule_name`, `mitre_id`, `severity`, `threshold_count`, `time_window_sec`, `is_enabled`, `pattern_keyword`, `mitre_tactic`, `enabled`, `auto_block`, `cooldown_sec`, `block_ttl_minutes`) VALUES
(1, 'SSH Brute Force Attempt', 'T1110.001', 'HIGH', 5, 60, 1, 'Failed password', 'TA0006 - Credential Access', 1, 1, 300, 120),
(2, 'SQL Injection Payload Detected', 'T1190', 'CRITICAL', 1, 60, 1, 'UNION SELECT', 'TA0001 - Initial Access', 1, 1, 300, 240),
(3, 'Privilege Escalation via Sudo', 'T1548.003', 'CRITICAL', 1, 60, 1, 'COMMAND=/bin/bash', 'TA0004 - Privilege Escalation', 1, 1, 300, 120),
(4, 'PowerShell Encoded Execution', 'T1059.001', 'HIGH', 1, 60, 1, '-EncodedCommand', 'TA0002 - Execution', 1, 1, 300, 120),
(5, 'Outbound C2 Beacon Traffic', 'T1071.001', 'CRITICAL', 1, 60, 1, 'beacon_callback', 'TA0011 - Command and Control', 1, 1, 300, 240);

-- --------------------------------------------------------
-- Table structure for table `alerts`
-- --------------------------------------------------------

CREATE TABLE `alerts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `rule_id` int(11) DEFAULT NULL,
  `title` varchar(200) NOT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  `status` enum('OPEN','INVESTIGATING','CONFIRMED','RESOLVED','FALSE_POSITIVE') DEFAULT 'OPEN',
  `source_ip` varchar(45) DEFAULT NULL,
  `ai_confidence` int(11) DEFAULT 0,
  `ai_summary` text DEFAULT NULL,
  `ai_playbook_json` longtext DEFAULT NULL,
  `ai_action_taken` varchar(255) DEFAULT NULL,
  `assigned_to` varchar(100) DEFAULT NULL,
  `priority` varchar(10) DEFAULT NULL,
  `notes` text DEFAULT NULL,
  `event_count` int(11) NOT NULL DEFAULT 1,
  `last_seen` datetime DEFAULT NULL,
  `escalated` tinyint(1) NOT NULL DEFAULT 0,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `alert_uid` varchar(20) NOT NULL DEFAULT '',
  `host` varchar(100) DEFAULT '',
  `username` varchar(100) DEFAULT '',
  `mitre_tactic` varchar(100) DEFAULT '',
  PRIMARY KEY (`id`),
  KEY `rule_id` (`rule_id`),
  KEY `assigned_to` (`assigned_to`),
  KEY `idx_alert_uid` (`alert_uid`),
  CONSTRAINT `alerts_ibfk_1` FOREIGN KEY (`rule_id`) REFERENCES `detection_rules` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `alerts` (`id`, `rule_id`, `title`, `severity`, `status`, `source_ip`, `ai_confidence`, `ai_summary`, `ai_playbook_json`, `ai_action_taken`, `assigned_to`, `priority`, `notes`, `event_count`, `last_seen`, `escalated`, `created_at`, `alert_uid`, `host`, `username`, `mitre_tactic`) VALUES
(1, 1, 'SSH Brute Force Attempt', 'HIGH', 'INVESTIGATING', '45.33.32.156', 88, 'Correlated 5 matching events for [SSH Brute Force Attempt] on host linux-gateway-02 from IP 45.33.32.156 within 60s.', NULL, 'AUTO_BLOCK_IP + AUTO_ASSIGN', 'soc', 'P2', NULL, 5, '2026-12-10 17:38:58', 0, '2026-12-10 17:38:58', 'ALT-2F62B4', 'linux-gateway-02', 'root', 'TA0006 - Credential Access'),
(2, 5, 'Outbound C2 Beacon Traffic', 'CRITICAL', 'INVESTIGATING', '198.51.100.89', 96, 'Correlated [Outbound C2 Beacon Traffic] on host web-edge-01 from IP 198.51.100.89. Pattern ''beacon_callback'' detected.', NULL, 'AUTO_BLOCK_IP + AUTO_ASSIGN', 'soc', 'P1', NULL, 1, '2026-12-10 18:53:10', 0, '2026-12-10 18:53:10', 'ALT-6D57C6', 'web-edge-01', 'SYSTEM', 'TA0011 - Command and Control'),
(3, 4, 'PowerShell Encoded Execution', 'HIGH', 'OPEN', '91.240.118.172', 88, 'Correlated [PowerShell Encoded Execution] on host win-finance-04 from IP 91.240.118.172. Pattern ''-EncodedCommand'' detected.', NULL, 'AUTO_BLOCK_IP', NULL, 'P2', NULL, 1, '2026-12-10 18:53:11', 0, '2026-12-10 18:53:11', 'ALT-5901F5', 'win-finance-04', 'corp\\ahmed.ali', 'TA0002 - Execution'),
(4, 2, 'SQL Injection Payload Detected', 'CRITICAL', 'OPEN', '185.220.101.45', 96, 'Correlated [SQL Injection Payload Detected] on host prod-db-01 from IP 185.220.101.45. Pattern ''UNION SELECT'' detected.', NULL, 'AUTO_BLOCK_IP', NULL, 'P1', NULL, 2, '2026-12-10 19:07:04', 0, '2026-12-10 18:53:12', 'ALT-554A9D', 'prod-db-01', 'www-data', 'TA0001 - Initial Access');

-- --------------------------------------------------------
-- Table structure for table `blocked_ips`
-- --------------------------------------------------------

CREATE TABLE `blocked_ips` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) NOT NULL,
  `reason` varchar(255) NOT NULL,
  `blocked_by` varchar(50) DEFAULT 'AI_AUTOPILOT',
  `status` enum('ACTIVE','UNBLOCKED','RELEASED') DEFAULT 'ACTIVE',
  `expires_at` datetime DEFAULT NULL,
  `blocked_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ip_address` (`ip_address`)
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `blocked_ips` (`id`, `ip_address`, `reason`, `blocked_by`, `status`, `expires_at`, `blocked_at`) VALUES
(1, '185.220.101.45', 'SOAR Auto-Block for SQL Injection (Confidence: 96%) — Alert ALT-554A9D.', 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL 240 MINUTE), '2026-12-10 19:07:04'),
(2, '198.51.100.89', 'SOAR Auto-Block for C2 Beacon Traffic (Confidence: 96%) — Alert ALT-6D57C6.', 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL 240 MINUTE), '2026-12-10 18:53:12'),
(3, '91.240.118.172', 'SOAR Auto-Block for Encoded PowerShell (Confidence: 88%) — Alert ALT-5901F5.', 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL 120 MINUTE), '2026-12-10 18:53:12'),
(4, '45.33.32.156', 'SOAR Auto-Block for SSH Brute Force (Confidence: 88%) — Alert ALT-2F62B4.', 'AI_AUTOPILOT', 'ACTIVE', DATE_ADD(NOW(), INTERVAL 120 MINUTE), '2026-12-10 18:53:11');

-- --------------------------------------------------------
-- Table structure for table `security_logs`
-- --------------------------------------------------------

CREATE TABLE `security_logs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `event_time` datetime DEFAULT current_timestamp(),
  `host` varchar(100) NOT NULL,
  `source_ip` varchar(45) NOT NULL,
  `username` varchar(100) DEFAULT 'SYSTEM',
  `event_dataset` varchar(100) DEFAULT 'system.syslog',
  `log_level` varchar(20) DEFAULT 'INFO',
  `message` text NOT NULL,
  `raw_json` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_event_time` (`event_time`),
  KEY `idx_source_ip` (`source_ip`)
) ENGINE=InnoDB AUTO_INCREMENT=6 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `security_logs` (`id`, `event_time`, `host`, `source_ip`, `username`, `event_dataset`, `log_level`, `message`, `raw_json`) VALUES
(1, '2026-12-10 19:36:05', 'web-edge-01', '198.51.100.89', 'SYSTEM', 'network.firewall', 'CRITICAL', 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe', '{"host":"web-edge-01","source_ip":"198.51.100.89","username":"SYSTEM","event_dataset":"network.firewall","log_level":"CRITICAL","message":"Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe"}'),
(2, '2026-12-10 19:38:58', 'linux-gateway-02', '45.33.32.156', 'root', 'system.auth', 'ERROR', 'Failed password for invalid user root from 45.33.32.156 port 49210 ssh2', '{"host":"linux-gateway-02","source_ip":"45.33.32.156","username":"root","event_dataset":"system.auth","log_level":"ERROR","message":"Failed password for invalid user root from 45.33.32.156 port 49210 ssh2"}'),
(3, '2026-12-10 20:53:11', 'win-finance-04', '91.240.118.172', 'corp\\ahmed.ali', 'windows.powershell', 'CRITICAL', 'Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=', '{"host":"win-finance-04","source_ip":"91.240.118.172","username":"corp\\\\ahmed.ali","event_dataset":"windows.powershell","log_level":"CRITICAL","message":"Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA="}'),
(4, '2026-12-10 20:53:12', 'prod-db-01', '185.220.101.45', 'www-data', 'nginx.access', 'CRITICAL', 'GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1', '{"host":"prod-db-01","source_ip":"185.220.101.45","username":"www-data","event_dataset":"nginx.access","log_level":"CRITICAL","message":"GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1"}'),
(5, '2026-12-10 21:07:04', 'web-prod-01', '185.220.101.45', 'attacker', 'web.waf', 'CRITICAL', 'GET /products.php?id=1 UNION SELECT username,password FROM users--', '{"host":"web-prod-01","source_ip":"185.220.101.45","username":"attacker","event_dataset":"web.waf","log_level":"CRITICAL","message":"GET /products.php?id=1 UNION SELECT username,password FROM users--"}');

-- --------------------------------------------------------
-- Table structure for table `logs` (raw normalized collector table)
-- --------------------------------------------------------

CREATE TABLE `logs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `source_id` int(11) DEFAULT NULL,
  `event_time` datetime NOT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `dest_ip` varchar(45) DEFAULT NULL,
  `user_target` varchar(100) DEFAULT NULL,
  `event_code` varchar(50) DEFAULT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'LOW',
  `raw_payload` longtext DEFAULT NULL,
  `normalized_payload` longtext DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `source_id` (`source_id`),
  CONSTRAINT `logs_ibfk_1` FOREIGN KEY (`source_id`) REFERENCES `data_sources` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table structure for table `incident_reports`
-- --------------------------------------------------------

CREATE TABLE `incident_reports` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `alert_uid` varchar(20) NOT NULL,
  `pattern` varchar(150) DEFAULT '',
  `summary` text NOT NULL,
  `rule_suggestion` text DEFAULT NULL,
  `filed_by` varchar(100) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_report_alert_uid` (`alert_uid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table structure for table `automation_settings`
-- --------------------------------------------------------

CREATE TABLE `automation_settings` (
  `setting_key` varchar(100) NOT NULL,
  `setting_value` text NOT NULL,
  PRIMARY KEY (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `automation_settings` (`setting_key`, `setting_value`) VALUES
('ai_auto_triage_enabled', '1'),
('auto_assign_enabled', '1'),
('live_stream_enabled', '1'),
('safe_allowlist_ips', '127.0.0.1,::1,10.0.0.1'),
('soar_auto_block_enabled', '1');

-- --------------------------------------------------------
-- Table structure for table `audit_trail` (append-only, immutable)
-- --------------------------------------------------------

CREATE TABLE `audit_trail` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `actor` varchar(100) NOT NULL,
  `action_type` varchar(100) NOT NULL,
  `details` text NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `audit_trail` (`id`, `actor`, `action_type`, `details`, `created_at`) VALUES
(1, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'SOAR Auto-Block applied to malicious IP 45.33.32.156 (Confidence: 88%) following alert ALT-2F62B4.', '2026-12-10 17:38:58'),
(2, 'AI_AUTOPILOT', 'AUTO_ASSIGN_ANALYST', 'Assigned alert ALT-2F62B4 to SOC Analyst soc (workload balancing).', '2026-12-10 17:38:59'),
(3, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'SOAR Auto-Block applied to malicious IP 198.51.100.89 (Confidence: 96%) following alert ALT-6D57C6.', '2026-12-10 18:53:10'),
(4, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'SOAR Auto-Block applied to malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-554A9D.', '2026-12-10 19:07:04');

DELIMITER $$
CREATE TRIGGER `prevent_audit_delete` BEFORE DELETE ON `audit_trail` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Audit logs are append-only and cannot be deleted.';
END
$$
CREATE TRIGGER `prevent_audit_update` BEFORE UPDATE ON `audit_trail` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Audit logs are immutable and cannot be updated.';
END
$$
DELIMITER ;

SET FOREIGN_KEY_CHECKS = 1;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
