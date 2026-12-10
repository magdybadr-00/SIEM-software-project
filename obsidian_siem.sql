-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Host: 127.0.0.1
-- Generation Time: Dec 10, 2026 at 08:29 PM
-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.0.30

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `obsidian_siem`
--

-- --------------------------------------------------------

--
-- Table structure for table `alerts`
--

CREATE TABLE `alerts` (
  `id` int(11) NOT NULL,
  `rule_id` int(11) DEFAULT NULL,
  `title` varchar(200) NOT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  `status` enum('OPEN','INVESTIGATING','RESOLVED','FALSE_POSITIVE') DEFAULT 'OPEN',
  `source_ip` varchar(45) DEFAULT NULL,
  `ai_confidence` int(11) DEFAULT 0,
  `ai_summary` text DEFAULT NULL,
  `ai_action_taken` varchar(255) DEFAULT NULL,
  `assigned_to` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `alert_uid` varchar(20) NOT NULL DEFAULT '',
  `host` varchar(100) DEFAULT '',
  `username` varchar(100) DEFAULT '',
  `mitre_tactic` varchar(100) DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `alerts`
--

INSERT INTO `alerts` (`id`, `rule_id`, `title`, `severity`, `status`, `source_ip`, `ai_confidence`, `ai_summary`, `ai_action_taken`, `assigned_to`, `created_at`, `alert_uid`, `host`, `username`, `mitre_tactic`) VALUES
(1, NULL, 'SSH Brute Force Attempt', 'HIGH', 'OPEN', '45.33.32.156', 88, 'AI Engine matched rule [SSH Brute Force Attempt] on host linux-gateway-02 from IP 45.33.32.156. Pattern \'Failed password\' detected.', NULL, NULL, '2026-12-10 17:38:58', 'ALT-2F62B4', 'linux-gateway-02', 'root', 'TA0006 - Credential Access'),
(2, NULL, 'Outbound C2 Beacon Traffic', 'CRITICAL', 'OPEN', '198.51.100.89', 96, 'AI Engine matched rule [Outbound C2 Beacon Traffic] on host web-edge-01 from IP 198.51.100.89. Pattern \'beacon_callback\' detected.', NULL, NULL, '2026-12-10 18:53:10', 'ALT-6D57C6', 'web-edge-01', 'SYSTEM', 'TA0011 - Command and Control'),
(3, NULL, 'SSH Brute Force Attempt', 'HIGH', 'OPEN', '45.33.32.156', 88, 'AI Engine matched rule [SSH Brute Force Attempt] on host linux-gateway-02 from IP 45.33.32.156. Pattern \'Failed password\' detected.', NULL, NULL, '2026-12-10 18:53:11', 'ALT-07AC5D', 'linux-gateway-02', 'root', 'TA0006 - Credential Access'),
(4, NULL, 'PowerShell Encoded Execution', 'HIGH', 'OPEN', '91.240.118.172', 88, 'AI Engine matched rule [PowerShell Encoded Execution] on host win-finance-04 from IP 91.240.118.172. Pattern \'-EncodedCommand\' detected.', NULL, NULL, '2026-12-10 18:53:11', 'ALT-5901F5', 'win-finance-04', 'corp\\ahmed.ali', 'TA0002 - Execution'),
(5, NULL, 'SQL Injection Payload Detected', 'CRITICAL', 'OPEN', '185.220.101.45', 96, 'AI Engine matched rule [SQL Injection Payload Detected] on host prod-db-01 from IP 185.220.101.45. Pattern \'UNION SELECT\' detected.', NULL, NULL, '2026-12-10 18:53:12', 'ALT-554A9D', 'prod-db-01', 'www-data', 'TA0001 - Initial Access'),
(6, NULL, 'SQL Injection Payload Detected', 'CRITICAL', 'OPEN', '185.220.101.45', 96, 'AI Engine matched rule [SQL Injection Payload Detected] on host prod-db-01 from IP 185.220.101.45. Pattern \'UNION SELECT\' detected.', NULL, NULL, '2026-12-10 18:53:12', 'ALT-F121E7', 'prod-db-01', 'www-data', 'TA0001 - Initial Access'),
(7, NULL, 'PowerShell Encoded Execution', 'HIGH', 'OPEN', '91.240.118.172', 88, 'AI Engine matched rule [PowerShell Encoded Execution] on host win-finance-04 from IP 91.240.118.172. Pattern \'-EncodedCommand\' detected.', NULL, NULL, '2026-12-10 18:53:12', 'ALT-9C8D8C', 'win-finance-04', 'corp\\ahmed.ali', 'TA0002 - Execution'),
(8, NULL, 'Outbound C2 Beacon Traffic', 'CRITICAL', 'OPEN', '198.51.100.89', 96, 'AI Engine matched rule [Outbound C2 Beacon Traffic] on host web-edge-01 from IP 198.51.100.89. Pattern \'beacon_callback\' detected.', NULL, NULL, '2026-12-10 18:53:12', 'ALT-5C5082', 'web-edge-01', 'SYSTEM', 'TA0011 - Command and Control'),
(9, NULL, 'Outbound C2 Beacon Traffic', 'CRITICAL', 'OPEN', '198.51.100.89', 96, 'AI Engine matched rule [Outbound C2 Beacon Traffic] on host web-edge-01 from IP 198.51.100.89. Pattern \'beacon_callback\' detected.', NULL, NULL, '2026-12-10 18:53:12', 'ALT-E75849', 'web-edge-01', 'SYSTEM', 'TA0011 - Command and Control'),
(10, NULL, 'SQL Injection Payload Detected', 'CRITICAL', 'OPEN', '185.220.101.45', 96, 'AI Engine matched rule [SQL Injection Payload Detected] on host web-prod-01 from IP 185.220.101.45. Pattern \'UNION SELECT\' detected.', NULL, NULL, '2026-12-10 18:58:28', 'ALT-F943EB', 'web-prod-01', 'attacker', 'TA0001 - Initial Access'),
(11, NULL, 'SQL Injection Payload Detected', 'CRITICAL', 'OPEN', '185.220.101.45', 96, 'AI Engine matched rule [SQL Injection Payload Detected] on host web-prod-01 from IP 185.220.101.45. Pattern \'UNION SELECT\' detected.', NULL, NULL, '2026-12-10 19:07:04', 'ALT-0373FF', 'web-prod-01', 'attacker', 'TA0001 - Initial Access');

-- --------------------------------------------------------

--
-- Table structure for table `audit_trail`
--

CREATE TABLE `audit_trail` (
  `id` bigint(20) NOT NULL,
  `actor` varchar(100) NOT NULL,
  `action_type` varchar(100) NOT NULL,
  `details` text NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `audit_trail`
--

INSERT INTO `audit_trail` (`id`, `actor`, `action_type`, `details`, `created_at`) VALUES
(1, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:58:58'),
(2, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:00'),
(3, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:02'),
(4, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:02'),
(5, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:02'),
(6, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:03'),
(7, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:03'),
(8, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:04'),
(9, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:44'),
(10, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:45'),
(11, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:45'),
(12, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 14:59:45'),
(13, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:01'),
(14, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:02'),
(15, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:03'),
(16, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:03'),
(17, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:03'),
(18, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:04'),
(19, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-08 15:00:04'),
(20, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:20:48'),
(21, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:20:49'),
(22, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:20:50'),
(23, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 17:24:56'),
(24, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 45.33.32.156 (Confidence: 88%) following alert ALT-2F62B4.', '2026-12-10 17:38:58'),
(25, 'soc', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:47:53'),
(26, 'soc', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:47:54'),
(27, 'soc', 'USER_LOGIN', 'Successful login as SOC_ANALYST from IP: ::1', '2026-12-10 17:48:01'),
(28, 'soc', 'USER_LOGIN', 'Successful login as SOC_ANALYST from IP: ::1', '2026-12-10 17:48:21'),
(29, 'manager', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:49:06'),
(30, 'manager', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:49:21'),
(31, 'manager', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:49:23'),
(32, 'manager', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:49:24'),
(33, 'manager', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:49:24'),
(34, 'manager', 'USER_LOGIN', 'Successful login as MANAGER from IP: ::1', '2026-12-10 17:49:39'),
(35, 'manager', 'USER_LOGIN', 'Successful login as MANAGER from IP: ::1', '2026-12-10 17:50:33'),
(36, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:51:19'),
(37, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 17:51:27'),
(38, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:52'),
(39, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:54'),
(40, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:54'),
(41, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(42, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(43, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(44, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(45, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(46, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:55'),
(47, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:56'),
(48, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:56'),
(49, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:56'),
(50, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:56'),
(51, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:57'),
(52, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:57'),
(53, 'admin', 'FAILED_LOGIN', 'Failed login attempt from IP: ::1', '2026-12-10 17:55:57'),
(54, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 17:57:49'),
(55, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 17:57:59'),
(56, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:01:53'),
(57, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:02:05'),
(58, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:03:47'),
(59, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:05:14'),
(60, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:06:59'),
(61, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:12:09'),
(62, 'manager', 'USER_LOGIN', 'Successful login as MANAGER from IP: ::1', '2026-12-10 18:13:07'),
(63, 'soc', 'USER_LOGIN', 'Successful login as ANALYST from IP: ::1', '2026-12-10 18:13:31'),
(64, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:13:42'),
(65, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:16:05'),
(66, 'soc', 'USER_LOGIN', 'Successful login as ANALYST from IP: ::1', '2026-12-10 18:16:29'),
(67, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 18:19:19'),
(68, 'manager', 'USER_LOGIN', 'Successful login as MANAGER from IP: ::1', '2026-12-10 18:19:34'),
(69, 'soc', 'USER_LOGIN', 'Successful login as ANALYST from IP: ::1', '2026-12-10 18:29:18'),
(70, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 198.51.100.89 (Confidence: 96%) following alert ALT-6D57C6.', '2026-12-10 18:53:10'),
(71, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 45.33.32.156 (Confidence: 88%) following alert ALT-07AC5D.', '2026-12-10 18:53:11'),
(72, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 91.240.118.172 (Confidence: 88%) following alert ALT-5901F5.', '2026-12-10 18:53:11'),
(73, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-554A9D.', '2026-12-10 18:53:12'),
(74, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-F121E7.', '2026-12-10 18:53:12'),
(75, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 91.240.118.172 (Confidence: 88%) following alert ALT-9C8D8C.', '2026-12-10 18:53:12'),
(76, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 198.51.100.89 (Confidence: 96%) following alert ALT-5C5082.', '2026-12-10 18:53:12'),
(77, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 198.51.100.89 (Confidence: 96%) following alert ALT-E75849.', '2026-12-10 18:53:12'),
(78, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-F943EB.', '2026-12-10 18:58:28'),
(79, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 19:03:23'),
(80, 'AI_AUTOPILOT', 'AUTO_BLOCK_IP', 'AI Auto-Pilot blocked malicious IP 185.220.101.45 (Confidence: 96%) following alert ALT-0373FF.', '2026-12-10 19:07:04'),
(81, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 19:27:03'),
(82, 'admin', 'USER_LOGIN', 'Successful login as ADMIN from IP: ::1', '2026-12-10 19:27:17');

--
-- Triggers `audit_trail`
--
DELIMITER $$
CREATE TRIGGER `prevent_audit_delete` BEFORE DELETE ON `audit_trail` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Audit logs are append-only and cannot be deleted.';
END
$$
DELIMITER ;
DELIMITER $$
CREATE TRIGGER `prevent_audit_update` BEFORE UPDATE ON `audit_trail` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Audit logs are immutable and cannot be updated.';
END
$$
DELIMITER ;

-- --------------------------------------------------------

--
-- Table structure for table `blocked_ips`
--

CREATE TABLE `blocked_ips` (
  `id` int(11) NOT NULL,
  `ip_address` varchar(45) NOT NULL,
  `reason` varchar(255) NOT NULL,
  `blocked_by` enum('AI_AUTOPILOT','SOC_ANALYST','ADMIN') DEFAULT 'AI_AUTOPILOT',
  `status` enum('ACTIVE','UNBLOCKED') DEFAULT 'ACTIVE',
  `blocked_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Table structure for table `data_sources`
--

CREATE TABLE `data_sources` (
  `id` int(11) NOT NULL,
  `source_name` varchar(100) NOT NULL,
  `source_type` varchar(50) NOT NULL,
  `api_key` varchar(128) NOT NULL,
  `status` enum('ACTIVE','DEGRADED') DEFAULT 'ACTIVE',
  `eps` int(11) DEFAULT 0,
  `last_seen` datetime DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `data_sources`
--

INSERT INTO `data_sources` (`id`, `source_name`, `source_type`, `api_key`, `status`, `eps`, `last_seen`) VALUES
(1, 'Windows Domain Controller', 'WinEventLog', 'sc_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c', 'ACTIVE', 1840, NULL),
(2, 'FortiGate Firewall', 'Syslog', 'sc_live_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d', 'ACTIVE', 1020, NULL);

-- --------------------------------------------------------

--
-- Table structure for table `detection_rules`
--

CREATE TABLE `detection_rules` (
  `id` int(11) NOT NULL,
  `rule_name` varchar(150) NOT NULL,
  `mitre_id` varchar(20) DEFAULT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  `threshold_count` int(11) DEFAULT 5,
  `time_window_sec` int(11) DEFAULT 60,
  `is_enabled` tinyint(1) DEFAULT 1,
  `pattern_keyword` varchar(150) NOT NULL DEFAULT '',
  `mitre_tactic` varchar(100) DEFAULT 'TA0001 - Initial Access',
  `enabled` tinyint(1) DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `detection_rules`
--

INSERT INTO `detection_rules` (`id`, `rule_name`, `mitre_id`, `severity`, `threshold_count`, `time_window_sec`, `is_enabled`, `pattern_keyword`, `mitre_tactic`, `enabled`) VALUES
(1, 'SSH Brute Force Attempt', NULL, 'HIGH', 5, 60, 1, 'Failed password', 'TA0006 - Credential Access', 1),
(2, 'SQL Injection Payload Detected', NULL, 'CRITICAL', 5, 60, 1, 'UNION SELECT', 'TA0001 - Initial Access', 1),
(3, 'Privilege Escalation via Sudo', NULL, 'CRITICAL', 5, 60, 1, 'COMMAND=/bin/bash', 'TA0004 - Privilege Escalation', 1),
(4, 'PowerShell Encoded Execution', NULL, 'HIGH', 5, 60, 1, '-EncodedCommand', 'TA0002 - Execution', 1),
(5, 'Outbound C2 Beacon Traffic', NULL, 'CRITICAL', 5, 60, 1, 'beacon_callback', 'TA0011 - Command and Control', 1);

-- --------------------------------------------------------

--
-- Table structure for table `logs`
--

CREATE TABLE `logs` (
  `id` bigint(20) NOT NULL,
  `source_id` int(11) DEFAULT NULL,
  `event_time` datetime NOT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `dest_ip` varchar(45) DEFAULT NULL,
  `user_target` varchar(100) DEFAULT NULL,
  `event_code` varchar(50) DEFAULT NULL,
  `severity` enum('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'LOW',
  `raw_payload` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`raw_payload`)),
  `normalized_payload` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`normalized_payload`)),
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Table structure for table `security_logs`
--

CREATE TABLE `security_logs` (
  `id` int(11) NOT NULL,
  `event_time` datetime DEFAULT current_timestamp(),
  `host` varchar(100) NOT NULL,
  `source_ip` varchar(45) NOT NULL,
  `username` varchar(100) DEFAULT 'SYSTEM',
  `event_dataset` varchar(100) DEFAULT 'system.syslog',
  `log_level` varchar(20) DEFAULT 'INFO',
  `message` text NOT NULL,
  `raw_json` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table `security_logs`
--

INSERT INTO `security_logs` (`id`, `event_time`, `host`, `source_ip`, `username`, `event_dataset`, `log_level`, `message`, `raw_json`) VALUES
(1, '2026-12-10 19:36:05', 'web-edge-01', '198.51.100.89', 'SYSTEM', 'network.firewall', 'CRITICAL', 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe', '{\"host\":\"web-edge-01\",\"source_ip\":\"198.51.100.89\",\"username\":\"SYSTEM\",\"event_dataset\":\"network.firewall\",\"log_level\":\"CRITICAL\",\"message\":\"Outbound HTTP POST to 198.51.100.89:443\\/beacon_callback detected from svchost.exe\"}'),
(2, '2026-12-10 19:38:58', 'linux-gateway-02', '45.33.32.156', 'root', 'system.auth', 'ERROR', 'Failed password for invalid user root from 45.33.32.156 port 49210 ssh2', '{\"host\":\"linux-gateway-02\",\"source_ip\":\"45.33.32.156\",\"username\":\"root\",\"event_dataset\":\"system.auth\",\"log_level\":\"ERROR\",\"message\":\"Failed password for invalid user root from 45.33.32.156 port 49210 ssh2\"}'),
(3, '2026-12-10 20:53:10', 'web-edge-01', '198.51.100.89', 'SYSTEM', 'network.firewall', 'CRITICAL', 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe', '{\"host\":\"web-edge-01\",\"source_ip\":\"198.51.100.89\",\"username\":\"SYSTEM\",\"event_dataset\":\"network.firewall\",\"log_level\":\"CRITICAL\",\"message\":\"Outbound HTTP POST to 198.51.100.89:443\\/beacon_callback detected from svchost.exe\"}'),
(4, '2026-12-10 20:53:11', 'linux-gateway-02', '45.33.32.156', 'root', 'system.auth', 'ERROR', 'Failed password for invalid user root from 45.33.32.156 port 49210 ssh2', '{\"host\":\"linux-gateway-02\",\"source_ip\":\"45.33.32.156\",\"username\":\"root\",\"event_dataset\":\"system.auth\",\"log_level\":\"ERROR\",\"message\":\"Failed password for invalid user root from 45.33.32.156 port 49210 ssh2\"}'),
(5, '2026-12-10 20:53:11', 'win-finance-04', '91.240.118.172', 'corp\\ahmed.ali', 'windows.powershell', 'CRITICAL', 'Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=', '{\"host\":\"win-finance-04\",\"source_ip\":\"91.240.118.172\",\"username\":\"corp\\\\ahmed.ali\",\"event_dataset\":\"windows.powershell\",\"log_level\":\"CRITICAL\",\"message\":\"Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=\"}'),
(6, '2026-12-10 20:53:12', 'prod-db-01', '185.220.101.45', 'www-data', 'nginx.access', 'CRITICAL', 'GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1', '{\"host\":\"prod-db-01\",\"source_ip\":\"185.220.101.45\",\"username\":\"www-data\",\"event_dataset\":\"nginx.access\",\"log_level\":\"CRITICAL\",\"message\":\"GET \\/api\\/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP\\/1.1\"}'),
(7, '2026-12-10 20:53:12', 'prod-db-01', '185.220.101.45', 'www-data', 'nginx.access', 'CRITICAL', 'GET /api/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP/1.1', '{\"host\":\"prod-db-01\",\"source_ip\":\"185.220.101.45\",\"username\":\"www-data\",\"event_dataset\":\"nginx.access\",\"log_level\":\"CRITICAL\",\"message\":\"GET \\/api\\/users?id=1 UNION SELECT username,password_hash FROM users -- HTTP\\/1.1\"}'),
(8, '2026-12-10 20:53:12', 'win-finance-04', '91.240.118.172', 'corp\\ahmed.ali', 'windows.powershell', 'CRITICAL', 'Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=', '{\"host\":\"win-finance-04\",\"source_ip\":\"91.240.118.172\",\"username\":\"corp\\\\ahmed.ali\",\"event_dataset\":\"windows.powershell\",\"log_level\":\"CRITICAL\",\"message\":\"Process created: powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA=\"}'),
(9, '2026-12-10 20:53:12', 'web-edge-01', '198.51.100.89', 'SYSTEM', 'network.firewall', 'CRITICAL', 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe', '{\"host\":\"web-edge-01\",\"source_ip\":\"198.51.100.89\",\"username\":\"SYSTEM\",\"event_dataset\":\"network.firewall\",\"log_level\":\"CRITICAL\",\"message\":\"Outbound HTTP POST to 198.51.100.89:443\\/beacon_callback detected from svchost.exe\"}'),
(10, '2026-12-10 20:53:12', 'web-edge-01', '198.51.100.89', 'SYSTEM', 'network.firewall', 'CRITICAL', 'Outbound HTTP POST to 198.51.100.89:443/beacon_callback detected from svchost.exe', '{\"host\":\"web-edge-01\",\"source_ip\":\"198.51.100.89\",\"username\":\"SYSTEM\",\"event_dataset\":\"network.firewall\",\"log_level\":\"CRITICAL\",\"message\":\"Outbound HTTP POST to 198.51.100.89:443\\/beacon_callback detected from svchost.exe\"}'),
(11, '2026-12-10 20:58:28', 'web-prod-01', '185.220.101.45', 'attacker', 'web.waf', 'CRITICAL', 'GET /products.php?id=1 UNION SELECT username,password FROM users--', '{\"host\":\"web-prod-01\",\"source_ip\":\"185.220.101.45\",\"username\":\"attacker\",\"event_dataset\":\"web.waf\",\"log_level\":\"CRITICAL\",\"message\":\"GET \\/products.php?id=1 UNION SELECT username,password FROM users--\"}'),
(12, '2026-12-10 21:07:04', 'web-prod-01', '185.220.101.45', 'attacker', 'web.waf', 'CRITICAL', 'GET /products.php?id=1 UNION SELECT username,password FROM users--', '{\"host\":\"web-prod-01\",\"source_ip\":\"185.220.101.45\",\"username\":\"attacker\",\"event_dataset\":\"web.waf\",\"log_level\":\"CRITICAL\",\"message\":\"GET \\/products.php?id=1 UNION SELECT username,password FROM users--\"}');

-- --------------------------------------------------------

--
-- Table structure for table `users`
--

CREATE TABLE `users` (
  `id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `full_name` varchar(100) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` varchar(30) NOT NULL DEFAULT 'ANALYST',
  `status` enum('ACTIVE','INACTIVE') DEFAULT 'ACTIVE',
  `last_login` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `users`
--

INSERT INTO `users` (`id`, `username`, `full_name`, `password_hash`, `role`, `status`, `last_login`, `created_at`) VALUES
(10, 'admin', 'System Administrator', '$2y$10$djHVNG8pYvujVFrqA604SuwoFmTAnySqVWTLhIbI28wq9d5rPf/im', 'ADMIN', 'ACTIVE', '2026-12-10 21:27:17', '2026-12-10 17:55:04'),
(11, 'manager', 'SOC Manager', '$2y$10$5hLbQfp8g6wVlp8ZZyf8DeP4VaBRGaQ7mrCJjdS7H12CTnsjsB8o2', 'MANAGER', 'ACTIVE', '2026-12-10 20:19:34', '2026-12-10 17:55:04'),
(12, 'soc', 'SOC Analyst', '$2y$10$mtHVHGBUOgc6PK18hvCOg.bUnJsKCasO.I9IVxRPCZuqrD/t7HFq.', 'ANALYST', 'ACTIVE', '2026-12-10 20:29:18', '2026-12-10 17:55:04');

--
-- Indexes for dumped tables
--

--
-- Indexes for table `alerts`
--
ALTER TABLE `alerts`
  ADD PRIMARY KEY (`id`),
  ADD KEY `rule_id` (`rule_id`),
  ADD KEY `assigned_to` (`assigned_to`);

--
-- Indexes for table `audit_trail`
--
ALTER TABLE `audit_trail`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `blocked_ips`
--
ALTER TABLE `blocked_ips`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `ip_address` (`ip_address`);

--
-- Indexes for table `data_sources`
--
ALTER TABLE `data_sources`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `api_key` (`api_key`);

--
-- Indexes for table `detection_rules`
--
ALTER TABLE `detection_rules`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `logs`
--
ALTER TABLE `logs`
  ADD PRIMARY KEY (`id`),
  ADD KEY `source_id` (`source_id`);

--
-- Indexes for table `security_logs`
--
ALTER TABLE `security_logs`
  ADD PRIMARY KEY (`id`),
  ADD KEY `idx_event_time` (`event_time`),
  ADD KEY `idx_source_ip` (`source_ip`);

--
-- Indexes for table `users`
--
ALTER TABLE `users`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `username` (`username`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `alerts`
--
ALTER TABLE `alerts`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=12;

--
-- AUTO_INCREMENT for table `audit_trail`
--
ALTER TABLE `audit_trail`
  MODIFY `id` bigint(20) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=83;

--
-- AUTO_INCREMENT for table `blocked_ips`
--
ALTER TABLE `blocked_ips`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `data_sources`
--
ALTER TABLE `data_sources`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=3;

--
-- AUTO_INCREMENT for table `detection_rules`
--
ALTER TABLE `detection_rules`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=6;

--
-- AUTO_INCREMENT for table `logs`
--
ALTER TABLE `logs`
  MODIFY `id` bigint(20) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `security_logs`
--
ALTER TABLE `security_logs`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=13;

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=13;

--
-- Constraints for dumped tables
--

--
-- Constraints for table `alerts`
--
ALTER TABLE `alerts`
  ADD CONSTRAINT `alerts_ibfk_1` FOREIGN KEY (`rule_id`) REFERENCES `detection_rules` (`id`) ON DELETE SET NULL,
  ADD CONSTRAINT `alerts_ibfk_2` FOREIGN KEY (`assigned_to`) REFERENCES `users` (`id`) ON DELETE SET NULL;

--
-- Constraints for table `logs`
--
ALTER TABLE `logs`
  ADD CONSTRAINT `logs_ibfk_1` FOREIGN KEY (`source_id`) REFERENCES `data_sources` (`id`) ON DELETE SET NULL;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
