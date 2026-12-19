<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
require_once __DIR__ . '/../classes/AuthController.php';

$auth = new AuthController();
$res  = $auth->register(readJsonBody());

jsonResponse($res['code'], $res['body']);
