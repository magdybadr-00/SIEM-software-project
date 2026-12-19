<?php
header("Content-Type: application/json; charset=UTF-8");
http_response_code(403);
echo json_encode([
    "status"  => "error",
    "message" => "Public self-registration is disabled. Accounts can only be created by an Administrator or SOC Manager."
]);
