<?php
/**
 * Stand-in "real app" — this file is the thing a real deployment's
 * router would call. It never requires ShieldAgent or Gadget.php
 * itself; auto_prepend_file (see shield-check.php) already ran before
 * PHP even started executing this file, same as it would for any real
 * endpoint in the app. This script only knows about gadget_lookup()
 * because shield-check.php already required it.
 */
header('Content-Type: application/json');

$name = 'req-' . bin2hex(random_bytes(3));

try {
    $result = gadget_lookup($name);
    echo json_encode(['status' => 'ok', 'result' => $result, 'pid' => getmypid()]);
} catch (ShieldBlockedException $blocked) {
    http_response_code(403);
    echo json_encode(['status' => 'blocked', 'message' => $blocked->getMessage(), 'pid' => getmypid()]);
}
