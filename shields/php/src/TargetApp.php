<?php
/** Simulates a long-running service calling the "vulnerable" function on a timer, with a shield check once per iteration (the PHP-FPM analog: once per request, not a background poller). */

require_once __DIR__ . '/vulnerable/Gadget.php';
require_once __DIR__ . '/vulnerable/Mailer.php';
require_once __DIR__ . '/ShieldAgent.php';

$shieldsPath = getenv('SOFTGUARD_SHIELDS_FILE') ?: 'shields.json';
$firedPath = dirname($shieldsPath) . '/shield-fired.jsonl';

echo "[TargetApp] started, pid=" . getmypid() . "\n";

$mailer = new Mailer();
$i = 0;
while (true) {
    ShieldAgent::applyIfChanged($shieldsPath, $firedPath);

    try {
        $result = gadget_lookup("req-{$i}");
        echo "[TargetApp] lookup ok: {$result}\n";
    } catch (ShieldBlockedException $blocked) {
        echo '[TargetApp] lookup BLOCKED by shield: ' . $blocked->getMessage() . "\n";
    }

    try {
        $result = $mailer->mailSend("req-{$i}");
        echo "[TargetApp] mailSend ok: {$result}\n";
    } catch (ShieldBlockedException $blocked) {
        echo '[TargetApp] mailSend BLOCKED by shield: ' . $blocked->getMessage() . "\n";
    }

    // LazyGadget.php is required only from here on, so lazy_gadget_summon()
    // provably does not exist before this point - exercises the
    // "function not defined yet" path ShieldAgent::applyIfChanged()
    // handles above, same role as JVM's LazyGadget fixture.
    if ($i >= 5) {
        require_once __DIR__ . '/vulnerable/LazyGadget.php';
        try {
            $result = lazy_gadget_summon("req-{$i}");
            echo "[TargetApp] summon ok: {$result}\n";
        } catch (ShieldBlockedException $blocked) {
            echo '[TargetApp] summon BLOCKED by shield: ' . $blocked->getMessage() . "\n";
        }
    }

    $i++;
    usleep(2_000_000);
}
