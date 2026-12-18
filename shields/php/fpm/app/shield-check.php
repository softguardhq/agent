<?php
/**
 * What a real deployment points `auto_prepend_file` at — runs once at
 * the very top of every request, before any application code, the
 * same spot a real app would wire this in production. Unlike the CLI
 * PoC's explicit loop, nothing here is "scheduled" — PHP-FPM calls
 * this file in automatically, on every single request, because that's
 * what auto_prepend_file means. That IS the check interval for FPM:
 * there is no separate poll loop to build.
 */
require_once '/app/vendor/Gadget.php';
require_once '/app/vendor/ShieldAgent.php';

$shieldsPath = getenv('SOFTGUARD_SHIELDS_FILE') ?: '/data/shields.json';
$firedPath = dirname($shieldsPath) . '/shield-fired.jsonl';
ShieldAgent::applyIfChanged($shieldsPath, $firedPath);
