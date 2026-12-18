<?php
/**
 * Stand-in for a vulnerable function a real shield would target (e.g.
 * PHP object injection -> a dangerous sink). Logs via error_log(), not
 * echo/print: a real app's own code shouldn't print to the response
 * body either, and reusing this exact fixture for the PHP-FPM
 * verification (../fpm/) is what caught that an echo here corrupts a
 * real HTTP response the same way one in the shim itself did.
 */
function gadget_lookup(string $name): string
{
    error_log("[Gadget] gadget_lookup() executing for: {$name}");
    return "resolved:{$name}";
}
