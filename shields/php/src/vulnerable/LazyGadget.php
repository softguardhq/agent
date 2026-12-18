<?php
/**
 * Same stand-in role as Gadget.php, but deliberately not require'd by
 * TargetApp until well after startup, so a shield targeting it can be
 * registered while the function provably does not exist yet — unlike
 * the JVM shim, there is no transformer-style hook that fires the
 * instant a function becomes defined; ShieldAgent::applyIfChanged()
 * only picks it up on its next scheduled check after that happens.
 */
function lazy_gadget_summon(string $name): string
{
    error_log("[LazyGadget] lazy_gadget_summon() executing for: {$name}");
    return "summoned:{$name}";
}
