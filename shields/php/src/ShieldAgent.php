<?php
/**
 * Research PoC shield shim for PHP (see
 * shields/README.md). No background
 * poll thread, unlike the JVM shim (shields/jvm) — PHP CLI has no
 * real threading by default, and checking once per loop iteration here
 * is deliberately the realistic PHP-FPM analog: a request-isolated
 * runtime would do this same check once at the top of each incoming
 * request (e.g. via auto_prepend_file), not via a persistent poller.
 *
 * Uses the uopz PECL extension: uopz_set_hook() for log_only (runs
 * before the real function, never alters control flow) and
 * uopz_set_return($fn, $closure, execute: true) for block (the
 * closure runs INSTEAD of the real function body — this is the
 * documented mechanism for replacing a function's behavior, the PHP
 * analog of the JVM shim's Advice-based throw). uopz_unset_hook() /
 * uopz_unset_return() give a clean revert with no bytecode-rebuild
 * step needed, unlike the JVM shim's redefine-with-no-advice approach.
 *
 * Logs via error_log(), never echo/print. Real bug caught by the
 * first real HTTP request through PHP-FPM (see ../fpm/): under FPM,
 * stdout from echo becomes part of the HTTP response body, not a
 * harmless log line the way it is under PHP CLI — a debug line
 * printed before the app's own `header()` call corrupted real
 * responses and threw "headers already sent". error_log() writes to
 * the SAPI's actual error log instead, which is what every one of
 * these lines always should have been.
 */
final class ShieldAgent
{
    private static string $lastContent = '';

    /** Keyed by "ruleKey|enforceMode" — a mode flip on the same function must re-apply, not be skipped as already-done. */
    private static array $applied = [];

    /**
     * targetKey (see targetKey() below) => ['id' => shield id, 'ruleKey' => rule_key],
     * for reportFired() and revert.
     */
    private static array $activeByTarget = [];

    /**
     * targetKey => shield spec, for a target not yet defined.
     * Real bug caught by the first live test of this exact scenario:
     * applyIfChanged() short-circuits on unchanged file content (same
     * as the JVM shim), which is fine for the JVM shim because its
     * separate ClassFileTransformer catches a newly-loaded class
     * independent of file polling entirely. PHP has no equivalent
     * define-time hook, so without this, a shield for a not-yet-defined
     * function logged "not defined yet" exactly once and then was
     * silently never retried, even after the function became defined.
     * applyPending() below is checked on every call, unconditionally,
     * to compensate.
     */
    private static array $pending = [];

    private static string $firedPath = 'shield-fired.jsonl';

    /**
     * A plain global function (className null) and a class-scoped
     * method (e.g. the real CVE-2016-10033 PHPMailer::mailSend() case)
     * need distinct keys — "functionName" alone would collide two
     * different classes' same-named method.
     */
    private static function targetKey(?string $className, string $functionName): string
    {
        return $className !== null ? "{$className}::{$functionName}" : $functionName;
    }

    private static function isDefined(?string $className, string $functionName): bool
    {
        return $className !== null
            ? (class_exists($className) && method_exists($className, $functionName))
            : function_exists($functionName);
    }

    public static function applyIfChanged(string $shieldsPath, string $firedPath): void
    {
        self::$firedPath = $firedPath;
        self::applyPending();

        if (!is_file($shieldsPath)) {
            return;
        }
        $content = file_get_contents($shieldsPath);
        if ($content === self::$lastContent) {
            return;
        }
        self::$lastContent = $content;

        $shields = json_decode($content, true) ?: [];
        error_log('[ShieldAgent] shields.json changed - ' . count($shields) . ' shield(s) present');

        $targetedThisTick = [];

        foreach ($shields as $shield) {
            $target = $shield['target'] ?? [];
            if (($target['kind'] ?? null) !== 'php_function_block') {
                continue;
            }

            $functionName = $target['functionName'];
            $className = $target['className'] ?? null;
            $key = self::targetKey($className, $functionName);
            $targetedThisTick[$key] = true;
            $ruleKey = $shield['rule_key'];

            if (!self::isDefined($className, $functionName)) {
                self::$pending[$key] = $shield;
                error_log("[ShieldAgent]   {$key} not defined yet - will apply once it's defined (checked every tick, not just on file changes)");
                continue;
            }
            unset(self::$pending[$key]);

            $enforceMode = $shield['enforce_mode'] ?? 'log_only';
            $appliedKey = $ruleKey . '|' . $enforceMode;
            if (isset(self::$applied[$appliedKey])) {
                continue;
            }

            self::applyOne($className, $functionName, $shield);
        }

        self::revertNoLongerPresent($targetedThisTick);
        self::prunePending($targetedThisTick);
    }

    /** Re-checks every not-yet-defined target on every single call, independent of whether shields.json changed - see $pending's doc comment for why this is necessary on PHP specifically. */
    private static function applyPending(): void
    {
        foreach (self::$pending as $key => $shield) {
            $target = $shield['target'];
            $functionName = $target['functionName'];
            $className = $target['className'] ?? null;
            if (!self::isDefined($className, $functionName)) {
                continue;
            }
            unset(self::$pending[$key]);
            self::applyOne($className, $functionName, $shield);
        }
    }

    private static function applyOne(?string $className, string $functionName, array $shield): void
    {
        $ruleKey = $shield['rule_key'];
        $enforceMode = $shield['enforce_mode'] ?? 'log_only';
        $id = $shield['id'];
        $key = self::targetKey($className, $functionName);

        $appliedKey = $ruleKey . '|' . $enforceMode;
        if (isset(self::$applied[$appliedKey])) {
            return;
        }

        // Tracked via $activeByTarget, not uopz_get_hook()/uopz_get_return():
        // those proved unreliable as a "is anything currently set" gate for
        // a variadic + use()-capturing closure (see clearTarget()'s doc
        // comment for the real bug this caused).
        $modeChange = isset(self::$activeByTarget[$key]);
        self::clearTarget($className, $functionName, $ruleKey);
        error_log('[ShieldAgent]   ' . ($modeChange ? '~ (mode change) ' : '+ ') . "{$key}() <- {$ruleKey} (mode={$enforceMode})");

        self::$activeByTarget[$key] = ['id' => $id, 'ruleKey' => $ruleKey];

        if ($enforceMode === 'block') {
            $closure = function (...$args) use ($key) {
                ShieldAgent::reportFired($key);
                throw new ShieldBlockedException("SoftGuard shield blocked this call: {$key}()");
            };
            if ($className !== null) {
                uopz_set_return($className, $functionName, $closure, true);
            } else {
                uopz_set_return($functionName, $closure, true);
            }
        } else {
            $closure = function (...$args) use ($key) {
                error_log("[ShieldAgent] SHIELD FIRED (log-only, not blocking): {$key}()");
                ShieldAgent::reportFired($key);
            };
            if ($className !== null) {
                uopz_set_hook($className, $functionName, $closure);
            } else {
                uopz_set_hook($functionName, $closure);
            }
        }

        self::$applied[$appliedKey] = true;
    }

    /** Mirrors the JVM shim's prunePending(): a shield disabled before its target was ever defined must not instrument it later. */
    private static function prunePending(array $targetedThisTick): void
    {
        foreach (array_keys(self::$pending) as $key) {
            if (!isset($targetedThisTick[$key])) {
                unset(self::$pending[$key]);
            }
        }
    }

    /**
     * Removes any existing hook/return override for this target so a mode
     * flip replaces rather than stacks.
     *
     * Real bug caught by the first live test of the className case:
     * `uopz_get_return($class, $function)` / `uopz_get_hook($class,
     * $function)` — the 3-arg, class-scoped form specifically —
     * unreliably reports "nothing set" even while that exact override
     * is actively blocking calls (confirmed: the global 2-arg form,
     * `uopz_get_return($function)`, reports correctly for the exact
     * same kind of closure). Using the 3-arg form as an "only unset if
     * something's there" gate meant a revert's `uopz_unset_return()`
     * call was silently skipped for every class-scoped target, leaving
     * a disabled block-mode shield blocking forever — the global-
     * function case never hit this, only the class-scoped one. Fixed
     * by calling the unset functions unconditionally for both forms —
     * both confirmed safe no-ops when nothing was set.
     */
    private static function clearTarget(?string $className, string $functionName, string $ruleKey): void
    {
        if ($className !== null) {
            uopz_unset_hook($className, $functionName);
            uopz_unset_return($className, $functionName);
        } else {
            uopz_unset_hook($functionName);
            uopz_unset_return($functionName);
        }
        foreach (array_keys(self::$applied) as $k) {
            if (str_starts_with($k, $ruleKey . '|')) {
                unset(self::$applied[$k]);
            }
        }
    }

    /** Mirrors the JVM shim's revertShieldsNoLongerPresent(): a shield disabled/rejected upstream must actually stop enforcing, not just stop being re-applied. */
    private static function revertNoLongerPresent(array $targetedThisTick): void
    {
        foreach (array_keys(self::$activeByTarget) as $key) {
            if (isset($targetedThisTick[$key])) {
                continue;
            }
            $info = self::$activeByTarget[$key];
            [$className, $functionName] = str_contains($key, '::') ? explode('::', $key, 2) : [null, $key];
            error_log("[ShieldAgent]   - {$key}() <- {$info['ruleKey']} no longer present - reverting");
            // Unconditional, not gated on uopz_get_hook()/uopz_get_return()
            // — see clearTarget()'s doc comment for why that gate is
            // unreliable for these closures specifically.
            if ($className !== null) {
                uopz_unset_hook($className, $functionName);
                uopz_unset_return($className, $functionName);
            } else {
                uopz_unset_hook($functionName);
                uopz_unset_return($functionName);
            }
            foreach (array_keys(self::$applied) as $k) {
                if (str_starts_with($k, $info['ruleKey'] . '|')) {
                    unset(self::$applied[$k]);
                }
            }
            unset(self::$activeByTarget[$key]);
        }
    }

    public static function reportFired(string $key): void
    {
        $info = self::$activeByTarget[$key] ?? null;
        if ($info === null) {
            return;
        }
        $line = json_encode(['rule_id' => $info['id'], 'fired_at' => date('c')]) . "\n";
        file_put_contents(self::$firedPath, $line, FILE_APPEND | LOCK_EX);
    }
}

final class ShieldBlockedException extends \RuntimeException
{
}
