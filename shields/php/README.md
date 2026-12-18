# PHP shield

Applies [userspace shields](../README.md) to running PHP code using the
[uopz](https://www.php.net/manual/en/book.uopz.php) extension. It reads
`shields.json` and, for each `php_function_block` target (a function, or a
class method when `className` is set), installs or removes an override. No
restart is needed.

Status: proof of concept, tested end to end in CI under PHP CLI and under
PHP-FPM with nginx.

## How it works

| Mode | uopz call | Effect |
|---|---|---|
| `log_only` | `uopz_set_hook` | Records the call, then the real function runs |
| `block` | `uopz_set_return(..., execute: true)` | Records the call, then throws instead of running the function |
| removed | `uopz_unset_hook` / `uopz_unset_return` | Original function restored |

Each firing appends a line to `shield-fired.jsonl` next to `shields.json`;
the agent relays it to SoftGuard. All shim logging goes through
`error_log()`, so it never ends up in an HTTP response.

## Use with PHP-FPM

1. Install uopz (`pecl install uopz`, then enable it).
2. Copy `src/ShieldAgent.php` and a prepend script like
   [`fpm/app/shield-check.php`](./fpm/app/shield-check.php) onto the server.
3. Point `auto_prepend_file` at the prepend script, and set
   `SOFTGUARD_SHIELDS_FILE` to the agent's `shields.json`.
4. Set `catch_workers_output = yes` in the pool config so the shim's log
   lines reach the FPM log.

The prepend script runs before every request, which makes "every request"
the check interval. There is no background loop.

> **Opcache:** uopz overrides do not take effect on functions opcache has
> already cached. Block mode was only verified with `opcache.enable=0`.
> Running with opcache on is not supported yet.

## Test

```bash
./test.sh           # PHP CLI, in a php:8.3 + uopz container
./fpm/test-fpm.sh   # PHP-FPM + nginx, driven by real HTTP requests
```

Each builds its own image and exits non-zero on any failure. The FPM test
pins the pool to one worker and checks, through the worker's PID, that
shields land, block and revert on the same process with no restart. CI runs
both on every change.

## Files

| Path | Contents |
|---|---|
| `src/ShieldAgent.php` | The shim |
| `src/TargetApp.php` | Long-running CLI test driver |
| `src/vulnerable/` | Test fixtures: deliberately "vulnerable" functions, including a class method shaped like CVE-2016-10033 (`PHPMailer::mailSend`). Not actually exploitable |
| `fpm/` | PHP-FPM + nginx test stack and the `auto_prepend_file` glue |
| `Dockerfile` | CLI test image |

## Limits

- **No define-time hook.** uopz can only override a function that already
  exists. A shield for a function that loads later applies on the next
  check, so one call in that window can run unshielded. The CLI test asserts
  exactly one such call.
- **uopz's class-scoped getters are unreliable**, so the shim always calls
  the unset functions rather than checking first. They're safe no-ops when
  nothing is set.
- See the shared limits in [../README.md](../README.md#known-limits).
