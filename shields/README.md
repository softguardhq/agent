# Userspace shields

When a vulnerable library is found in a running service, the real fix
(upgrade, rebuild, redeploy) can take days. A **shield** buys that time: it
neutralises one specific vulnerable function inside the running process,
without a restart, until the fix ships.

Status: **proof of concept.** Both shims are tested end to end against real
JVM and PHP processes in CI, but they have not yet run inside a production
application. Read the limits below before relying on them.

## How it fits together

```
SoftGuard ──signed shield──▶ softguard-agent ──shields.json──▶ shim inside your app
                             (verifies signature)              (JVM agent / PHP prepend)
SoftGuard ◀──alert───────── softguard-agent ◀──shield-fired.jsonl── shim
```

1. A shield is drafted in SoftGuard for a specific CVE and target, then
   approved by a person. Approval signs it with the tenant's key.
2. The agent polls for shields (every 60 seconds by default), verifies each
   signature, and writes only verified ones to `shields.json` in its state
   directory.
3. The shim inside the application watches that file and applies each
   shield to its target function.
4. Every time a shielded function is called, the shim appends a line to
   `shield-fired.jsonl`; the agent relays these to SoftGuard as alerts.

## Modes

| Mode | Effect |
|---|---|
| `log_only` (default) | Report each call; the real function still runs |
| `block` | Report each call, then throw instead of running the function. Must be chosen by a person at approval time |

Removing a shield, or switching it back to `log_only`, restores the original
function on the shim's next check.

## Targets

| Kind | Shim | Example |
|---|---|---|
| `jvm_method_block` | [jvm/](./jvm) | `com.example.Gadget#lookup` |
| `php_function_block` | [php/](./php) | `mail_send`, or a class method such as `Mailer::mailSend` |

## Fail-safe rules

- A shield that fails signature verification is never written to
  `shields.json`; the last good file stays in place.
- A shim that can't apply a shield logs and carries on; it never takes the
  application down.
- Nothing blocks unless a person explicitly approved block mode for that
  shield.

## Known limits

- **PHP has no define-time hook.** A shield for a function that hasn't been
  loaded yet is applied on the next check after it loads, so one call in that
  window can run unshielded. The JVM shim catches classes at load time and
  has no such gap.
- **One process at a time.** Neither shim handles several JVMs, or the same
  class under several classloaders, in a coordinated way.
- **Telemetry is best-effort.** A firing written at the exact moment the
  agent truncates `shield-fired.jsonl` can be lost.
