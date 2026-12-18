# JVM shield

A Java agent that applies [userspace shields](../README.md) to a running JVM.
It watches `shields.json`, and for each `jvm_method_block` target it
instruments the named class and method with
[Byte Buddy](https://bytebuddy.net/). Shields arrive, change mode and are
removed while the application keeps running.

Status: proof of concept, tested end to end in CI against a real JVM.

## How it works

- **Classes already loaded** are redefined in place with the shield's advice.
- **Classes not loaded yet** are caught by a `ClassFileTransformer` at their
  first definition, so the shield is in place before the first call.
- **`log_only`** advice records the call and lets the method run.
- **`block`** advice records the call, then throws
  `ShieldAgent.ShieldBlockedException` (a `SecurityException`) instead of
  running the method. The caller's own error handling decides what happens.
- **Removing a shield** redefines the class from its original bytecode.
- **Each firing** appends a line to `shield-fired.jsonl` next to
  `shields.json`; the agent relays it to SoftGuard.

The agent is loaded at JVM start with `-javaagent`. After that, no restart
is needed for any shield change.

## Build

```bash
./build.sh
```

Downloads Byte Buddy, byte-buddy-agent and org.json from Maven Central into
`libs/`, checks each against a SHA-1 pinned in the script (failing on any
mismatch), and produces `shield-agent.jar`. Requires JDK 21.

## Use

Point the shim at the `shields.json` in the agent's state directory:

```bash
SOFTGUARD_SHIELDS_FILE=/var/lib/softguard/shields.json \
  java -javaagent:/path/to/shield-agent.jar -jar your-app.jar
```

The application's user needs read access to `shields.json` and write access
to `shield-fired.jsonl` in the same directory. The shim checks the file every
two seconds.

## Test

```bash
./test.sh
```

Runs the bundled `TargetApp` with the shim attached and checks, in order:
blocking a class before it loads, log-only, block, and clean removal. Exits
non-zero on any failure. CI runs this on every change.

## Files

| Path | Contents |
|---|---|
| `src/com/softguard/shield/ShieldAgent.java` | The shim: `premain`, polling, instrumentation |
| `src/com/softguard/shield/AdviceSanityCheck.java` | Standalone check of the redefine approach (see limits) |
| `src/com/example/` | Test fixture: a long-running app with two deliberately "vulnerable" methods, one loaded early and one late |

The fixture in `src/com/example/` exists only to exercise the shim. It isn't
actually exploitable.

## Limits

- One JVM, one classloader per target class.
- Byte Buddy's higher-level `AgentBuilder` API silently did nothing on
  retransformation in testing, so the shim uses direct `redefine` instead.
  `AdviceSanityCheck.java` reproduces the working path.
- Advice calls into `ShieldAgent` must be `public`, because Byte Buddy
  inlines advice into the target class.
- See the shared limits in [../README.md](../README.md#known-limits).
