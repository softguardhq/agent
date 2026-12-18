# BTFHub bundle

This directory is the staging area for BTF blobs the agent ships in its
Docker image. It is intentionally empty in source control — vmlinux BTF
data is GPL-2.0 and customer-fleet-specific, so we populate it at build
time via `scripts/fetch-btfhub.sh`.

## Layout

```
btfhub/
  <arch>/
    <distro>/
      <version>/
        <kernel>.btf
```

Example:

```
btfhub/
  x86_64/
    ubuntu/
      22.04/
        5.15.0-79-generic.btf
```

The agent's `btf::locate_btfhub_blob` walks exactly this layout — change
both sides together if you reorganise.

## Populating

1. Edit the lists under `scripts/btfhub-targets/` to include the
   kernels you actually deploy on. Run `uname -r` on a sample of nodes if
   you're not sure.
2. Run the fetcher:

```bash
OUT=$(pwd)/agent/btfhub ./scripts/fetch-btfhub.sh
```

3. Rebuild the agent image — the Dockerfile copies this directory in.

## When the fallback fires

The agent always tries `/sys/kernel/btf/vmlinux` first (mainline kernels
≥ 5.4 ship it). It only falls back to a bundled blob when that file is
absent or unreadable. On a host where neither path produces BTF, the
agent skips fentry attachment but still loads the tracepoint + kprobe
hooks. You'll see this in the logs:

```
WARN  no /sys/kernel/btf/vmlinux and no matching BTFHub blob — fentry
      hooks will be skipped
```
