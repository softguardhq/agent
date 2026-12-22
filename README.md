# SoftGuard runtime agent

The open-source Linux agent behind SoftGuard Runtime Security. It watches
process, file, network and privilege activity from inside the kernel with
eBPF, and streams those events to your SoftGuard workspace, where detection
rules raise alerts and build an investigation graph.

The agent observes and reports. It never blocks anything on its own. The one
action it can take, stopping a process, is off by default; when a workspace
admin enables it, it acts only on the exact process named in an alert.

- **Runs on:** Linux, x86_64 and arm64, kernel 5.4 or newer (5.8+ recommended)
- **Install as:** Kubernetes DaemonSet (Helm), Docker container, or a systemd service
- **Talks to:** your SoftGuard ingest endpoint only, over mutual TLS

## What it captures

| Hook | Events |
|---|---|
| `sys_enter_execve` tracepoint | Process starts: pid, parent, binary, arguments, working directory |
| `sys_enter_openat` tracepoint | File opens, filtered in the kernel to a list of sensitive paths |
| `tcp_v4_connect` / `tcp_v6_connect` kprobes | Outbound TCP connections: destination address and port |
| `sys_enter_setuid` tracepoint | User ID changes: old and new uid |

Events from all hooks share one BPF ring buffer. In userspace the agent adds
the full command line, executable path and, on Kubernetes nodes running
containerd, the pod, namespace, container and image names.

## Kernel support

| Kernel | Support |
|---|---|
| 5.8 and newer | Full: ring buffer, tracepoints, kprobes |
| 5.4 to 5.7 | Tracepoints and kprobes attach |
| Older than 5.4 | Not supported |

Kernels without `/sys/kernel/btf/vmlinux` (for example RHEL 8 or Amazon
Linux 2) can use BTF files bundled at image build time. See
[`scripts/fetch-btfhub.sh`](./scripts/fetch-btfhub.sh).

## Install

Every install needs three values from your SoftGuard workspace. Open
**Runtime → Agents → Mint token**, and the page shows the commands below
with these filled in:

- an **enrollment token**, used once per host to obtain a certificate;
- your **tenant ID**;
- your **ingest URL**, ending in `/ingest`.

### Kubernetes

See the [Helm chart README](./helm/softguard-agent/README.md). In short:

```bash
helm install softguard-agent oci://ghcr.io/softguardhq/charts/softguard-agent \
  --version 0.4.0 --namespace softguard-system --create-namespace -f values.yaml
```

### Docker

```bash
docker run -d --name softguard-agent --restart unless-stopped \
  --privileged --pid=host \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /proc:/host/proc:ro \
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v softguard-state:/var/lib/softguard \
  -e SOFTGUARD_INGEST_URL="https://<your-ingest-host>/ingest" \
  -e SOFTGUARD_TENANT_ID="<tenant-id>" \
  -e SOFTGUARD_ENROLLMENT_TOKEN="<enrollment-token>" \
  -e SOFTGUARD_INGEST_BEARER="unused" \
  ghcr.io/softguardhq/agent:0.4.0
```

The `softguard-state` volume keeps the agent's certificate, so restarts
don't enroll again. The two `/sys/kernel` tracing mounts are required:
without them the agent exits at start with `tracefs not found`.

`--pid=host` is required for process ancestry. The host cgroup tree lets
the agent name the container of a process that exited within
milliseconds. The Docker socket adds container names, images, digests and
Compose service labels; without it events carry the bare container id.
The agent only reads container and image details from it (`GET`
requests), but the socket itself grants full control of Docker, so leave
the mount out if you prefer.

### systemd (no container runtime)

Copy the binary and its eBPF program out of the image, then install the
unit file from [`systemd/`](./systemd):

```bash
docker create --name softguard-extract ghcr.io/softguardhq/agent:0.4.0
sudo docker cp softguard-extract:/usr/local/bin/softguard-agent /usr/local/bin/
sudo mkdir -p /usr/lib/softguard-agent
sudo docker cp softguard-extract:/usr/lib/softguard-agent/. /usr/lib/softguard-agent/
docker rm softguard-extract

sudo install -Dm644 systemd/softguard-agent.service /etc/systemd/system/
sudo install -Dm600 systemd/agent.env.example /etc/softguard/agent.env
sudoedit /etc/softguard/agent.env      # fill in the three values
sudo systemctl daemon-reload
sudo systemctl enable --now softguard-agent
```

The binary is built on Debian 12 and needs glibc 2.36 or newer.

### Check that it works

The agent logs `enrollment complete`, `mTLS identity ready` and
`BPF programs loaded and ring buffer streaming`, and shows up under
**Runtime → Agents** within about a minute. To fire a test alert:

```bash
sudo cat /etc/shadow > /dev/null
```

An alert for a sensitive file read appears under **Runtime → Alerts**
within seconds.

## Configuration

All settings are environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `SOFTGUARD_INGEST_URL` | required | Ingest endpoint, e.g. `https://ingest.example.com/ingest` |
| `SOFTGUARD_TENANT_ID` | required | Your tenant ID |
| `SOFTGUARD_ENROLLMENT_TOKEN` | required on first start | One-time token; not needed once enrolled |
| `SOFTGUARD_INGEST_BEARER` | required, any value | Development-only shared secret; set to `unused` in production |
| `SOFTGUARD_STATE_DIR` | `/var/lib/softguard` | Agent key, certificate and CA bundle |
| `SOFTGUARD_AGENT_NAME` | hostname | Name shown in SoftGuard |
| `SOFTGUARD_EBPF_OBJECT` | `/usr/lib/softguard-agent/softguard-agent-ebpf` | Compiled eBPF program |
| `SOFTGUARD_BTFHUB_DIR` | `/usr/lib/softguard-agent/btfhub` | Bundled BTF files for older kernels |
| `SOFTGUARD_CRI_STATE_DIR` | unset | containerd task directory; enables pod and image names |
| `SOFTGUARD_BATCH_MAX_EVENTS` | `500` | Send a batch after this many events |
| `SOFTGUARD_BATCH_MAX_MS` | `1000` | ...or after this many milliseconds |
| `SOFTGUARD_SHIELD_SYNC_INTERVAL_SECS` | `60` | How often to fetch userspace shields |
| `SOFTGUARD_INGEST_INSECURE` | `false` | Skip TLS verification. Local development only |
| `RUST_LOG` | `info,softguard_agent=debug` | Log filter |

## How the agent authenticates

1. On first start the agent creates a private key, which never leaves the
   host, and sends a certificate request to the ingest's `/enroll` endpoint
   with the enrollment token.
2. The ingest returns a certificate signed by your tenant's own CA. Every
   request after that uses mutual TLS with this certificate.
3. The agent renews the certificate before it expires, without restarting.
   If your tenant rotates its CA, agents move to the new one on their next
   renewal.
4. Revoking an agent in SoftGuard takes effect on its next connection. It
   can't re-enroll with a used token.

## Userspace shields

[`shields/`](./shields) holds language-runtime shims that can neutralise a
specific vulnerable function in a running JVM or PHP application, without a
restart, while a fix is rolled out. The agent fetches signed shield
definitions, verifies them, and writes them to `shields.json` in its state
directory; the shim applies them. Shields log by default and only block when
a human approves block mode. These shims are proofs of concept; see
[shields/README.md](./shields/README.md) for status and limits.

## Building from source

The eBPF program only builds on Linux. You need Rust stable and nightly
(with `rust-src`), clang/LLVM, libelf, zlib and
[bpf-linker](https://github.com/aya-rs/bpf-linker):

```bash
cargo xtask build                          # eBPF program + userspace binary
cargo build --release -p softguard-agent   # userspace only
docker build -t softguard-agent .          # the published image
```

Outputs: `target/release/softguard-agent` and
`softguard-agent-ebpf/target/bpfel-unknown-none/release/softguard-agent-ebpf`.

## Repository layout

| Path | Contents |
|---|---|
| `softguard-agent/` | Userspace agent: loading, enrichment, enrollment, shipping |
| `softguard-agent-ebpf/` | Kernel programs |
| `softguard-agent-common/` | Event types shared by both |
| `xtask/` | Build helper (`cargo xtask build`) |
| `helm/softguard-agent/` | Kubernetes chart |
| `systemd/` | Unit file |
| `shields/` | JVM and PHP userspace shields |
| `scripts/` | BTF bundling |

## Security

Please report vulnerabilities privately; see [SECURITY.md](./SECURITY.md).

## License

- The userspace agent, build tooling, Helm chart and shields: Apache-2.0
  ([LICENSE](./LICENSE)).
- The eBPF kernel programs in `softguard-agent-ebpf/`: MIT or GPL-2.0, at
  your option ([LICENSE-MIT](./LICENSE-MIT),
  [LICENSE-GPL-2.0](./LICENSE-GPL-2.0)). They declare `Dual MIT/GPL` to the
  kernel.
- `softguard-agent-common/`: MIT or Apache-2.0, since it is compiled into
  both.
