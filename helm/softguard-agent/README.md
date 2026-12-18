# softguard-agent Helm chart

Runs the [SoftGuard runtime agent](../../README.md) as a Kubernetes
DaemonSet: one pod per Linux node, streaming kernel events to your
SoftGuard ingest endpoint.

## Install

1. In SoftGuard, open **Runtime → Agents → Mint token**. Set **Max uses**
   to at least your node count (plus headroom for autoscaled nodes); every
   node enrolls once. The page also shows your tenant ID and ingest URL.

2. Store the token as a Secret:

   ```bash
   kubectl create namespace softguard-system
   kubectl -n softguard-system create secret generic softguard-enroll \
     --from-literal=token=<enrollment-token>
   ```

3. Create `values.yaml`:

   ```yaml
   ingest:
     url: "https://<your-ingest-host>/ingest"
     tenantId: "<tenant-id>"
     # Required by the chart; unused once the agent holds its mTLS certificate.
     bearerToken: "unused"

   agent:
     extraEnv:
       - name: SOFTGUARD_ENROLLMENT_TOKEN
         valueFrom:
           secretKeyRef:
             name: softguard-enroll
             key: token
   ```

4. Install:

   ```bash
   helm install softguard-agent oci://ghcr.io/softguardhq/charts/softguard-agent \
     --version 0.1.0 \
     --namespace softguard-system \
     -f values.yaml
   ```

## Verify

```bash
kubectl -n softguard-system rollout status ds/softguard-agent
kubectl -n softguard-system logs -l app.kubernetes.io/name=softguard-agent --tail=100
```

Look for `enrollment complete`, `mTLS identity ready` and
`BPF programs loaded and ring buffer streaming`. Each node appears under
**Runtime → Agents** within about a minute.

## Values

Every field in [values.yaml](./values.yaml) is commented. The ones you are
most likely to change:

| Key | Purpose |
|---|---|
| `ingest.url` | Full URL of the ingest endpoint, including `/ingest` |
| `ingest.tenantId` | Tenant the agent reports to |
| `agent.extraEnv` | Enrollment token, proxy settings |
| `volumes.state` | Keeps each node's certificate across pod restarts (on by default) |
| `volumes.cri.enabled` | Adds pod, namespace and image names to events (containerd) |
| `tolerations` | Narrow this if you don't want every node pool monitored |
| `resources` | Requests and limits per node class |
| `image.repository`, `image.tag` | Override to use a mirror; the tag defaults to the chart's appVersion |

## Privileges

The agent loads eBPF programs, so the container runs **privileged** as
root with `hostPID: true`. Privileged mode is required for the
bidirectional mount propagation that keeps pinned BPF maps under
`/sys/fs/bpf` across pod restarts. The capability list (`BPF`,
`PERFMON`, `SYS_ADMIN`, `SYS_RESOURCE`, `NET_ADMIN`) documents what the
agent actually uses.

Host paths mounted: `/sys/kernel/debug` (read-only), `/sys/fs/bpf`,
`/proc` at `/host/proc` (read-only), `/var/lib/softguard` (agent
identity), and optionally the containerd state directory (read-only).

## Supported kernels

- **5.8+**: full support.
- **5.4 to 5.7**: tracepoints attach; fentry hooks fall back to kprobes.
- **Older than 5.4**: not supported.

The DaemonSet only schedules on `kubernetes.io/os: linux` nodes.

## Uninstall

```bash
helm -n softguard-system uninstall softguard-agent
```

Two things stay on each node by design: pinned BPF maps under
`/sys/fs/bpf/softguard-agent/` and the agent identity under
`/var/lib/softguard/`. Remove them if you want a node to enroll from
scratch next time, and revoke the agents under **Runtime → Agents**.

## Local development

`values-dev.yaml` targets a [kind](https://kind.sigs.k8s.io/) cluster
talking to an ingest running on the developer's machine:

```bash
kind create cluster --name softguard
helm upgrade --install softguard-agent ./helm/softguard-agent \
  -f ./helm/softguard-agent/values-dev.yaml
```
