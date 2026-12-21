//! Who did it: turns a kernel event header into the process (with lineage),
//! the container and the workload behind it.

use std::sync::Arc;

use serde_json::json;

use softguard_agent_common::EventHeader;

use crate::config::Config;
use crate::cri::CriEnricher;
use crate::docker::DockerClient;
use crate::drift::Drift;
use crate::lineage::{KernelView, Lineage, ProcFs};
use crate::ocsf::{cstring_from_bytes, ContainerCtx, ProcessCtx};
use crate::workload::{
    classify_cgroup, workload_for_container, workload_for_host, CgroupKind, CgroupResolver,
    ContainerFacts, Workload,
};

pub struct EventIdentity {
    pub process: ProcessCtx,
    pub container: Option<ContainerCtx>,
    pub workload: Workload,
}

/// argv and binary from an exec event.
pub struct Exec {
    pub binary: Option<String>,
    pub args: Option<Vec<String>>,
}

pub struct Identity {
    pub lineage: Lineage<ProcFs>,
    cgroups: CgroupResolver,
    docker: DockerClient,
    drift: Drift,
    cri: Arc<CriEnricher>,
    host: String,
    cluster: Option<String>,
}

impl Identity {
    pub fn new(config: &Config, cri: Arc<CriEnricher>) -> Self {
        warn_if_nested_pid_namespace();
        Self {
            lineage: Lineage::new(
                ProcFs,
                &crate::lineage::read_boot_id(),
                clock_ticks_per_sec(),
                crate::lineage::read_boot_epoch(),
            ),
            cgroups: CgroupResolver::new(config.cgroup_root.clone()),
            docker: DockerClient::new(config.docker_socket.clone()),
            drift: Drift::new("/proc", "/proc/1/root", config.cgroup_root.clone()),
            cri,
            host: config.agent_name.clone(),
            cluster: config.cluster_name.clone(),
        }
    }

    /// Whether a container process's freshly exec'd program is outside its
    /// image (see `drift`).
    pub fn drift(
        &mut self,
        h: &EventHeader,
        container_id: &str,
        filename: Option<&str>,
    ) -> Option<bool> {
        let cgroup = self.cgroups.resolve(h.cgroup_id, h.tgid)?;
        self.drift.check(h.tgid, container_id, &cgroup, filename)
    }

    pub fn on_exit(&mut self, tgid: u32) {
        self.lineage.on_exit(tgid);
    }

    pub fn for_event(&mut self, h: &EventHeader, exec: Option<Exec>) -> EventIdentity {
        let kv = KernelView {
            tgid: h.tgid,
            ppid: h.ppid,
            start_ns: h.start_ns,
            parent_start_ns: h.parent_start_ns,
            comm: cstring_from_bytes(&h.comm),
        };
        let is_exec = exec.is_some();
        if let Some(e) = exec {
            self.lineage.on_exec(&kv, e.binary, e.args);
        }
        let r = self.lineage.resolve(&kv);
        let announce = r.ancestry.is_some();

        let process = ProcessCtx {
            pid: Some(h.tgid as i32),
            tid: (h.pid != h.tgid).then_some(h.pid as i32),
            parent_pid: r.ppid.map(|p| p as i32),
            name: r.name,
            binary: r.binary,
            // argv on exec events and the first report of a process; later
            // events join the process row by exec id.
            args: if is_exec || announce {
                r.args.map(|a| json!(a))
            } else {
                None
            },
            cwd: if is_exec {
                std::fs::read_link(format!("/proc/{}/cwd", h.tgid))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            },
            exec_id: Some(r.exec_id),
            parent_exec_id: r.parent_exec_id,
            start_time: Some(r.start_time),
            ancestry: r.ancestry,
            fileless: None,
            drift: None,
        };

        let kind = self
            .cgroups
            .resolve(h.cgroup_id, h.tgid)
            .map(|p| classify_cgroup(&p))
            .unwrap_or(CgroupKind::Other);

        let (container, workload) = match kind {
            CgroupKind::Container { runtime, id } => {
                let (ctx, facts) = self.container(runtime, &id);
                let w = workload_for_container(&facts, &id, &self.host, self.cluster.as_deref());
                (Some(ctx), w)
            }
            other => (None, workload_for_host(&other, &self.host)),
        };

        EventIdentity {
            process,
            container,
            workload,
        }
    }

    fn container(&mut self, runtime: &'static str, id: &str) -> (ContainerCtx, ContainerFacts) {
        let mut ctx = ContainerCtx {
            id: Some(id.to_string()),
            runtime: Some(runtime.to_string()),
            ..Default::default()
        };
        let mut facts = ContainerFacts::default();
        if runtime == "docker" {
            if let Some(m) = self.docker.lookup(id) {
                ctx.name = m.name.clone();
                ctx.image = m.image_ref;
                ctx.image_id = m.image_id;
                ctx.image_digest = m.image_digest;
                ctx.pod_name = m.pod_name.clone();
                ctx.pod_namespace = m.pod_namespace.clone();
                facts = ContainerFacts {
                    name: m.name,
                    pod_name: m.pod_name,
                    pod_namespace: m.pod_namespace,
                    compose_project: m.compose_project,
                    compose_service: m.compose_service,
                };
            }
        } else if let Some(m) = self.cri.lookup(id) {
            ctx.name = m.container_name.clone();
            ctx.image = m.image;
            ctx.pod_name = m.pod_name.clone();
            ctx.pod_namespace = m.pod_namespace.clone();
            facts = ContainerFacts {
                name: m.container_name,
                pod_name: m.pod_name,
                pod_namespace: m.pod_namespace,
                ..Default::default()
            };
        }
        (ctx, facts)
    }
}

/// The kernel reports pids from the root pid namespace. If the agent runs
/// in a nested one (a container without `--pid=host`, a Kubernetes pod
/// without `hostPID: true`), the /proc it reads shows different numbers and
/// lineage for processes that started before the agent cannot be joined.
fn warn_if_nested_pid_namespace() {
    let nested = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("NSpid:"))
                .map(|v| v.split_whitespace().count() > 1)
        })
        .unwrap_or(false);
    if nested {
        tracing::warn!(
            "agent is in a nested pid namespace: run it with --pid=host (Docker) or \
             hostPID: true (Kubernetes), or process ancestry will be incomplete"
        );
    }
}

/// `sysconf(_SC_CLK_TCK)`: the unit of /proc/<pid>/stat start times. It is
/// 100 on every mainstream Linux build; the kernel exports USER_HZ, not a
/// file, so read it from the auxiliary vector when available.
fn clock_ticks_per_sec() -> u64 {
    // AT_CLKTCK = 17 in /proc/self/auxv (pairs of native-endian usize).
    if let Ok(raw) = std::fs::read("/proc/self/auxv") {
        let w = std::mem::size_of::<usize>();
        for pair in raw.chunks_exact(w * 2) {
            let key = usize::from_ne_bytes(pair[..w].try_into().unwrap_or_default());
            let val = usize::from_ne_bytes(pair[w..].try_into().unwrap_or_default());
            if key == 17 && val > 0 {
                return val as u64;
            }
        }
    }
    100
}
