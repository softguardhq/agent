//! Workload identity: what an event's process belongs to.
//!
//! A workload is the unit an operator thinks in: a Kubernetes Deployment, a
//! Compose service, a named container, a systemd unit, or the host itself.
//! Its key stays the same across restarts and deploys (pods and container
//! ids change, image digests change per release), so detections, learned
//! behaviour and incidents can hang off it. The image digest travels next to
//! the key as an attribute.
//!
//! Inputs, cheapest first:
//!   1. the event's cgroup id → cgroup path ([`CgroupResolver`]),
//!   2. the path → container id + runtime, or systemd unit ([`classify_cgroup`]),
//!   3. container id → runtime metadata (Docker socket or CRI annotations),
//!   4. pod name → owning controller ([`k8s_owner`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupKind {
    Container { runtime: &'static str, id: String },
    SystemdUnit(String),
    Session,
    Other,
}

/// Classify a cgroup v2 path (or a v1 line's path part). Paths read from
/// inside a private cgroup namespace look like `/../docker-<id>.scope`; the
/// markers still match.
pub fn classify_cgroup(path: &str) -> CgroupKind {
    const MARKERS: &[(&str, &str)] = &[
        ("cri-containerd-", "containerd"),
        ("crio-", "cri-o"),
        ("docker-", "docker"),
        ("libpod-", "podman"),
    ];
    for (marker, runtime) in MARKERS {
        if let Some(id) = hex_id_after(path, marker) {
            return CgroupKind::Container { runtime, id };
        }
    }
    // cgroupfs driver: /docker/<id>, /kubepods/burstable/pod<uid>/<id>
    if let Some((_, rest)) = path.rsplit_once("/docker/") {
        if let Some(id) = leading_hex(rest) {
            return CgroupKind::Container {
                runtime: "docker",
                id,
            };
        }
    }
    if path.contains("/kubepods") {
        if let Some(last) = path.rsplit('/').next() {
            if let Some(id) = leading_hex(last) {
                return CgroupKind::Container {
                    runtime: "containerd",
                    id,
                };
            }
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    if last.ends_with(".service") {
        return CgroupKind::SystemdUnit(last.to_string());
    }
    if path.contains("/user.slice/") || last.starts_with("session-") {
        return CgroupKind::Session;
    }
    CgroupKind::Other
}

fn hex_id_after(path: &str, marker: &str) -> Option<String> {
    let idx = path.find(marker)?;
    leading_hex(&path[idx + marker.len()..])
}

fn leading_hex(s: &str) -> Option<String> {
    let id: String = s.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    (id.len() >= 12).then_some(id)
}

/// The container id from a `/proc/<pid>/cgroup` file's text.
#[cfg(test)]
pub fn container_id_from_cgroup_file(text: &str) -> Option<(&'static str, String)> {
    text.lines().find_map(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or(line);
        match classify_cgroup(path) {
            CgroupKind::Container { runtime, id } => Some((runtime, id)),
            _ => None,
        }
    })
}

/// The cgroup v2 path from a `/proc/<pid>/cgroup` file (the `0::` line).
pub fn v2_path_from_cgroup_file(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.to_string())
}

// ---------------------------------------------------------------------------
// Kubernetes owner from the pod name
// ---------------------------------------------------------------------------

/// Kubernetes builds generated name suffixes from this alphabet (no vowels,
/// no 0/1/3 to avoid words and look-alikes).
fn k8s_safe(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| "bcdfghjklmnpqrstvwxz2456789".contains(c))
}

/// Infer the controller that owns a pod from its generated name, without a
/// Kubernetes API call. Returns `(kind, name)`. Pods whose names do not
/// follow a controller's pattern are their own workload (`Pod`).
///
/// * Deployment: `<name>-<rs hash>-<5>`, hash 6–10 safe chars
/// * DaemonSet / Job / ReplicaSet: `<name>-<5>` (we cannot tell which: `Controller`)
/// * StatefulSet: `<name>-<ordinal>`
pub fn k8s_owner(pod: &str) -> (&'static str, String) {
    let parts: Vec<&str> = pod.rsplitn(3, '-').collect();
    if parts.len() == 3 {
        let (suffix, hash, name) = (parts[0], parts[1], parts[2]);
        if suffix.len() == 5 && k8s_safe(suffix) && (6..=10).contains(&hash.len()) && k8s_safe(hash)
        {
            return ("Deployment", name.to_string());
        }
    }
    if let Some((name, suffix)) = pod.rsplit_once('-') {
        if suffix.len() == 5 && k8s_safe(suffix) && !name.is_empty() {
            return ("Controller", name.to_string());
        }
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) && !name.is_empty() {
            return ("StatefulSet", name.to_string());
        }
    }
    ("Pod", pod.to_string())
}

// ---------------------------------------------------------------------------
// Workload
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Workload {
    /// Stable identity, e.g. `k8s:prod-eu-1/payments/Deployment/payments-api`,
    /// `compose:shop/web`, `container:host-1/redis`, `systemd:host-1/nginx.service`.
    pub key: String,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
}

/// Container facts from whichever runtime source answered.
#[derive(Debug, Clone, Default)]
pub struct ContainerFacts {
    pub name: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
}

pub fn workload_for_container(
    facts: &ContainerFacts,
    container_id: &str,
    host: &str,
    cluster: Option<&str>,
) -> Workload {
    if let (Some(pod), Some(ns)) = (&facts.pod_name, &facts.pod_namespace) {
        let (kind, name) = k8s_owner(pod);
        let c = cluster.unwrap_or("default");
        return Workload {
            key: format!("k8s:{c}/{ns}/{kind}/{name}"),
            kind: kind.into(),
            name,
            namespace: Some(ns.clone()),
            cluster: cluster.map(str::to_string),
        };
    }
    if let (Some(project), Some(service)) = (&facts.compose_project, &facts.compose_service) {
        return Workload {
            key: format!("compose:{host}/{project}/{service}"),
            kind: "ComposeService".into(),
            name: service.clone(),
            namespace: Some(project.clone()),
            cluster: None,
        };
    }
    let name = facts
        .name
        .clone()
        .unwrap_or_else(|| container_id.chars().take(12).collect());
    Workload {
        key: format!("container:{host}/{name}"),
        kind: "Container".into(),
        name,
        namespace: None,
        cluster: None,
    }
}

pub fn workload_for_host(kind: &CgroupKind, host: &str) -> Workload {
    match kind {
        CgroupKind::SystemdUnit(unit) => Workload {
            key: format!("systemd:{host}/{unit}"),
            kind: "SystemdUnit".into(),
            name: unit.clone(),
            namespace: None,
            cluster: None,
        },
        CgroupKind::Session => Workload {
            key: format!("session:{host}"),
            kind: "UserSession".into(),
            name: "interactive sessions".into(),
            namespace: None,
            cluster: None,
        },
        _ => Workload {
            key: format!("host:{host}"),
            kind: "Host".into(),
            name: host.to_string(),
            namespace: None,
            cluster: None,
        },
    }
}

// ---------------------------------------------------------------------------
// cgroup id → path
// ---------------------------------------------------------------------------

/// Maps the cgroup id on each event to its cgroup path. On cgroup v2 the id
/// is the cgroup directory's inode number.
///
/// Learned two ways: from `/proc/<pid>/cgroup` whenever a still-running
/// process is seen (cheap, works from inside a private cgroup namespace),
/// and by scanning the cgroup filesystem for the inode when an id is new
/// and its process already exited (needs the host's cgroup tree, i.e. the
/// agent running with `--cgroupns=host` or as a host service).
pub struct CgroupResolver {
    root: PathBuf,
    paths: HashMap<u64, String>,
    last_scan: Option<Instant>,
}

/// A new container's first processes may exit within milliseconds, so a
/// miss rescans quickly. One scan is a walk of a few thousand directories.
const SCAN_EVERY: Duration = Duration::from_secs(1);
const MAX_PATHS: usize = 32_768;

impl CgroupResolver {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            paths: HashMap::new(),
            last_scan: None,
        }
    }

    pub fn resolve(&mut self, cgroup_id: u64, tgid: u32) -> Option<String> {
        if cgroup_id == 0 {
            return self.path_via_proc(tgid);
        }
        if let Some(p) = self.paths.get(&cgroup_id) {
            return Some(p.clone());
        }
        if let Some(p) = self.path_via_proc(tgid) {
            self.remember(cgroup_id, p.clone());
            return Some(p);
        }
        if self.last_scan.is_none_or(|t| t.elapsed() > SCAN_EVERY) {
            self.last_scan = Some(Instant::now());
            self.scan();
            return self.paths.get(&cgroup_id).cloned();
        }
        None
    }

    fn path_via_proc(&self, tgid: u32) -> Option<String> {
        let text = std::fs::read_to_string(format!("/proc/{tgid}/cgroup")).ok()?;
        v2_path_from_cgroup_file(&text)
    }

    fn remember(&mut self, id: u64, path: String) {
        if self.paths.len() >= MAX_PATHS {
            self.paths.clear();
        }
        self.paths.insert(id, path);
    }

    fn scan(&mut self) {
        let root = self.root.clone();
        let mut stack = vec![root.clone()];
        let mut found = Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let Ok(ft) = e.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let p = e.path();
                if let Some(ino) = inode(&p) {
                    let rel = p
                        .strip_prefix(&root)
                        .map(|r| format!("/{}", r.display()))
                        .unwrap_or_default();
                    found.push((ino, rel));
                }
                stack.push(p);
            }
        }
        for (ino, rel) in found {
            self.remember(ino, rel);
        }
    }
}

#[cfg(unix)]
fn inode(p: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| m.ino())
}

#[cfg(not(unix))]
fn inode(_p: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_runtime_cgroups() {
        let id = "dc61af60d57fa970703c7ee179ef37d235bf9996d2f543092e467e2b0d3580dc";
        assert_eq!(
            classify_cgroup(&format!("/system.slice/docker-{id}.scope")),
            CgroupKind::Container {
                runtime: "docker",
                id: id.into()
            }
        );
        assert_eq!(
            classify_cgroup(&format!("/../docker-{id}.scope")),
            CgroupKind::Container {
                runtime: "docker",
                id: id.into()
            }
        );
        assert_eq!(
            classify_cgroup(&format!("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-{id}.scope")),
            CgroupKind::Container { runtime: "containerd", id: id.into() }
        );
        assert_eq!(
            classify_cgroup(&format!("/kubepods/burstable/pod7a1b/{id}")),
            CgroupKind::Container {
                runtime: "containerd",
                id: id.into()
            }
        );
        assert_eq!(
            classify_cgroup(&format!("/docker/{id}")),
            CgroupKind::Container {
                runtime: "docker",
                id: id.into()
            }
        );
        assert_eq!(
            classify_cgroup(&format!("/machine.slice/libpod-{id}.scope/container")),
            CgroupKind::Container {
                runtime: "podman",
                id: id.into()
            }
        );
    }

    #[test]
    fn classifies_host_cgroups() {
        assert_eq!(
            classify_cgroup("/system.slice/nginx.service"),
            CgroupKind::SystemdUnit("nginx.service".into())
        );
        assert_eq!(
            classify_cgroup("/user.slice/user-1000.slice/session-3.scope"),
            CgroupKind::Session
        );
        assert_eq!(classify_cgroup("/init.scope"), CgroupKind::Other);
        // A unit name that merely starts with "docker" is not a container.
        assert_eq!(
            classify_cgroup("/system.slice/docker.service"),
            CgroupKind::SystemdUnit("docker.service".into())
        );
    }

    #[test]
    fn reads_proc_cgroup_files() {
        let v2 = "0::/system.slice/docker-0123456789abcdef0123.scope\n";
        assert_eq!(
            container_id_from_cgroup_file(v2),
            Some(("docker", "0123456789abcdef0123".into()))
        );
        assert_eq!(
            v2_path_from_cgroup_file(v2).as_deref(),
            Some("/system.slice/docker-0123456789abcdef0123.scope")
        );
        let v1 = "12:pids:/docker/0123456789abcdef0123\n0::/\n";
        assert_eq!(
            container_id_from_cgroup_file(v1),
            Some(("docker", "0123456789abcdef0123".into()))
        );
    }

    #[test]
    fn infers_k8s_owners() {
        assert_eq!(
            k8s_owner("payments-api-7d9f8c6b5d-x2kqz"),
            ("Deployment", "payments-api".into())
        );
        assert_eq!(
            k8s_owner("node-exporter-x2kqz"),
            ("Controller", "node-exporter".into())
        );
        assert_eq!(k8s_owner("postgres-0"), ("StatefulSet", "postgres".into()));
        assert_eq!(k8s_owner("debug"), ("Pod", "debug".into()));
        // "a" and "e" are not in the generated alphabet: not a controller suffix.
        assert_eq!(k8s_owner("my-cache"), ("Pod", "my-cache".into()));
    }

    #[test]
    fn builds_stable_workload_keys() {
        let k8s = ContainerFacts {
            pod_name: Some("payments-api-7d9f8c6b5d-x2kqz".into()),
            pod_namespace: Some("payments".into()),
            ..Default::default()
        };
        let w = workload_for_container(&k8s, "abc", "node-1", Some("prod-eu-1"));
        assert_eq!(w.key, "k8s:prod-eu-1/payments/Deployment/payments-api");

        let compose = ContainerFacts {
            name: Some("softguard-app-1".into()),
            compose_project: Some("softguard".into()),
            compose_service: Some("app".into()),
            ..Default::default()
        };
        let w = workload_for_container(&compose, "abc", "vps-1", None);
        assert_eq!(w.key, "compose:vps-1/softguard/app");
        assert_eq!(w.kind, "ComposeService");

        let bare = ContainerFacts {
            name: Some("redis".into()),
            ..Default::default()
        };
        assert_eq!(
            workload_for_container(&bare, "abc", "vps-1", None).key,
            "container:vps-1/redis"
        );

        let anon = ContainerFacts::default();
        assert_eq!(
            workload_for_container(&anon, "0123456789abcdef", "vps-1", None).key,
            "container:vps-1/0123456789ab"
        );

        assert_eq!(
            workload_for_host(&CgroupKind::SystemdUnit("sshd.service".into()), "vps-1").key,
            "systemd:vps-1/sshd.service"
        );
        assert_eq!(
            workload_for_host(&CgroupKind::Other, "vps-1").key,
            "host:vps-1"
        );
    }
}
