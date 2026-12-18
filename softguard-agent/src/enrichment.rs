//! Per-PID enrichment: read `/proc` to recover fields the kernel event
//! couldn't cheaply emit (parent pid, cmdline, container id, cwd).
//!
//! v1 is minimal: parent PID + cgroup → container id. Pod/CRI enrichment
//! and CRI socket watching land in a later commit.

use std::fs;
use std::path::PathBuf;

#[derive(Debug, Default, Clone)]
pub struct ProcEnrichment {
    pub parent_pid: Option<i32>,
    pub cmdline: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub exe: Option<String>,
    pub container_id: Option<String>,
}

pub fn enrich(pid: u32) -> ProcEnrichment {
    let base = PathBuf::from(format!("/proc/{pid}"));
    ProcEnrichment {
        parent_pid: read_parent_pid(&base),
        cmdline: read_cmdline(&base),
        cwd: read_link(&base.join("cwd")),
        exe: read_link(&base.join("exe")),
        container_id: read_container_id(&base),
    }
}

fn read_parent_pid(base: &std::path::Path) -> Option<i32> {
    let status = fs::read_to_string(base.join("status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

fn read_cmdline(base: &std::path::Path) -> Option<Vec<String>> {
    let raw = fs::read(base.join("cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
    )
}

fn read_link(path: &std::path::Path) -> Option<String> {
    fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Parse `/proc/<pid>/cgroup` and extract a container id if this PID lives
/// inside a containerd / CRI-O / Docker cgroup. Returns the raw 64-char id
/// or the docker short id — userspace doesn't normalise here.
fn read_container_id(base: &std::path::Path) -> Option<String> {
    let text = fs::read_to_string(base.join("cgroup")).ok()?;
    for line in text.lines() {
        // cgroup v2: a single line with a slash path.
        // cgroup v1: lines like `<id>:<controller>:<path>`.
        let path = line.rsplit_once(':').map(|(_, p)| p).unwrap_or(line);

        // Common shapes we recognise:
        //   .../cri-containerd-<id>.scope
        //   .../crio-<id>.scope
        //   .../docker-<id>.scope
        //   .../docker/<id>
        if let Some(id) = extract_id_after(path, "cri-containerd-") {
            return Some(id);
        }
        if let Some(id) = extract_id_after(path, "crio-") {
            return Some(id);
        }
        if let Some(id) = extract_id_after(path, "docker-") {
            return Some(id);
        }
        if let Some(rest) = path.rsplit_once("/docker/") {
            return Some(rest.1.trim_end_matches(".scope").to_string());
        }
    }
    None
}

fn extract_id_after(path: &str, marker: &str) -> Option<String> {
    let idx = path.find(marker)?;
    let after = &path[idx + marker.len()..];
    let id: String = after
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if id.len() >= 12 {
        Some(id)
    } else {
        None
    }
}
