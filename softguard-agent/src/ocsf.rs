//! Translation: kernel event structs → OCSF-shaped JSON the ingest
//! service expects. Mirrors `services/runtime-ingest/src/ocsf.rs` in the
//! main repo. When that schema widens, update both sides.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct IngestBatch {
    pub agent_name: String,
    pub agent_hostname: Option<String>,
    pub agent_version: Option<String>,
    pub kernel_version: Option<String>,
    /// Hooks attached / missing and events dropped in the kernel; see
    /// `sensor.rs`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor: Option<Value>,
    pub events: Vec<IngestEvent>,
}

#[derive(Debug, Serialize)]
pub struct IngestEvent {
    pub time: DateTime<Utc>,
    pub event_type: &'static str,
    pub ocsf_class_uid: i32,
    pub ocsf_activity_id: Option<i32>,
    pub action: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessCtx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserCtx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerCtx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload: Option<crate::workload::Workload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkCtx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<FileCtx>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privilege_change: Option<Value>,
    /// DNS query or answer (event_type "dns").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<crate::dns::DnsMessage>,
    /// Namespace / mount / ptrace / BPF / module / memfd / capability /
    /// memory operation (event_type "kernel").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Serialize, Default)]
pub struct ProcessCtx {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Stable process identity: `<boot id prefix>-<pid>-<start ticks>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_exec_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<DateTime<Utc>>,
    /// Thread that triggered the event, when it is not the main thread.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
    /// Ancestors, nearest first. Sent the first time a process appears in
    /// this agent run and on every exec; omitted otherwise (the ingest keeps
    /// the process tree and joins it by exec id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ancestry: Option<Vec<crate::lineage::Ancestor>>,
    /// Exec of a file descriptor or memfd rather than a path on disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fileless: Option<bool>,
    /// The program is in the container's writable layer, not its image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<bool>,
}

#[derive(Debug, Serialize, Default)]
pub struct UserCtx {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct ContainerCtx {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_namespace: Option<String>,
    /// docker, containerd, cri-o or podman.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct NetworkCtx {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_port: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct FileCtx {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    /// rename destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// chmod mode, octal (e.g. "4755").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

// ---------------------------------------------------------------------------
// OCSF class_uid constants — keep aligned with schema.ocsf.io.
// ---------------------------------------------------------------------------

pub const CLASS_PROCESS_ACTIVITY: i32 = 1007;
pub const CLASS_NETWORK_ACTIVITY: i32 = 4001;
pub const CLASS_FILE_ACTIVITY: i32 = 1001;
pub const CLASS_AUTHENTICATION: i32 = 3002;
pub const CLASS_DNS_ACTIVITY: i32 = 4003;
pub const CLASS_KERNEL_ACTIVITY: i32 = 1003;

pub fn cstring_from_bytes(buf: &[u8]) -> Option<String> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if end == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }
}
