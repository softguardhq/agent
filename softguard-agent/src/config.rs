use std::env;
use std::path::PathBuf;

use anyhow::{Context, Result};

#[derive(Clone)]
pub struct Config {
    pub ingest_url: String,
    pub ingest_bearer_token: String,
    pub tenant_id: String,
    pub agent_name: String,
    pub ebpf_object_path: PathBuf,
    pub batch_max_events: usize,
    pub batch_max_ms: u64,
    /// Disable TLS verification on the ingest URL. Dev only.
    pub ingest_insecure: bool,
    /// One-shot enrollment token. Read once at bootstrap when no cert
    /// exists on disk; never used after enrollment succeeds.
    pub enrollment_token: Option<String>,
    /// Where cert.pem / key.pem / ca.pem live. Created on first
    /// enrollment, loaded on subsequent boots.
    pub state_dir: PathBuf,
    /// Containerd runtime task root for CRI enrichment. When set, the
    /// agent reads OCI annotations from `<dir>/<namespace>/<id>/config.json`
    /// to recover image / pod_name / pod_namespace for events. Unset =
    /// enrichment disabled (events still ship, just without pod metadata).
    pub cri_state_dir: Option<PathBuf>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let agent_name = env::var("SOFTGUARD_AGENT_NAME").unwrap_or_else(|_| read_hostname());

        Ok(Self {
            ingest_url: env::var("SOFTGUARD_INGEST_URL")
                .context("SOFTGUARD_INGEST_URL is required (e.g. http://localhost:8443/ingest)")?,
            ingest_bearer_token: env::var("SOFTGUARD_INGEST_BEARER")
                .context("SOFTGUARD_INGEST_BEARER is required (dev-mode shared secret)")?,
            tenant_id: env::var("SOFTGUARD_TENANT_ID")
                .context("SOFTGUARD_TENANT_ID is required (UUID)")?,
            agent_name,
            ebpf_object_path: env::var("SOFTGUARD_EBPF_OBJECT")
                .unwrap_or_else(|_| "/usr/lib/softguard-agent/softguard-agent-ebpf".into())
                .into(),
            batch_max_events: env::var("SOFTGUARD_BATCH_MAX_EVENTS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(500),
            batch_max_ms: env::var("SOFTGUARD_BATCH_MAX_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1000),
            ingest_insecure: env::var("SOFTGUARD_INGEST_INSECURE")
                .map(|s| s != "0" && s.to_ascii_lowercase() != "false")
                .unwrap_or(false),
            enrollment_token: env::var("SOFTGUARD_ENROLLMENT_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            state_dir: env::var("SOFTGUARD_STATE_DIR")
                .unwrap_or_else(|_| "/var/lib/softguard".to_string())
                .into(),
            cri_state_dir: env::var("SOFTGUARD_CRI_STATE_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
        })
    }

    /// Build the /enroll URL from the ingest URL. Lets us keep one env
    /// var on the operator side instead of two.
    pub fn enroll_url(&self) -> String {
        self.sibling_url("/enroll")
    }

    /// Build the /shields URL (shield-sync mode) the same way.
    pub fn shields_url(&self) -> String {
        self.sibling_url("/shields")
    }

    /// Build the /shield-events URL (relaying "shield fired" reports
    /// from a userspace shim) the same way.
    pub fn shield_events_url(&self) -> String {
        self.sibling_url("/shield-events")
    }

    /// `SOFTGUARD_INGEST_URL` is conventionally the `/ingest` endpoint
    /// itself (e.g. `https://host:8443/ingest`); every other endpoint is
    /// a sibling of it on the same host, not nested under it.
    fn sibling_url(&self, path: &str) -> String {
        if let Some(stripped) = self.ingest_url.strip_suffix("/ingest") {
            format!("{stripped}{path}")
        } else {
            // Fallback: append after the host as given (best-effort).
            let trimmed = self.ingest_url.trim_end_matches('/');
            format!("{trimmed}{path}")
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("ingest_url", &self.ingest_url)
            .field("ingest_bearer_token", &"<redacted>")
            .field("tenant_id", &self.tenant_id)
            .field("agent_name", &self.agent_name)
            .field("ebpf_object_path", &self.ebpf_object_path)
            .field("batch_max_events", &self.batch_max_events)
            .field("batch_max_ms", &self.batch_max_ms)
            .field("ingest_insecure", &self.ingest_insecure)
            .field(
                "enrollment_token",
                &self.enrollment_token.as_ref().map(|_| "<set>"),
            )
            .field("state_dir", &self.state_dir)
            .field("cri_state_dir", &self.cri_state_dir)
            .finish()
    }
}

fn read_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .or_else(|_| std::fs::read_to_string("/proc/sys/kernel/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "softguard-agent".to_string())
}
