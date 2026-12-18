//! CRI socket enrichment via containerd runtime state.
//!
//! The agent already knows a container id from /proc/<pid>/cgroup parsing
//! (`enrichment::read_container_id`). On its own, that id is just an opaque
//! hex string. To surface "from pod X, namespace Y, image Z" in alerts we
//! need the runtime's metadata.
//!
//! Rather than depending on a gRPC client (containerd protobuf is non-trivial
//! to wire up and pulls in tonic + prost), this v1 enricher reads the OCI
//! bundle config that the CRI shim already wrote to disk:
//!
//!   <state_dir>/<namespace>/<container_id>/config.json
//!
//! The CRI plugin injects K8s pod metadata into `annotations`, including:
//!   io.kubernetes.pod.name
//!   io.kubernetes.pod.namespace
//!   io.kubernetes.cri.image-name  (resolved image ref)
//!   io.kubernetes.container.name
//!
//! Containers not managed by the CRI plugin (raw `nerdctl run`, docker)
//! have a different layout — this enricher returns None for them, falling
//! back to the bare container id that's already on the event.
//!
//! A 5-minute in-memory cache keeps re-reading the same JSON cheap. The
//! cache also negative-caches misses so we don't stat the FS for every
//! event from a non-K8s container.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::debug;

const CACHE_TTL: Duration = Duration::from_secs(300);
const CRI_NAMESPACES: &[&str] = &["k8s.io", "default", "moby"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerMeta {
    pub image: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_name: Option<String>,
}

impl ContainerMeta {
    pub fn is_empty(&self) -> bool {
        self.image.is_none()
            && self.pod_name.is_none()
            && self.pod_namespace.is_none()
            && self.container_name.is_none()
    }
}

#[derive(Deserialize)]
struct OciSpec {
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Clone)]
struct CacheEntry {
    meta: Option<ContainerMeta>,
    fetched_at: Instant,
}

pub struct CriEnricher {
    state_dir: Option<PathBuf>,
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl CriEnricher {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        if let Some(d) = &state_dir {
            tracing::info!(path = %d.display(), "CRI enrichment enabled");
        } else {
            tracing::info!("CRI enrichment disabled (SOFTGUARD_CRI_STATE_DIR unset)");
        }
        Self {
            state_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Look up pod / image / container_name for a container id. Returns
    /// `None` if enrichment is disabled, the container isn't found, or
    /// the on-disk config doesn't carry CRI annotations.
    pub fn lookup(&self, container_id: &str) -> Option<ContainerMeta> {
        let dir = self.state_dir.as_deref()?;
        // Cache hit (positive or negative)?
        {
            let cache = self.cache.lock().unwrap();
            if let Some(entry) = cache.get(container_id) {
                if entry.fetched_at.elapsed() < CACHE_TTL {
                    return entry.meta.clone();
                }
            }
        }
        let result = read_container_meta(dir, container_id);
        let mut cache = self.cache.lock().unwrap();
        cache.insert(
            container_id.to_string(),
            CacheEntry {
                meta: result.clone(),
                fetched_at: Instant::now(),
            },
        );
        // Bound the cache so a long-running agent doesn't grow it unboundedly
        // as containers come and go on a busy node.
        if cache.len() > 4096 {
            let now = Instant::now();
            cache.retain(|_, e| now.duration_since(e.fetched_at) < CACHE_TTL);
        }
        result
    }
}

fn read_container_meta(state_dir: &Path, container_id: &str) -> Option<ContainerMeta> {
    for ns in CRI_NAMESPACES {
        let path = state_dir.join(ns).join(container_id).join("config.json");
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<OciSpec>(&bytes) {
                Ok(spec) => return Some(meta_from_annotations(&spec.annotations)),
                Err(err) => {
                    debug!(?path, ?err, "OCI spec parse failed; falling back");
                    continue;
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                debug!(?path, ?err, "CRI spec read failed");
                continue;
            }
        }
    }
    None
}

fn meta_from_annotations(ann: &HashMap<String, String>) -> ContainerMeta {
    // The CRI plugin uses two slightly different annotation keys depending
    // on version. Check both.
    let pod_name = ann
        .get("io.kubernetes.pod.name")
        .or_else(|| ann.get("io.kubernetes.cri.sandbox-name"))
        .cloned();
    let pod_namespace = ann
        .get("io.kubernetes.pod.namespace")
        .or_else(|| ann.get("io.kubernetes.cri.sandbox-namespace"))
        .cloned();
    let image = ann
        .get("io.kubernetes.cri.image-name")
        .or_else(|| ann.get("io.kubernetes.cri.image-ref"))
        .cloned();
    let container_name = ann
        .get("io.kubernetes.container.name")
        .or_else(|| ann.get("io.kubernetes.cri.container-name"))
        .cloned();
    ContainerMeta {
        image,
        pod_name,
        pod_namespace,
        container_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn write_spec(dir: &Path, ns: &str, id: &str, annotations: &[(&str, &str)]) {
        let target = dir.join(ns).join(id);
        fs::create_dir_all(&target).unwrap();
        let mut map = HashMap::new();
        for (k, v) in annotations {
            map.insert((*k).to_string(), (*v).to_string());
        }
        let spec = serde_json::json!({ "annotations": map });
        fs::write(target.join("config.json"), spec.to_string()).unwrap();
    }

    #[test]
    fn reads_k8s_annotations() {
        let tmp = TempDir::new().unwrap();
        write_spec(
            tmp.path(),
            "k8s.io",
            "abc123",
            &[
                ("io.kubernetes.pod.name", "nginx-7f"),
                ("io.kubernetes.pod.namespace", "prod"),
                ("io.kubernetes.cri.image-name", "nginx:1.27"),
                ("io.kubernetes.container.name", "nginx"),
            ],
        );
        let e = CriEnricher::new(Some(tmp.path().to_path_buf()));
        let meta = e.lookup("abc123").unwrap();
        assert_eq!(meta.pod_name.as_deref(), Some("nginx-7f"));
        assert_eq!(meta.pod_namespace.as_deref(), Some("prod"));
        assert_eq!(meta.image.as_deref(), Some("nginx:1.27"));
        assert_eq!(meta.container_name.as_deref(), Some("nginx"));
    }

    #[test]
    fn falls_back_through_namespaces() {
        let tmp = TempDir::new().unwrap();
        // No k8s.io match — should fall through to default.
        write_spec(
            tmp.path(),
            "default",
            "deadbeef",
            &[("io.kubernetes.cri.sandbox-name", "fallback-pod")],
        );
        let e = CriEnricher::new(Some(tmp.path().to_path_buf()));
        let meta = e.lookup("deadbeef").unwrap();
        assert_eq!(meta.pod_name.as_deref(), Some("fallback-pod"));
    }

    #[test]
    fn returns_none_when_disabled() {
        let e = CriEnricher::new(None);
        assert!(e.lookup("any").is_none());
    }

    #[test]
    fn returns_none_for_unknown_container() {
        let tmp = TempDir::new().unwrap();
        let e = CriEnricher::new(Some(tmp.path().to_path_buf()));
        assert!(e.lookup("not-there").is_none());
    }

    #[test]
    fn negative_caches_misses() {
        let tmp = TempDir::new().unwrap();
        let e = CriEnricher::new(Some(tmp.path().to_path_buf()));
        assert!(e.lookup("ghost").is_none());
        // Write spec after first miss — without TTL, the second lookup
        // should still return None (negative cache hit).
        write_spec(
            tmp.path(),
            "k8s.io",
            "ghost",
            &[("io.kubernetes.pod.name", "ghost-pod")],
        );
        assert!(e.lookup("ghost").is_none());
    }
}
