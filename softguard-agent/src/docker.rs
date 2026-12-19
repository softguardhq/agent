//! Docker Engine metadata over the local socket.
//!
//! Hosts that run plain Docker (no Kubernetes, no CRI state directory) only
//! expose container names, images and Compose labels through the Engine
//! API. The agent asks it once per container and caches the answer.
//!
//! No HTTP client dependency: one HTTP/1.1 request per connection with
//! `Connection: close`, over the unix socket. The daemon answers chunked
//! (even to HTTP/1.0), so the parser handles chunked and Content-Length
//! bodies, and stops at the end of the body rather than waiting for EOF in
//! case a proxy in front of the socket keeps the connection open.
//!
//! Mounting the socket gives the agent full control of Docker. The agent
//! already runs privileged with the host pid namespace, so it adds no
//! power, but operators can leave it out: everything still works, events
//! just carry the bare container id.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use tracing::{debug, info};

const CACHE_TTL: Duration = Duration::from_secs(300);
const IO_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerMeta {
    pub name: Option<String>,
    /// As the container was started, e.g. `ghcr.io/org/app:latest`.
    pub image_ref: Option<String>,
    /// Local image id, `sha256:…`.
    pub image_id: Option<String>,
    /// Registry digest, `ghcr.io/org/app@sha256:…`, when the image was pulled.
    pub image_digest: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
}

pub struct DockerClient {
    socket: Option<PathBuf>,
    cache: HashMap<String, (Option<DockerMeta>, Instant)>,
}

impl DockerClient {
    pub fn new(socket: Option<PathBuf>) -> Self {
        let socket = socket.filter(|p| p.exists());
        match &socket {
            Some(p) => info!(path = %p.display(), "Docker enrichment enabled"),
            None => info!("Docker enrichment disabled (no socket)"),
        }
        Self {
            socket,
            cache: HashMap::new(),
        }
    }

    pub fn lookup(&mut self, container_id: &str) -> Option<DockerMeta> {
        let sock = self.socket.clone()?;
        if let Some((meta, at)) = self.cache.get(container_id) {
            if at.elapsed() < CACHE_TTL {
                return meta.clone();
            }
        }
        let meta = fetch(&sock, container_id);
        if self.cache.len() > 4096 {
            self.cache.retain(|_, (_, at)| at.elapsed() < CACHE_TTL);
        }
        self.cache
            .insert(container_id.to_string(), (meta.clone(), Instant::now()));
        meta
    }
}

fn fetch(sock: &Path, container_id: &str) -> Option<DockerMeta> {
    if !container_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let container = match get_json(sock, &format!("/containers/{container_id}/json")) {
        Ok(v) => v,
        Err(err) => {
            debug!(%container_id, %err, "Docker container lookup failed");
            return None;
        }
    };
    let mut meta = meta_from_container(&container);
    if let Some(image_id) = meta.image_id.clone() {
        if let Ok(image) = get_json(sock, &format!("/images/{image_id}/json")) {
            meta.image_digest = first_repo_digest(&image);
        }
    }
    Some(meta)
}

pub fn meta_from_container(v: &Value) -> DockerMeta {
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_string);
    let label = |k: &str| {
        v.pointer("/Config/Labels")
            .and_then(|l| l.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    DockerMeta {
        name: s("/Name").map(|n| n.trim_start_matches('/').to_string()),
        image_ref: s("/Config/Image"),
        image_id: s("/Image"),
        image_digest: None,
        compose_project: label("com.docker.compose.project"),
        compose_service: label("com.docker.compose.service"),
        pod_name: label("io.kubernetes.pod.name"),
        pod_namespace: label("io.kubernetes.pod.namespace"),
    }
}

pub fn first_repo_digest(image: &Value) -> Option<String> {
    image
        .get("RepoDigests")?
        .as_array()?
        .iter()
        .find_map(Value::as_str)
        .map(str::to_string)
}

#[cfg(unix)]
fn get_json(sock: &Path, path: &str) -> anyhow::Result<Value> {
    let mut stream = std::os::unix::net::UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 4 * 1024 * 1024 {
                    anyhow::bail!("response too large");
                }
                if let Ok(Some(v)) = try_parse(&raw) {
                    return Ok(v);
                }
            }
            Err(e) if raw.is_empty() => return Err(e.into()),
            Err(_) => break,
        }
    }
    parse_response(&raw)
}

#[cfg(not(unix))]
fn get_json(_sock: &Path, _path: &str) -> anyhow::Result<Value> {
    anyhow::bail!("unix sockets unavailable")
}

/// Parse a complete response, erroring if it is incomplete.
pub fn parse_response(raw: &[u8]) -> anyhow::Result<Value> {
    try_parse(raw)?.ok_or_else(|| anyhow::anyhow!("incomplete response"))
}

/// `Ok(None)` while more bytes are needed.
fn try_parse(raw: &[u8]) -> anyhow::Result<Option<Value>> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        if raw.len() > 64 * 1024 {
            anyhow::bail!("no header terminator");
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&raw[..split])?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("bad status line"))?;
    anyhow::ensure!(status == 200, "status {status}");
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_ascii_lowercase())
        })
    };
    let body = &raw[split + 4..];
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return Ok(dechunk(body)?
            .map(|b| serde_json::from_slice(&b))
            .transpose()?);
    }
    if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body.len() < len {
            return Ok(None);
        }
        return Ok(Some(serde_json::from_slice(&body[..len])?));
    }
    // Neither: the body runs to EOF. Only complete once it parses.
    Ok(serde_json::from_slice(body).ok())
}

/// Decode a chunked body. `Ok(None)` until the terminating 0-size chunk.
fn dechunk(mut body: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = body.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&body[..eol])?;
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| anyhow::anyhow!("bad chunk size"))?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok(Some(out));
        }
        if body.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_container_and_compose_labels() {
        let v = json!({
            "Name": "/softguard-app-1",
            "Image": "sha256:4be1aa",
            "Config": {
                "Image": "ghcr.io/softguardhq/softguard-app:2e7f0c44",
                "Labels": {
                    "com.docker.compose.project": "softguard",
                    "com.docker.compose.service": "app"
                }
            }
        });
        let m = meta_from_container(&v);
        assert_eq!(m.name.as_deref(), Some("softguard-app-1"));
        assert_eq!(
            m.image_ref.as_deref(),
            Some("ghcr.io/softguardhq/softguard-app:2e7f0c44")
        );
        assert_eq!(m.image_id.as_deref(), Some("sha256:4be1aa"));
        assert_eq!(m.compose_project.as_deref(), Some("softguard"));
        assert_eq!(m.compose_service.as_deref(), Some("app"));
        assert_eq!(m.pod_name, None);
    }

    #[test]
    fn reads_repo_digest() {
        let img = json!({"RepoDigests": ["ghcr.io/x/app@sha256:07c2"]});
        assert_eq!(
            first_repo_digest(&img).as_deref(),
            Some("ghcr.io/x/app@sha256:07c2")
        );
        assert_eq!(first_repo_digest(&json!({"RepoDigests": []})), None);
        assert_eq!(first_repo_digest(&json!({})), None);
    }

    #[test]
    fn parses_http_responses() {
        let ok = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(ok).unwrap(), json!({"a": 1}));
        let sized = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(sized).unwrap(), json!({"a": 1}));
        // What dockerd actually sends: chunked, even to HTTP/1.0.
        let chunked = b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked).unwrap(), json!({"a": 1}));
        let partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n";
        assert!(try_parse(partial).unwrap().is_none());
        let missing = b"HTTP/1.0 404 Not Found\r\n\r\n{\"message\":\"No such container\"}";
        assert!(parse_response(missing).is_err());
        assert!(parse_response(b"garbage").is_err());
    }

    #[test]
    fn refuses_non_hex_ids() {
        assert_eq!(fetch(Path::new("/nonexistent"), "../../etc"), None);
    }
}
