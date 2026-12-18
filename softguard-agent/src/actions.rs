//! Soft response action loop.
//!
//! Every `ACTION_POLL_INTERVAL` we pull pending actions for this agent from
//! the ingest's `/actions/pending` endpoint (mTLS), execute each one, and
//! POST the outcome to `/actions/{id}/ack`.
//!
//! Supported action types:
//!   - `kill_process`        — userspace SIGTERM (Linux only; gated server-side
//!                             by `runtime_tenant_config.allow_soft_kill`).
//!   - `webhook`             — fan-out HTTP POST to a tenant-supplied URL.
//!   - `quarantine_container`— stub for now; reports "unsupported" so the
//!                             operator sees we got the action but couldn't
//!                             act on it.
//!
//! Failures never crash the loop — we report `failed` with a reason and
//! move on. The ingest will not re-issue the same action because it was
//! already transitioned to `dispatched` when we picked it up.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use reqwest::{Certificate, Client, Identity as ReqwestIdentity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::{interval, sleep};
use tracing::{error, info, warn};
use url::Host;
use uuid::Uuid;

use crate::config::Config;
use crate::enroll::Identity;

const ACTION_POLL_INTERVAL: Duration = Duration::from_secs(5);
const ACTION_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct PendingResponse {
    success: bool,
    #[serde(default)]
    actions: Vec<ActionEnvelope>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ActionEnvelope {
    id: Uuid,
    action_type: String,
    params: Value,
}

#[derive(Serialize)]
struct AckRequest<'a> {
    outcome: &'a str,
    reason: Option<String>,
}

/// Spawn the polling loop. Like the renewal task it shares the
/// identity_slot so a cert rotation gets picked up on the next tick.
pub fn spawn(config: Config, identity_slot: Arc<ArcSwap<Identity>>) {
    tokio::spawn(async move {
        let mut ticker = interval(ACTION_POLL_INTERVAL);
        ticker.tick().await; // discard immediate fire
        loop {
            ticker.tick().await;
            let identity = identity_slot.load_full();
            let client = match build_client(&config, &identity) {
                Ok(c) => c,
                Err(err) => {
                    warn!(?err, "couldn't build actions HTTPS client; backing off");
                    sleep(ACTION_BACKOFF).await;
                    continue;
                }
            };
            match poll_once(&config, &client).await {
                Ok(0) => {}
                Ok(n) => info!(count = n, "ran soft actions"),
                Err(err) => warn!(?err, "actions poll failed; will retry next tick"),
            }
        }
    });
}

async fn poll_once(config: &Config, client: &Client) -> Result<usize> {
    let url = pending_url(config);
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("/actions/pending returned {status}: {body}");
    }
    let parsed: PendingResponse = resp.json().await.context("decoding pending response")?;
    if !parsed.success {
        bail!(parsed.error.unwrap_or_else(|| "unknown".into()));
    }
    let count = parsed.actions.len();
    for action in parsed.actions {
        let id = action.id;
        let (outcome, reason) = match dispatch(&action).await {
            Ok(()) => ("acked", None),
            Err(err) => {
                warn!(action = %id, ?err, "action dispatch failed");
                ("failed", Some(err.to_string()))
            }
        };
        if let Err(err) = ack(config, client, id, outcome, reason).await {
            error!(action = %id, ?err, "failed to POST ack — action may show as dispatched");
        }
    }
    Ok(count)
}

async fn dispatch(action: &ActionEnvelope) -> Result<()> {
    match action.action_type.as_str() {
        "kill_process" => dispatch_kill(action),
        "webhook" => dispatch_webhook(action).await,
        "quarantine_container" => Err(anyhow!(
            "quarantine_container not yet implemented in agent v1"
        )),
        other => Err(anyhow!("unknown action_type '{other}'")),
    }
}

#[cfg(target_os = "linux")]
fn dispatch_kill(action: &ActionEnvelope) -> Result<()> {
    let pid = action
        .params
        .get("pid")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| anyhow!("kill_process requires params.pid (int)"))?;
    if pid <= 1 {
        bail!("refusing to signal pid {pid} (init or invalid)");
    }
    let sig = action
        .params
        .get("signal")
        .and_then(|v| v.as_str())
        .unwrap_or("TERM");
    let signum = match sig {
        "TERM" => libc::SIGTERM,
        "INT" => libc::SIGINT,
        "HUP" => libc::SIGHUP,
        // Hard-stop is technically a soft action when issued from userspace.
        // Operators can opt in by passing "KILL" explicitly.
        "KILL" => libc::SIGKILL,
        other => bail!("unsupported signal '{other}' — use TERM/INT/HUP/KILL"),
    };
    // SAFETY: kill(2) is async-signal-safe and we hold no Rust locks. A
    // failure just returns -1 and sets errno; we surface that as the error.
    let rc = unsafe { libc::kill(pid as libc::pid_t, signum) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!("kill({pid}, {sig}) failed: {err}");
    }
    info!(pid, signal = sig, "process signalled");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn dispatch_kill(_action: &ActionEnvelope) -> Result<()> {
    bail!("kill_process is Linux-only")
}

async fn dispatch_webhook(action: &ActionEnvelope) -> Result<()> {
    let url = action
        .params
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("webhook requires params.url"))?;
    validate_webhook_url(url)?;
    let body = action.params.get("body").cloned().unwrap_or(Value::Null);
    let mut req = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("softguard-agent/", env!("CARGO_PKG_VERSION")))
        .build()?
        .post(url)
        .json(&body);
    if let Some(headers) = action.params.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            if let Some(s) = v.as_str() {
                req = req.header(k, s);
            }
        }
    }
    let resp = req.send().await.context("webhook POST failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        bail!("webhook returned {status}");
    }
    Ok(())
}

/// Reject unsafe webhook destinations before we make any network call.
///
/// Checks (in order):
///  1. Scheme must be `https` — no plaintext, no other protocols.
///  2. Host must be present.
///  3. If the host is a literal IP, it must not be loopback, link-local
///     (which covers cloud IMDS at 169.254.x.x), or an RFC-1918 private
///     range. Hostnames that resolve to private IPs are not caught here
///     (DNS-rebinding protection would require connect-time peer-addr
///     inspection), but obvious cases like `localhost` are blocked.
///
/// The server already validates URLs at enqueue time
/// (`RuntimeActionsRepository.enqueue`). This is defense-in-depth for
/// the case where a row is inserted directly into `runtime_actions`.
fn validate_webhook_url(raw: &str) -> Result<()> {
    let parsed = url::Url::parse(raw).map_err(|e| anyhow!("invalid webhook URL: {e}"))?;

    if parsed.scheme() != "https" {
        bail!(
            "webhook URL must use https:// (got scheme '{}')",
            parsed.scheme()
        );
    }

    match parsed.host() {
        None => bail!("webhook URL has no host"),
        Some(Host::Domain(h)) => {
            let lower = h.to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") {
                bail!("webhook URL host '{h}' is a loopback alias — blocked");
            }
        }
        Some(Host::Ipv4(addr)) => {
            if addr.is_loopback() {
                bail!("webhook URL targets loopback {addr} — blocked");
            }
            if addr.is_link_local() {
                // 169.254.0.0/16 — cloud IMDS (AWS, GCP, Azure all use this)
                bail!("webhook URL targets link-local {addr} (cloud metadata?) — blocked");
            }
            if addr.is_private() {
                bail!("webhook URL targets private-network {addr} — blocked");
            }
        }
        Some(Host::Ipv6(addr)) => {
            if addr.is_loopback() {
                bail!("webhook URL targets loopback {addr} — blocked");
            }
            // fe80::/10 (link-local) — is_unicast_link_local is nightly,
            // so check the segment directly.
            if (addr.segments()[0] & 0xffc0) == 0xfe80 {
                bail!("webhook URL targets IPv6 link-local {addr} — blocked");
            }
        }
    }

    Ok(())
}

async fn ack(
    config: &Config,
    client: &Client,
    id: Uuid,
    outcome: &str,
    reason: Option<String>,
) -> Result<()> {
    let url = ack_url(config, id);
    let body = AckRequest { outcome, reason };
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .context("POST ack")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("/actions/ack returned {status}: {body}");
    }
    Ok(())
}

fn build_client(config: &Config, id: &Identity) -> Result<Client> {
    let mut combined = id.cert_pem.clone();
    combined.push('\n');
    combined.push_str(&id.key_pem);
    let reqwest_id = ReqwestIdentity::from_pem(combined.as_bytes())
        .context("current cert as reqwest Identity")?;
    let ca = Certificate::from_pem(id.ingest_server_ca_pem.as_bytes())
        .context("loading ingest server CA")?;
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(10))
        .use_rustls_tls()
        .user_agent(concat!("softguard-agent/", env!("CARGO_PKG_VERSION")))
        .identity(reqwest_id)
        .add_root_certificate(ca)
        .tls_built_in_root_certs(false);
    if config.ingest_insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().context("building actions client")
}

fn pending_url(config: &Config) -> String {
    base_url(config) + "/actions/pending"
}

fn ack_url(config: &Config, id: Uuid) -> String {
    format!("{}/actions/{id}/ack", base_url(config))
}

fn base_url(config: &Config) -> String {
    if let Some(stripped) = config.ingest_url.strip_suffix("/ingest") {
        stripped.to_string()
    } else {
        config.ingest_url.trim_end_matches('/').to_string()
    }
}
