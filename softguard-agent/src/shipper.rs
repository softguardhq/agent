//! Batching HTTPS shipper for outbound events.
//!
//! Design:
//!   - `enqueue()` hands an event to an async channel.
//!   - A background task drains up to `batch_max_events` or `batch_max_ms`
//!     (whichever first), POSTs the batch to the ingest service.
//!   - On failure we log + retry the same batch with exponential backoff,
//!     capped. Events that repeatedly fail are dropped so a broken ingest
//!     can't OOM the agent. A future commit can swap this for a bounded
//!     disk-spill buffer.
//!   - The HTTPS client lives behind an `ArcSwap` so the cert-auto-renewal
//!     task can hot-swap the identity without bouncing the agent.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use reqwest::{Certificate, Client, Identity};
use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::enroll::Identity as AgentIdentity;
use crate::ocsf::{IngestBatch, IngestEvent};

const CHANNEL_BUFFER: usize = 4096;

#[derive(Clone)]
pub struct Shipper {
    tx: mpsc::Sender<IngestEvent>,
    client: Arc<ArcSwap<Client>>,
}

impl Shipper {
    pub fn new(config: &Config, identity: Option<&AgentIdentity>) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<IngestEvent>(CHANNEL_BUFFER);

        let initial = build_client(config, identity)?;
        let client = Arc::new(ArcSwap::from_pointee(initial));

        let bearer_fallback = identity.is_none();
        let config_owned = config.clone();
        let client_for_loop = client.clone();
        tokio::spawn(drain_loop(
            config_owned,
            client_for_loop,
            rx,
            bearer_fallback,
        ));

        Ok(Self { tx, client })
    }

    pub async fn enqueue(&self, event: IngestEvent) {
        if self.tx.send(event).await.is_err() {
            warn!("shipper queue closed — event dropped");
        }
    }

    /// Rebuild the HTTPS client with a fresh agent identity and swap it
    /// in atomically. In-flight requests continue using the old client
    /// (it's reference-counted internally); the next `flush()` picks up
    /// the new one.
    pub fn reload_identity(&self, config: &Config, identity: &AgentIdentity) -> Result<()> {
        let new_client = build_client(config, Some(identity))?;
        self.client.store(Arc::new(new_client));
        info!("shipper HTTPS client reloaded with renewed identity");
        Ok(())
    }
}

/// Shared with `shield_sync`, which needs its own mTLS-identity client
/// for polling `/shields` rather than routing through the event-batching
/// `Shipper`.
pub(crate) fn build_client(config: &Config, identity: Option<&AgentIdentity>) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(10))
        .use_rustls_tls()
        .user_agent(concat!("softguard-agent/", env!("CARGO_PKG_VERSION")));
    if config.ingest_insecure {
        warn!("SOFTGUARD_INGEST_INSECURE=true — skipping TLS verification on /ingest");
        builder = builder.danger_accept_invalid_certs(true);
    }

    // mTLS client identity + ingest server CA pin. If the agent hasn't
    // enrolled yet (dev), fall back to bearer + insecure.
    if let Some(id) = identity {
        let mut combined = id.cert_pem.clone();
        combined.push('\n');
        combined.push_str(&id.key_pem);
        let client_id = Identity::from_pem(combined.as_bytes())
            .context("loading client cert+key as reqwest Identity")?;
        let ca = Certificate::from_pem(id.ingest_server_ca_pem.as_bytes())
            .context("loading ingest server CA")?;
        builder = builder
            .identity(client_id)
            .add_root_certificate(ca)
            .tls_built_in_root_certs(false);
    } else {
        warn!("no agent identity available — shipper will run without mTLS");
    }

    builder.build().context("building HTTPS client")
}

async fn drain_loop(
    config: Config,
    client: Arc<ArcSwap<Client>>,
    mut rx: mpsc::Receiver<IngestEvent>,
    bearer_fallback: bool,
) {
    let mut buf: Vec<IngestEvent> = Vec::with_capacity(config.batch_max_events);
    let mut deadline = Instant::now() + Duration::from_millis(config.batch_max_ms);

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(ev) => {
                        buf.push(ev);
                        if buf.len() >= config.batch_max_events {
                            flush(&config, &client, &mut buf, bearer_fallback).await;
                            deadline = Instant::now() + Duration::from_millis(config.batch_max_ms);
                        }
                    }
                    None => {
                        if !buf.is_empty() {
                            flush(&config, &client, &mut buf, bearer_fallback).await;
                        }
                        info!("shipper channel closed, exiting");
                        return;
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                if !buf.is_empty() {
                    flush(&config, &client, &mut buf, bearer_fallback).await;
                }
                deadline = Instant::now() + Duration::from_millis(config.batch_max_ms);
            }
        }
    }
}

async fn flush(
    config: &Config,
    client: &Arc<ArcSwap<Client>>,
    buf: &mut Vec<IngestEvent>,
    bearer_fallback: bool,
) {
    if buf.is_empty() {
        return;
    }
    let events = std::mem::take(buf);
    let batch = IngestBatch {
        agent_name: config.agent_name.clone(),
        agent_hostname: Some(config.agent_name.clone()),
        agent_version: Some(env!("CARGO_PKG_VERSION").into()),
        kernel_version: kernel_version(),
        sensor: crate::sensor::snapshot(),
        events,
    };

    let mut delay = Duration::from_millis(250);
    const MAX_ATTEMPTS: u32 = 4;

    for attempt in 1..=MAX_ATTEMPTS {
        // Re-load each attempt so a renewal in the middle of a retry loop
        // takes effect on the next attempt.
        let active = client.load_full();
        let mut req = active
            .post(&config.ingest_url)
            .header("Content-Type", "application/json")
            .json(&batch);
        // The ingest derives tenant from the mTLS cert. We only fall back
        // to bearer + X-Tenant-Id when the agent never enrolled — this is
        // a transient dev-bootstrap path.
        if bearer_fallback {
            req = req
                .bearer_auth(&config.ingest_bearer_token)
                .header("X-Tenant-Id", &config.tenant_id);
        }
        let res = req.send().await;

        match res {
            Ok(resp) if resp.status().is_success() => {
                debug!(events = batch.events.len(), "batch shipped");
                return;
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                warn!(%status, body=%body, attempt, "ingest returned error");
            }
            Err(err) => warn!(error=?err, attempt, "ingest request failed"),
        }

        if attempt < MAX_ATTEMPTS {
            tokio::time::sleep(delay).await;
            delay *= 2;
        }
    }

    warn!(
        events = batch.events.len(),
        "dropping batch after retries exhausted"
    );
    let _ = json!({}); // keep serde_json in scope
}

fn kernel_version() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
}
