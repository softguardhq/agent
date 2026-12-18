//! Cert auto-renewal.
//!
//! Every hour we read the current cert's `not_after`. When the remaining
//! lifetime drops below `RENEW_THRESHOLD_DAYS` we:
//!   1. Generate a fresh ECDSA keypair + CSR.
//!   2. POST the CSR to `/renew` over mTLS (the *current* cert authenticates
//!      the request — the ingest uses it to derive tenant + agent_id).
//!   3. Persist the new cert/key/ca to `state_dir` and hot-swap the
//!      shipper's HTTPS client. No agent restart, no lost events.
//!
//! On failure we back off for `RENEW_RETRY_BACKOFF` and try again on the
//! next ticker. Because we kick in 30 days before expiry, even a long
//! ingest outage leaves plenty of attempts.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use reqwest::{Certificate, Client, Identity as ReqwestIdentity};
use serde::{Deserialize, Serialize};
use tokio::time::{interval, sleep};
use tracing::{error, info, warn};
use x509_parser::prelude::FromDer;

use crate::config::Config;
use crate::enroll::{persist as persist_identity, Identity};
use crate::shipper::Shipper;

const RENEW_THRESHOLD_DAYS: i64 = 30;
const RENEW_CHECK_INTERVAL: Duration = Duration::from_secs(3600);
const RENEW_RETRY_BACKOFF: Duration = Duration::from_secs(300);

#[derive(Serialize)]
struct RenewRequest {
    csr_pem: String,
}

#[derive(Deserialize)]
struct RenewResponse {
    success: bool,
    cert_pem: String,
    ca_pem: String,
    #[serde(default)]
    ingest_server_ca_pem: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Spawn the auto-renewal loop. `identity_slot` is shared with the rest
/// of the agent so the renewed cert becomes visible to anyone holding the
/// slot (currently just this loop; future tasks could read it too).
pub fn spawn(config: Config, identity_slot: Arc<ArcSwap<Identity>>, shipper: Shipper) {
    tokio::spawn(async move {
        let mut ticker = interval(RENEW_CHECK_INTERVAL);
        ticker.tick().await; // discard immediate fire
        loop {
            ticker.tick().await;

            let identity = identity_slot.load_full();
            let not_after = match cert_not_after(&identity.cert_pem) {
                Ok(t) => t,
                Err(err) => {
                    warn!(?err, "couldn't parse cert not_after; skipping check");
                    continue;
                }
            };
            let remaining = not_after.signed_duration_since(Utc::now());
            if remaining.num_days() >= RENEW_THRESHOLD_DAYS {
                tracing::debug!(
                    days_left = remaining.num_days(),
                    "cert lifetime above threshold — no action"
                );
                continue;
            }

            info!(
                days_left = remaining.num_days(),
                "cert lifetime under {RENEW_THRESHOLD_DAYS} days — renewing"
            );
            match renew_once(&config, &identity).await {
                Ok(new_id) => {
                    if let Err(err) = persist_identity(&config.state_dir, &new_id) {
                        error!(?err, "renewed identity persist failed — keeping old cert");
                        sleep(RENEW_RETRY_BACKOFF).await;
                        continue;
                    }
                    if let Err(err) = shipper.reload_identity(&config, &new_id) {
                        error!(?err, "shipper client reload failed — keeping old cert");
                        sleep(RENEW_RETRY_BACKOFF).await;
                        continue;
                    }
                    identity_slot.store(Arc::new(new_id));
                    info!("renewal complete");
                }
                Err(err) => {
                    warn!(?err, "renewal attempt failed");
                    sleep(RENEW_RETRY_BACKOFF).await;
                }
            }
        }
    });
}

async fn renew_once(config: &Config, current: &Identity) -> Result<Identity> {
    // Build the CSR.
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generating renewal keypair")?;
    let key_pem = kp.serialize_pem();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &config.agent_name);
    params.distinguished_name = dn;
    let csr_pem = params
        .serialize_request(&kp)
        .context("building renewal CSR")?
        .pem()
        .context("CSR → PEM")?;

    // mTLS-authenticated client using the *current* cert. The renewal
    // endpoint extracts tenant + agent from the peer cert, so we never
    // pass identity in the body.
    let mut combined = current.cert_pem.clone();
    combined.push('\n');
    combined.push_str(&current.key_pem);
    let reqwest_id = ReqwestIdentity::from_pem(combined.as_bytes())
        .context("current cert as reqwest Identity")?;
    let ca = Certificate::from_pem(current.ingest_server_ca_pem.as_bytes())
        .context("loading ingest server CA")?;
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(15))
        .use_rustls_tls()
        .user_agent(concat!("softguard-agent/", env!("CARGO_PKG_VERSION")))
        .identity(reqwest_id)
        .add_root_certificate(ca)
        .tls_built_in_root_certs(false);
    if config.ingest_insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let client = builder.build().context("building renewal client")?;

    let url = renew_url(config);
    let body = RenewRequest { csr_pem };
    info!(%url, "posting CSR to /renew");
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .context("POST /renew failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("/renew returned {status}: {body}");
    }
    let parsed: RenewResponse = resp.json().await.context("decoding /renew response")?;
    if !parsed.success {
        return Err(anyhow!(parsed.error.unwrap_or_else(|| "unknown".into())));
    }
    let ingest_server_ca_pem = parsed
        .ingest_server_ca_pem
        .unwrap_or_else(|| current.ingest_server_ca_pem.clone());
    Ok(Identity {
        cert_pem: parsed.cert_pem,
        key_pem,
        ca_pem: parsed.ca_pem,
        ingest_server_ca_pem,
    })
}

fn renew_url(config: &Config) -> String {
    if let Some(stripped) = config.ingest_url.strip_suffix("/ingest") {
        format!("{stripped}/renew")
    } else {
        let trimmed = config.ingest_url.trim_end_matches('/');
        format!("{trimmed}/renew")
    }
}

fn cert_not_after(cert_pem: &str) -> Result<DateTime<Utc>> {
    let der = pem::parse(cert_pem.as_bytes())
        .context("parsing cert PEM")?
        .into_contents();
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| anyhow!("parsing cert DER: {e}"))?;
    let ts = parsed.validity().not_after.timestamp();
    DateTime::<Utc>::from_timestamp(ts, 0).ok_or_else(|| anyhow!("not_after out of range"))
}
