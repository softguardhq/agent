//! Bootstrap-or-load the agent's mTLS identity.
//!
//! On first boot the agent generates an ECDSA keypair, builds a CSR,
//! posts it to the ingest `/enroll` endpoint with a one-shot enrollment
//! token, and writes the returned cert/CA + the freshly-generated key
//! into `state_dir`. On subsequent boots the files on disk are loaded as-is.
//!
//! The transport switch to actually USE these certs for mTLS happens in a
//! later commit; for now the goal is purely to materialise them so the
//! ingest side has something to validate against.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::Config;

const CERT_FILE: &str = "cert.pem";
const KEY_FILE: &str = "key.pem";
const CA_FILE: &str = "ca.pem";
const INGEST_CA_FILE: &str = "ingest-ca.pem";

#[derive(Debug, Clone)]
pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    /// CA root for the ingest's own server cert. Pinned by the shipper
    /// when connecting back over mTLS.
    pub ingest_server_ca_pem: String,
}

#[derive(Serialize)]
struct EnrollRequest<'a> {
    token: &'a str,
    csr_pem: String,
    agent_name: &'a str,
    hostname: Option<&'a str>,
    kernel_version: Option<String>,
    agent_version: &'a str,
}

#[derive(Deserialize)]
struct EnrollResponse {
    success: bool,
    cert_pem: String,
    ca_pem: String,
    #[serde(default)]
    ingest_server_ca_pem: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Look on disk first; only enroll if no cert exists.
pub async fn bootstrap_or_load(config: &Config) -> Result<Identity> {
    if let Some(id) = try_load(&config.state_dir)? {
        info!(state_dir = ?config.state_dir, "loaded existing agent identity from disk");
        return Ok(id);
    }

    let Some(token) = config.enrollment_token.as_deref() else {
        bail!(
            "no agent identity at {} and SOFTGUARD_ENROLLMENT_TOKEN not set — \
             mint a token in the UI and re-launch",
            config.state_dir.display()
        );
    };

    info!("no identity on disk — enrolling with the ingest service");
    let identity = enroll(config, token).await?;
    persist(&config.state_dir, &identity)?;
    info!(state_dir = ?config.state_dir, "enrollment complete, identity persisted");
    Ok(identity)
}

fn try_load(state_dir: &Path) -> Result<Option<Identity>> {
    let cert = state_dir.join(CERT_FILE);
    let key = state_dir.join(KEY_FILE);
    let ca = state_dir.join(CA_FILE);
    let ingest_ca = state_dir.join(INGEST_CA_FILE);
    if !cert.exists() || !key.exists() || !ca.exists() {
        return Ok(None);
    }
    // ingest_ca.pem became required in commit 10e. If missing, force a
    // fresh enrollment so the agent picks up the ingest server CA.
    if !ingest_ca.exists() {
        return Ok(None);
    }
    Ok(Some(Identity {
        cert_pem: std::fs::read_to_string(&cert).context("reading cert.pem")?,
        key_pem: std::fs::read_to_string(&key).context("reading key.pem")?,
        ca_pem: std::fs::read_to_string(&ca).context("reading ca.pem")?,
        ingest_server_ca_pem: std::fs::read_to_string(&ingest_ca)
            .context("reading ingest-ca.pem")?,
    }))
}

async fn enroll(config: &Config, token: &str) -> Result<Identity> {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generating ECDSA keypair")?;
    let key_pem = kp.serialize_pem();

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &config.agent_name);
    params.distinguished_name = dn;
    let csr_pem = params
        .serialize_request(&kp)
        .context("building CSR")?
        .pem()
        .context("CSR → PEM")?;

    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string());
    let body = EnrollRequest {
        token,
        csr_pem,
        agent_name: &config.agent_name,
        hostname: Some(&config.agent_name),
        kernel_version: kernel,
        agent_version: env!("CARGO_PKG_VERSION"),
    };

    let mut client_builder = reqwest::Client::builder();
    if config.ingest_insecure {
        warn!("SOFTGUARD_INGEST_INSECURE is set — skipping TLS verification on /enroll");
        client_builder = client_builder.danger_accept_invalid_certs(true);
    }
    let client = client_builder
        .build()
        .context("building reqwest client for /enroll")?;

    let url = config.enroll_url();
    info!(%url, "posting CSR to /enroll");
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .context("POST /enroll failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("/enroll returned {status}: {body}");
    }

    let parsed: EnrollResponse = resp.json().await.context("decoding /enroll response")?;
    if !parsed.success {
        return Err(anyhow!(parsed.error.unwrap_or_else(|| "unknown".into())));
    }

    let ingest_server_ca_pem = parsed
        .ingest_server_ca_pem
        .ok_or_else(|| anyhow!("/enroll response missing ingest_server_ca_pem"))?;
    Ok(Identity {
        cert_pem: parsed.cert_pem,
        key_pem,
        ca_pem: parsed.ca_pem,
        ingest_server_ca_pem,
    })
}

pub(crate) fn persist(state_dir: &Path, identity: &Identity) -> Result<()> {
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("creating {}", state_dir.display()))?;
    write_secure(&state_dir.join(CERT_FILE), &identity.cert_pem, 0o644)?;
    write_secure(&state_dir.join(KEY_FILE), &identity.key_pem, 0o600)?;
    write_secure(&state_dir.join(CA_FILE), &identity.ca_pem, 0o644)?;
    write_secure(
        &state_dir.join(INGEST_CA_FILE),
        &identity.ingest_server_ca_pem,
        0o644,
    )?;
    Ok(())
}

fn write_secure(path: &PathBuf, contents: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(contents.as_bytes())
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
