//! Shield-sync mode — shields/README.md.
//!
//! Polls the ingest's `/shields` endpoint for this tenant's userspace
//! (JVM/PHP) shields, re-verifies each one's ECDSA signature against the
//! tenant CA cert this agent already holds from enrollment (defense in
//! depth — never trust the transport alone for something that's about to
//! change a production app's behavior), and writes the verified set to a
//! local file a language-specific shim (the JVM agent today) reads.
//!
//! Deliberately not Linux/eBPF-gated: this mode needs no kernel access at
//! all, so it works on any host this binary runs on — including a JVM/PHP
//! host that may not have eBPF available (a managed container platform,
//! for instance).
//!
//! Fails open by design: any error here (network, parse, verify) is
//! logged and the file on disk is left untouched rather than cleared — a
//! shim that can't refresh its shield list keeps enforcing what it
//! already validated, it doesn't go blind.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use uuid::Uuid;
use x509_parser::prelude::FromDer;

use crate::config::Config;
use crate::enroll::Identity as AgentIdentity;
use crate::shipper::build_client;

const SHIELDS_FILE: &str = "shields.json";
/// NDJSON, one `{"rule_id": "...", "fired_at": "..."}` line per firing —
/// a userspace shim (the JVM one today) appends to this file; it has no
/// mTLS/network identity of its own, so relaying to the ingest's
/// /shield-events is shield-sync's job, same way shields.json is its job
/// in the other direction. See shields/README.md.
const SHIELD_FIRED_FILE: &str = "shield-fired.jsonl";

#[derive(Debug, Deserialize, Clone)]
struct RawShield {
    id: Uuid,
    tenant_id: Uuid,
    rule_key: String,
    name: String,
    source_cve: Option<String>,
    severity: String,
    signature: Option<String>,
    signed_by_ca_fingerprint: Option<String>,
    target: serde_json::Value,
    enforce_mode: String,
}

/// What actually lands in `shields.json` for the shim to read — only
/// shields that passed signature verification. No crypto material in
/// here; the shim trusts this file because shield-sync already did the
/// verification, not because it re-checks anything itself.
#[derive(Debug, Serialize, Clone)]
pub struct VerifiedShield {
    pub id: Uuid,
    pub rule_key: String,
    pub name: String,
    pub source_cve: Option<String>,
    pub severity: String,
    pub target: serde_json::Value,
    pub enforce_mode: String,
}

/// Mirrors `canonicalShieldPayload()` in
/// `lib/runtime-security/ai-shield/ca-signer.ts` field-for-field and in
/// the same order — serde_json serializes struct fields in declaration
/// order, matching JS `JSON.stringify`'s insertion-order behavior for
/// this literal object. If this drifts from the TS side, every
/// signature verification here starts failing closed (shields just stop
/// appearing in shields.json) rather than silently accepting something
/// unsigned, so a format drift is loud, not a security hole.
#[derive(Serialize)]
struct CanonicalPayload<'a> {
    tenant_id: Uuid,
    rule_key: &'a str,
    severity: &'a str,
    expression: Option<&'a str>,
    source_cve: Option<&'a str>,
}

pub struct ShieldSyncHandle {
    stop_tx: tokio::sync::oneshot::Sender<()>,
}

impl ShieldSyncHandle {
    pub fn stop(self) {
        let _ = self.stop_tx.send(());
    }
}

pub fn spawn(config: Config, identity: AgentIdentity) -> ShieldSyncHandle {
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let interval_secs: u64 = std::env::var("SOFTGUARD_SHIELD_SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(60);

        let client = match build_client(&config, Some(&identity)) {
            Ok(c) => c,
            Err(err) => {
                warn!(error = ?err, "shield-sync: failed to build HTTPS client — mode disabled for this run");
                return;
            }
        };
        let out_path = config.state_dir.join(SHIELDS_FILE);
        let fired_path = config.state_dir.join(SHIELD_FIRED_FILE);

        info!(interval_secs, path = %out_path.display(), "shield-sync: starting");
        loop {
            match tick(&client, &config, &identity, &out_path).await {
                Ok(n) => debug!(verified = n, "shield-sync: tick ok"),
                Err(err) => {
                    warn!(error = ?err, "shield-sync: tick failed — leaving last-known-good shields.json in place")
                }
            }
            match relay_fired_events(&client, &config, &fired_path).await {
                Ok(0) => {}
                Ok(n) => debug!(relayed = n, "shield-sync: relayed fired events"),
                Err(err) => {
                    warn!(error = ?err, "shield-sync: relaying fired events failed — leaving shield-fired.jsonl in place to retry next tick")
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                _ = &mut stop_rx => { info!("shield-sync: stopping"); return; }
            }
        }
    });
    ShieldSyncHandle { stop_tx }
}

async fn tick(
    client: &reqwest::Client,
    config: &Config,
    identity: &AgentIdentity,
    out_path: &Path,
) -> Result<usize> {
    let url = config.shields_url();
    let resp = client.get(&url).send().await.context("GET /shields")?;
    if !resp.status().is_success() {
        anyhow::bail!("GET /shields returned {}", resp.status());
    }
    let raw: Vec<RawShield> = resp.json().await.context("parsing /shields response")?;

    let our_fingerprint = cert_fingerprint_hex(&identity.ca_pem)?;

    let verified: Vec<VerifiedShield> = raw
        .into_iter()
        .filter_map(|s| match verify_one(&s, &identity.ca_pem, &our_fingerprint) {
            Ok(()) => Some(VerifiedShield {
                id: s.id,
                rule_key: s.rule_key,
                name: s.name,
                source_cve: s.source_cve,
                severity: s.severity,
                target: s.target,
                enforce_mode: s.enforce_mode,
            }),
            Err(err) => {
                warn!(rule_key = %s.rule_key, error = %err, "shield-sync: signature verification failed — dropping this shield");
                None
            }
        })
        .collect();

    let count = verified.len();
    write_atomic(out_path, &verified)?;
    Ok(count)
}

#[derive(Debug, Deserialize, Serialize)]
struct FiredLine {
    rule_id: Uuid,
    fired_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize)]
struct ShieldFiredBatch<'a> {
    agent_name: &'a str,
    events: &'a [FiredLine],
}

/// Reads whatever a userspace shim has appended to `shield-fired.jsonl`,
/// relays it to `/shield-events`, and only clears the file on a
/// confirmed-successful POST — a failed relay leaves the file alone so
/// the events aren't lost, just delayed to the next tick. Not perfectly
/// race-free against a shim appending mid-read (PoC scope, documented in
/// shields/jvm/README.md) — acceptable because a torn trailing line
/// just fails to parse and is skipped, it doesn't corrupt earlier lines.
async fn relay_fired_events(
    client: &reqwest::Client,
    config: &Config,
    path: &Path,
) -> Result<usize> {
    if !path.exists() {
        return Ok(0);
    }
    let content = std::fs::read_to_string(path).context("reading shield-fired.jsonl")?;
    if content.trim().is_empty() {
        return Ok(0);
    }

    let events: Vec<FiredLine> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| match serde_json::from_str::<FiredLine>(line) {
            Ok(ev) => Some(ev),
            Err(err) => {
                warn!(error = ?err, line, "shield-sync: skipping unparseable shield-fired line");
                None
            }
        })
        .collect();
    if events.is_empty() {
        // Nothing parseable — clear it anyway so a permanently-malformed
        // file doesn't grow forever.
        std::fs::write(path, "").ok();
        return Ok(0);
    }

    let url = config.shield_events_url();
    let resp = client
        .post(&url)
        .json(&ShieldFiredBatch {
            agent_name: &config.agent_name,
            events: &events,
        })
        .send()
        .await
        .context("POST /shield-events")?;
    if !resp.status().is_success() {
        anyhow::bail!("POST /shield-events returned {}", resp.status());
    }

    // Only clear on confirmed delivery.
    std::fs::write(path, "").context("truncating shield-fired.jsonl after relay")?;
    Ok(events.len())
}

fn verify_one(s: &RawShield, ca_pem: &str, our_fingerprint: &str) -> Result<()> {
    let signature = s.signature.as_deref().context("missing signature")?;
    let claimed_fingerprint = s
        .signed_by_ca_fingerprint
        .as_deref()
        .context("missing signed_by_ca_fingerprint")?;

    // Cheap check before any crypto: does this shield even claim to be
    // signed by *our* tenant CA? A mismatch here should never happen
    // (the ingest query is already tenant-scoped) but costs nothing to
    // verify explicitly rather than assume.
    if !constant_time_eq(claimed_fingerprint.as_bytes(), our_fingerprint.as_bytes()) {
        anyhow::bail!("signed_by_ca_fingerprint does not match this agent's own tenant CA");
    }

    let payload = CanonicalPayload {
        tenant_id: s.tenant_id,
        rule_key: &s.rule_key,
        severity: &s.severity,
        expression: None,
        source_cve: s.source_cve.as_deref(),
    };
    let payload_json = serde_json::to_string(&payload).context("serializing canonical payload")?;

    let pem = pem::parse(ca_pem.as_bytes()).context("parsing CA pem")?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(pem.contents())
        .map_err(|e| anyhow::anyhow!("parsing CA x509: {e}"))?;
    let pubkey_bytes = cert.public_key().subject_public_key.as_ref();

    let sig_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, signature)
        .context("base64-decoding signature")?;

    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pubkey_bytes);
    key.verify(payload_json.as_bytes(), &sig_bytes)
        .map_err(|_| anyhow::anyhow!("ECDSA signature verification failed"))
}

/// Matches the TS side's fingerprint derivation: SHA-256 of the
/// DER-encoded cert, lowercase hex (see migration 036's comment on
/// `runtime_ca.cert_fingerprint`).
fn cert_fingerprint_hex(cert_pem: &str) -> Result<String> {
    let pem = pem::parse(cert_pem.as_bytes()).context("parsing CA pem for fingerprint")?;
    let hash = digest(&SHA256, pem.contents());
    Ok(hash
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_atomic(path: &Path, shields: &[VerifiedShield]) -> Result<()> {
    let tmp: PathBuf = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(shields).context("serializing shields.json")?;
    std::fs::write(&tmp, json).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// Self-signed CA cert + matching PKCS8 key, generated the same way
    /// `enroll.rs` generates the agent key (ECDSA P-256) — this is a
    /// cross-language compatibility test, not just a Rust-internal one:
    /// `canonical_payload`'s field order/shape must match what
    /// `lib/runtime-security/ai-shield/ca-signer.ts`'s
    /// `canonicalShieldPayload()` actually signs in production, or every
    /// real shield would fail verification here while passing in CI by
    /// accident (e.g. if both sides independently drifted the same way).
    fn make_test_ca() -> (String, EcdsaKeyPair, Vec<u8>) {
        let kp =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate CA key");
        let mut params = rcgen::CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "test-ca");
        params.distinguished_name = dn;
        let cert = params.self_signed(&kp).expect("self-sign CA cert");
        let cert_pem = cert.pem();

        let key_der = kp.serialize_der();
        let rng = SystemRandom::new();
        let signing_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der, &rng)
            .expect("load signing key from pkcs8 der");
        (cert_pem, signing_key, key_der)
    }

    fn sign(signing_key: &EcdsaKeyPair, payload: &str) -> String {
        use base64::Engine;
        let rng = SystemRandom::new();
        let sig = signing_key.sign(&rng, payload.as_bytes()).expect("sign");
        base64::engine::general_purpose::STANDARD.encode(sig.as_ref())
    }

    #[test]
    fn canonical_payload_matches_ts_field_order_and_shape() {
        let s = RawShield {
            id: Uuid::nil(),
            tenant_id: Uuid::parse_str("00000000-0000-0000-0000-0000000000c1").unwrap(),
            rule_key: "ai-shield-cve-2026-1-jvm-x".into(),
            name: "x".into(),
            source_cve: Some("CVE-2026-1".into()),
            severity: "high".into(),
            signature: None,
            signed_by_ca_fingerprint: None,
            target: serde_json::json!({}),
            enforce_mode: "log_only".into(),
        };
        let payload = CanonicalPayload {
            tenant_id: s.tenant_id,
            rule_key: &s.rule_key,
            severity: &s.severity,
            expression: None,
            source_cve: s.source_cve.as_deref(),
        };
        let json = serde_json::to_string(&payload).unwrap();
        // Exact byte-for-byte shape JS JSON.stringify produces for
        // {tenant_id, rule_key, severity, expression, source_cve} in
        // that order with expression: null — see ca-signer.ts.
        assert_eq!(
            json,
            r#"{"tenant_id":"00000000-0000-0000-0000-0000000000c1","rule_key":"ai-shield-cve-2026-1-jvm-x","severity":"high","expression":null,"source_cve":"CVE-2026-1"}"#
        );
    }

    #[test]
    fn verify_one_accepts_a_correctly_signed_shield_and_rejects_tampering_or_wrong_ca() {
        let (ca_pem, signing_key, _key_der) = make_test_ca();
        let our_fingerprint = cert_fingerprint_hex(&ca_pem).unwrap();

        let tenant_id = Uuid::parse_str("00000000-0000-0000-0000-0000000000c1").unwrap();
        let rule_key = "ai-shield-cve-2026-1-jvm-x".to_string();
        let severity = "high".to_string();
        let source_cve = Some("CVE-2026-1".to_string());

        let payload = CanonicalPayload {
            tenant_id,
            rule_key: &rule_key,
            severity: &severity,
            expression: None,
            source_cve: source_cve.as_deref(),
        };
        let payload_json = serde_json::to_string(&payload).unwrap();
        let signature = sign(&signing_key, &payload_json);

        let good = RawShield {
            id: Uuid::nil(),
            tenant_id,
            rule_key: rule_key.clone(),
            name: "x".into(),
            source_cve: source_cve.clone(),
            severity: severity.clone(),
            signature: Some(signature.clone()),
            signed_by_ca_fingerprint: Some(our_fingerprint.clone()),
            target: serde_json::json!({}),
            enforce_mode: "log_only".into(),
        };
        verify_one(&good, &ca_pem, &our_fingerprint).expect("correctly signed shield must verify");

        // Tamper: a different severity than what was actually signed.
        let mut tampered = good.clone();
        tampered.severity = "low".to_string();
        assert!(
            verify_one(&tampered, &ca_pem, &our_fingerprint).is_err(),
            "a tampered field must fail verification"
        );

        // Wrong CA: claims a fingerprint that isn't this CA's.
        let mut wrong_ca = good.clone();
        wrong_ca.signed_by_ca_fingerprint = Some("0".repeat(64));
        assert!(
            verify_one(&wrong_ca, &ca_pem, &our_fingerprint).is_err(),
            "a mismatched CA fingerprint must be rejected before any crypto runs"
        );

        // Missing signature entirely.
        let mut unsigned = good.clone();
        unsigned.signature = None;
        assert!(verify_one(&unsigned, &ca_pem, &our_fingerprint).is_err());
    }
}
