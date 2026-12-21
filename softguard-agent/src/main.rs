//! softguard-agent — userspace.
//!
//! Loads the eBPF programs, drains events from the ring buffer, enriches
//! them with per-PID metadata, and ships batched OCSF-shaped JSON to the
//! Runtime Security ingestion service.

// On non-Linux hosts the BPF paths are cfg-gated out, leaving many types
// in `ocsf`/`shipper` unused from the compiler's POV. They're fine — they
// ship in the Linux build. Quiet the warnings so macOS `cargo check`
// comes back clean.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

mod actions;
mod btf;
mod config;
mod cri;
mod dns;
mod docker;
mod drift;
mod enroll;
mod lineage;
mod ocsf;
mod renew;
mod sensor;
mod shield_sync;
mod shipper;
mod workload;

#[cfg(target_os = "linux")]
mod identity;
#[cfg(target_os = "linux")]
mod loader;

use std::sync::Arc;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use tracing::{info, warn};

use crate::config::Config;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,softguard_agent=debug")
            }),
        )
        .init();

    let config = Config::from_env().context("loading config")?;
    info!(?config, "starting softguard-agent");

    // Bootstrap-or-load the agent's mTLS identity. Files land in
    // SOFTGUARD_STATE_DIR. Without identity the shipper drops back to a
    // bearer fallback (works only when the ingest has
    // INGEST_ALLOW_DEV_BEARER=true). Deliberately NOT behind the Linux
    // cfg gate below — shield-sync (and enrollment itself) need no
    // kernel access and should work on any host this binary runs on,
    // including a JVM/PHP host with no eBPF available at all.
    let identity = match enroll::bootstrap_or_load(&config).await {
        Ok(id) => {
            info!(
                cert_len = id.cert_pem.len(),
                ca_len = id.ca_pem.len(),
                ingest_ca_len = id.ingest_server_ca_pem.len(),
                "mTLS identity ready"
            );
            Some(id)
        }
        Err(err) => {
            warn!(error = ?err, "no mTLS identity — falling back to bearer (dev only)");
            None
        }
    };

    let shipper = shipper::Shipper::new(&config, identity.as_ref())?;

    // If we have an identity, spin up the auto-renewal loop and the
    // shield-sync mode. Renewal reads the current cert from
    // `identity_slot`, calls /renew when the remaining lifetime drops
    // below the threshold, and hot-swaps the shipper's HTTPS client with
    // the new cert. Shield-sync polls /shields on its own schedule
    // (SOFTGUARD_SHIELD_SYNC_INTERVAL_SECS) and writes verified
    // userspace shields to <state_dir>/shields.json for a JVM/PHP shim
    // to read — see shields/README.md.
    // Without identity there's nothing to sign /shields requests with or
    // verify shields against, so the mode simply doesn't start.
    let mut shield_sync_handle: Option<shield_sync::ShieldSyncHandle> = None;
    if let Some(id) = identity {
        #[cfg(target_os = "linux")]
        {
            let identity_slot = Arc::new(ArcSwap::from_pointee(id.clone()));
            renew::spawn(config.clone(), identity_slot.clone(), shipper.clone());
            // Soft-action poll loop. Shares the identity_slot so a cert
            // rotation mid-session is picked up on the next 5s tick.
            // Linux-only today: the soft-kill action it polls for
            // targets a local pid, which only makes sense alongside the
            // eBPF agent on the same host.
            actions::spawn(config.clone(), identity_slot);
        }
        shield_sync_handle = Some(shield_sync::spawn(config.clone(), id));
    }

    #[cfg(target_os = "linux")]
    {
        let cri_enricher =
            std::sync::Arc::new(crate::cri::CriEnricher::new(config.cri_state_dir.clone()));
        let _bpf_handle = loader::spawn(&config, shipper, cri_enricher).await?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = shipper;
        warn!("not on Linux — eBPF event collection disabled; shield-sync mode still runs if enrolled");
    }

    info!("agent running — press Ctrl-C to stop");
    tokio::signal::ctrl_c().await?;
    info!("shutting down");
    if let Some(h) = shield_sync_handle {
        h.stop();
    }
    Ok(())
}
