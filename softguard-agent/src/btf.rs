//! BTF (BPF Type Format) loader with BTFHub fallback.
//!
//! The eBPF programs we attach via fentry need kernel BTF to relocate
//! function arguments. Mainline kernels ≥ 5.4 ship `/sys/kernel/btf/vmlinux`
//! directly, so we always try that first.
//!
//! Older / stripped kernels (notably RHEL 8, Amazon Linux 2 < 5.10, some
//! CentOS Stream builds, and a number of vendor BSPs) don't ship BTF. For
//! those we fall back to a pre-downloaded BTFHub blob laid out by
//! `(arch, distro, release, kernel)`:
//!
//!   /usr/lib/softguard-agent/btfhub/x86_64/ubuntu/22.04/5.15.0-79-generic.btf
//!
//! The image's Dockerfile pulls the relevant blobs at build time via
//! `scripts/fetch-btfhub.sh` — see that script for what's bundled in
//! the default `latest` tag. Operators can override the search root with
//! `SOFTGUARD_BTFHUB_DIR`.
//!
//! On a host where neither source produces BTF, we return None — the
//! caller logs a warning and skips fentry attachment. The execve
//! tracepoint, openat tracepoint, and connect kprobes don't need BTF
//! and still attach, so the agent stays alive (just without fentry-only
//! hooks).

use std::path::{Path, PathBuf};

use tracing::{debug, info, warn};

#[cfg(target_os = "linux")]
use aya::{Btf, Endianness};

/// Try every BTF source in order and return the first that works.
#[cfg(target_os = "linux")]
pub fn load_with_fallback() -> Option<Btf> {
    // 1. /sys/kernel/btf/vmlinux — fastest path, available on most kernels.
    match Btf::from_sys_fs() {
        Ok(btf) => {
            debug!("BTF loaded from /sys/kernel/btf/vmlinux");
            return Some(btf);
        }
        Err(err) => debug!(?err, "sys-fs BTF unavailable; trying BTFHub fallback"),
    }

    // 2. BTFHub-style on-disk blob.
    let Some(blob_path) = locate_btfhub_blob() else {
        warn!(
            "no /sys/kernel/btf/vmlinux and no matching BTFHub blob — fentry hooks will be skipped"
        );
        return None;
    };
    match Btf::parse_file(&blob_path, Endianness::default()) {
        Ok(btf) => {
            info!(path = %blob_path.display(), "BTF loaded from BTFHub fallback");
            Some(btf)
        }
        Err(err) => {
            warn!(path = %blob_path.display(), ?err, "BTFHub blob parse failed");
            None
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn load_with_fallback() -> Option<()> {
    None
}

/// Walk `<root>/<arch>/<distro>/<release>/<kernel>.btf` for the host's
/// kernel. Returns the first match. The pure-filesystem lookup keeps the
/// agent free of HTTP dependencies on a network-isolated host.
pub fn locate_btfhub_blob() -> Option<PathBuf> {
    let root: PathBuf = std::env::var_os("SOFTGUARD_BTFHUB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/softguard-agent/btfhub"));
    if !root.is_dir() {
        debug!(path = %root.display(), "BTFHub dir absent");
        return None;
    }
    let arch = detect_arch()?;
    let kernel = detect_kernel_release()?;
    let (distro, version) = detect_distro_release()?;
    let candidates = [
        root.join(&arch)
            .join(&distro)
            .join(&version)
            .join(format!("{kernel}.btf")),
        // Some BTFHub layouts drop the version dir and use distro/<kernel>.btf.
        root.join(&arch).join(&distro).join(format!("{kernel}.btf")),
    ];
    for path in candidates {
        if path.is_file() {
            return Some(path);
        }
    }
    debug!(arch, distro, version, kernel, "no BTFHub match");
    None
}

fn detect_arch() -> Option<String> {
    Some(
        match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "arm64",
            other => other,
        }
        .to_string(),
    )
}

fn detect_kernel_release() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    Some(raw.trim().to_string())
}

fn detect_distro_release() -> Option<(String, String)> {
    let raw = std::fs::read_to_string("/etc/os-release").ok()?;
    let mut id: Option<String> = None;
    let mut version: Option<String> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("ID=") {
            id = Some(strip_quotes(rest));
        } else if let Some(rest) = line.strip_prefix("VERSION_ID=") {
            version = Some(strip_quotes(rest));
        }
    }
    Some((id?, version?))
}

fn strip_quotes(s: &str) -> String {
    let trimmed = s.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

// Public for tests + scripts that want to print the lookup path.
pub fn expected_blob_path(
    root: &Path,
    arch: &str,
    distro: &str,
    version: &str,
    kernel: &str,
) -> PathBuf {
    root.join(arch)
        .join(distro)
        .join(version)
        .join(format!("{kernel}.btf"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_quotes_handles_double_and_single() {
        assert_eq!(strip_quotes("\"22.04\""), "22.04");
        assert_eq!(strip_quotes("'jammy'"), "jammy");
        assert_eq!(strip_quotes("plain"), "plain");
    }

    #[test]
    fn expected_path_is_arch_distro_version_kernel() {
        let p = expected_blob_path(
            Path::new("/root"),
            "x86_64",
            "ubuntu",
            "22.04",
            "5.15.0-79-generic",
        );
        assert_eq!(
            p.to_str().unwrap(),
            "/root/x86_64/ubuntu/22.04/5.15.0-79-generic.btf"
        );
    }
}
