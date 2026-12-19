//! eBPF program loading + ring-buffer consumption.
//!
//! Loads the compiled BPF object, attaches the four v1 programs, wires a
//! `RingBuf` to an `AsyncFd`, and forwards decoded events to the shipper.
//!
//! Attach failures short-circuit the agent: if we can't load `execve`
//! we've got nothing useful to observe. Individual program failures for
//! the secondary hooks (connect / openat / setuid) are logged but do not
//! stop the agent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use aya::{
    maps::{HashMap as AyaHashMap, RingBuf},
    programs::{FEntry, KProbe, TracePoint},
    Btf, Ebpf,
};
use chrono::Utc;
use serde_json::json;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use softguard_agent_common::{
    ConnectEvent, ExecveEvent, OpenatEvent, SetuidEvent, KIND_CONNECT, KIND_EXECVE, KIND_OPENAT,
    KIND_SETUID,
};

use crate::config::Config;
use crate::enrichment;
use crate::ocsf::{
    cstring_from_bytes, ContainerCtx, FileCtx, IngestEvent, NetworkCtx, ProcessCtx, UserCtx,
    CLASS_AUTHENTICATION, CLASS_FILE_ACTIVITY, CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY,
};
use crate::shipper::Shipper;

pub async fn spawn(
    config: &Config,
    shipper: Shipper,
    cri: std::sync::Arc<crate::cri::CriEnricher>,
) -> Result<JoinHandle<()>> {
    let mut ebpf = Ebpf::load_file(&config.ebpf_object_path).with_context(|| {
        format!(
            "loading eBPF object from {}",
            config.ebpf_object_path.display()
        )
    })?;

    // We don't declare an aya-log map in the eBPF crate (the userspace
    // `tracing` logs are plenty for v1), so the EbpfLogger init was just
    // adding noise. Re-introduce when we want in-kernel println-style
    // debugging during BPF iteration.

    // Populate the SENSITIVE_PATHS BPF map *before* attaching openat so the
    // kernel-side filter has a non-empty allowlist from the first syscall.
    if let Err(err) = populate_sensitive_paths(&mut ebpf) {
        warn!(error = ?err, "populating SENSITIVE_PATHS failed — openat will drop everything");
    }

    // Required: execve.
    attach_tracepoint(
        &mut ebpf,
        "sys_enter_execve",
        "syscalls",
        "sys_enter_execve",
    )
    .context("attaching sys_enter_execve")?;

    // Optional hooks. Log and continue on failure — a broken secondary
    // hook shouldn't take down a live agent.
    if let Err(err) = attach_tracepoint(
        &mut ebpf,
        "sys_enter_openat",
        "syscalls",
        "sys_enter_openat",
    ) {
        warn!(error = ?err, "attach sys_enter_openat failed");
    }
    if let Err(err) = attach_kprobe(&mut ebpf, "tcp_v4_connect", "tcp_v4_connect") {
        warn!(error = ?err, "attach tcp_v4_connect failed");
    }
    if let Err(err) = attach_kprobe(&mut ebpf, "tcp_v6_connect", "tcp_v6_connect") {
        warn!(error = ?err, "attach tcp_v6_connect failed");
    }

    // setuid: try fentry first (cheaper), fall back to kprobe (broader
    // compat). On kernel 6+ x86_64 the BTF type name is `__x64_sys_setuid`,
    // so the bare `sys_setuid_fentry` attach often fails — kprobe with the
    // arch-prefixed symbol is the reliable path.
    let btf = crate::btf::load_with_fallback();
    if let Err(fentry_err) = attach_fentry(&mut ebpf, "sys_setuid_fentry", btf.as_ref()) {
        let kprobe_symbols = ["__x64_sys_setuid", "__sys_setuid", "sys_setuid"];
        let mut kp_attached = false;
        for sym in kprobe_symbols {
            match attach_kprobe(&mut ebpf, "sys_setuid_kprobe", sym) {
                Ok(()) => {
                    info!(symbol = sym, "attached sys_setuid via kprobe");
                    kp_attached = true;
                    break;
                }
                Err(err) => warn!(symbol = sym, error = ?err, "kprobe attach attempt failed"),
            }
        }
        if !kp_attached {
            warn!(error = ?fentry_err, "attach sys_setuid failed (no kprobe fallback worked either)");
        }
    }

    // Wire the ring buffer and spawn the consumer.
    let ring: RingBuf<_> = ebpf
        .take_map("EVENTS")
        .context("EVENTS map not present in BPF object")?
        .try_into()?;
    let async_fd = AsyncFd::new(ring).context("registering RingBuf with tokio")?;

    let agent_name = config.agent_name.clone();
    let handle = tokio::spawn(async move {
        consume_loop(async_fd, agent_name, shipper, cri).await;
    });

    // The Ebpf instance owns every program and attachment link. Dropping it
    // here would unload everything before we read a single event. Leak it —
    // the kernel-side programs are meant to live for the process lifetime
    // and the userspace OS reclaims the memory at exit.
    let _: &'static mut aya::Ebpf = Box::leak(Box::new(ebpf));

    info!("BPF programs loaded and ring buffer streaming");
    Ok(handle)
}

fn attach_tracepoint(ebpf: &mut Ebpf, program: &str, category: &str, name: &str) -> Result<()> {
    let tp: &mut TracePoint = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} not found"))?
        .try_into()?;
    tp.load()?;
    tp.attach(category, name)?;
    Ok(())
}

fn attach_fentry(ebpf: &mut Ebpf, program: &str, btf: Option<&Btf>) -> Result<()> {
    let fe: &mut FEntry = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} not found"))?
        .try_into()?;
    let btf = btf.context("BTF not available — cannot attach fentry hooks")?;
    fe.load(program, btf)?;
    fe.attach()?;
    Ok(())
}

fn attach_kprobe(ebpf: &mut Ebpf, program: &str, symbol: &str) -> Result<()> {
    let kp: &mut KProbe = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} not found"))?
        .try_into()?;
    kp.load()?;
    kp.attach(symbol, 0)?;
    Ok(())
}

/// Paths that trigger an openat event. Populated into the kernel-side
/// `SENSITIVE_PATHS` map before we attach the tracepoint so no
/// interesting syscalls slip through during startup.
///
/// v1 uses exact matching on the first 64 bytes (NUL-padded). Prefix
/// matching (e.g. `/etc/cron.*/*`) lands in v1.5 via an LPM_TRIE map.
const SENSITIVE_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/cron.allow",
    "/etc/cron.deny",
    "/etc/ld.so.preload",
    "/etc/hosts",
    "/root/.ssh/authorized_keys",
    "/root/.ssh/id_rsa",
    "/root/.ssh/id_ed25519",
    "/root/.bash_history",
    "/proc/self/exe",
    "/proc/self/maps",
    "/proc/kallsyms",
];

fn populate_sensitive_paths(ebpf: &mut Ebpf) -> Result<()> {
    let map = ebpf
        .map_mut("SENSITIVE_PATHS")
        .context("SENSITIVE_PATHS map not present in BPF object")?;
    let mut map: AyaHashMap<_, [u8; 64], u8> = AyaHashMap::try_from(map)?;

    let mut count = 0usize;
    for path in SENSITIVE_PATHS {
        let bytes = path.as_bytes();
        if bytes.len() > 63 {
            warn!(%path, "skipping — exceeds 63-byte key limit");
            continue;
        }
        let mut key = [0u8; 64];
        key[..bytes.len()].copy_from_slice(bytes);
        if let Err(err) = map.insert(&key, &1u8, 0) {
            warn!(%path, error=?err, "inserting into SENSITIVE_PATHS failed");
        } else {
            count += 1;
        }
    }
    info!(
        loaded = count,
        total = SENSITIVE_PATHS.len(),
        "populated SENSITIVE_PATHS"
    );
    Ok(())
}

async fn consume_loop(
    mut async_fd: AsyncFd<RingBuf<aya::maps::MapData>>,
    agent_name: String,
    shipper: Shipper,
    cri: std::sync::Arc<crate::cri::CriEnricher>,
) {
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(g) => g,
            Err(err) => {
                error!(error = ?err, "ring buffer poll failed");
                return;
            }
        };

        let ring = guard.get_inner_mut();
        while let Some(entry) = ring.next() {
            match decode(&entry, &agent_name, &cri) {
                Ok(ev) => shipper.enqueue(ev).await,
                Err(err) => warn!(error = ?err, bytes = entry.len(), "event decode failed"),
            }
        }
        guard.clear_ready();
    }
}

/// Compose a `ContainerCtx` from the cgroup-derived container id plus any
/// pod / image / container-name metadata the CRI enricher could turn up.
/// Returns `None` only when no container id is present at all — even a CRI
/// miss surfaces the bare id so alerts still group by container.
fn build_container_ctx(
    container_id: Option<String>,
    cri: &crate::cri::CriEnricher,
) -> Option<ContainerCtx> {
    let id = container_id?;
    let meta = cri.lookup(&id).unwrap_or_default();
    Some(ContainerCtx {
        id: Some(id),
        name: meta.container_name,
        image: meta.image,
        pod_name: meta.pod_name,
        pod_namespace: meta.pod_namespace,
    })
}

/// Reconstruct argv from an ExecveEvent's fixed-slot capture. Returns
/// None if the kernel reported zero args (e.g. the read failed or the
/// host kernel doesn't pass argv on the tracepoint).
fn assemble_argv(ev: &ExecveEvent) -> Option<Vec<String>> {
    if ev.args_count == 0 {
        return None;
    }
    let n = (ev.args_count as usize).min(ev.args_slots.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let slot = &ev.args_slots[i];
        let end = slot.iter().position(|&b| b == 0).unwrap_or(slot.len());
        if end == 0 {
            continue;
        }
        out.push(String::from_utf8_lossy(&slot[..end]).into_owned());
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn decode(bytes: &[u8], _agent_name: &str, cri: &crate::cri::CriEnricher) -> Result<IngestEvent> {
    if bytes.len() < 4 {
        anyhow::bail!("event smaller than kind discriminator");
    }
    let kind = u32::from_ne_bytes(bytes[..4].try_into()?);

    let now = Utc::now();
    match kind {
        KIND_EXECVE => {
            let ev = read_event::<ExecveEvent>(bytes)?;
            let pid = ev.header.pid as i32;
            let enrich = enrichment::enrich(ev.header.pid);
            Ok(IngestEvent {
                time: now,
                event_type: "process",
                ocsf_class_uid: CLASS_PROCESS_ACTIVITY,
                ocsf_activity_id: Some(1),
                action: Some("execve".into()),
                process: Some(ProcessCtx {
                    pid: Some(pid),
                    parent_pid: enrich.parent_pid,
                    name: cstring_from_bytes(&ev.header.comm),
                    binary: cstring_from_bytes(&ev.filename).or(enrich.exe),
                    // Prefer the kernel-captured argv (fixed-slot, commit R)
                    // because it reflects what was actually exec'd. Fall
                    // back to /proc/<pid>/cmdline when the BPF capture
                    // truncated past slot 15 — userspace sees the full
                    // line via /proc.
                    args: assemble_argv(&ev)
                        .map(|v| json!(v))
                        .or_else(|| enrich.cmdline.map(|v| json!(v))),
                    cwd: enrich.cwd,
                }),
                user: Some(UserCtx {
                    uid: Some(ev.header.uid as i32),
                    gid: Some(ev.header.gid as i32),
                    name: None,
                }),
                container: build_container_ctx(enrich.container_id, cri),
                network: None,
                file: None,
                privilege_change: None,
                metadata: None,
            })
        }
        KIND_CONNECT => {
            let ev = read_event::<ConnectEvent>(bytes)?;
            let pid = ev.header.pid as i32;
            let enrich = enrichment::enrich(ev.header.pid);
            Ok(IngestEvent {
                time: now,
                event_type: "network",
                ocsf_class_uid: CLASS_NETWORK_ACTIVITY,
                ocsf_activity_id: Some(6),
                action: Some("connect".into()),
                process: Some(ProcessCtx {
                    pid: Some(pid),
                    parent_pid: enrich.parent_pid,
                    name: cstring_from_bytes(&ev.header.comm),
                    binary: enrich.exe,
                    args: None,
                    cwd: None,
                }),
                user: Some(UserCtx {
                    uid: Some(ev.header.uid as i32),
                    gid: Some(ev.header.gid as i32),
                    name: None,
                }),
                container: build_container_ctx(enrich.container_id, cri),
                network: Some(NetworkCtx {
                    destination_ip: ip_from_family(ev.family, &ev.daddr),
                    destination_port: Some(u16::from_be(ev.dport) as i32),
                    source_ip: ip_from_family(ev.family, &ev.saddr),
                    source_port: Some(u16::from_be(ev.sport) as i32),
                    protocol: Some(match ev.protocol {
                        6 => "tcp".into(),
                        17 => "udp".into(),
                        o => format!("proto-{o}"),
                    }),
                }),
                file: None,
                privilege_change: None,
                metadata: None,
            })
        }
        KIND_OPENAT => {
            let ev = read_event::<OpenatEvent>(bytes)?;
            let pid = ev.header.pid as i32;
            let enrich = enrichment::enrich(ev.header.pid);
            Ok(IngestEvent {
                time: now,
                event_type: "file",
                ocsf_class_uid: CLASS_FILE_ACTIVITY,
                ocsf_activity_id: Some(3),
                action: Some("openat".into()),
                process: Some(ProcessCtx {
                    pid: Some(pid),
                    parent_pid: enrich.parent_pid,
                    name: cstring_from_bytes(&ev.header.comm),
                    binary: enrich.exe,
                    args: None,
                    cwd: None,
                }),
                user: Some(UserCtx {
                    uid: Some(ev.header.uid as i32),
                    gid: Some(ev.header.gid as i32),
                    name: None,
                }),
                container: build_container_ctx(enrich.container_id, cri),
                network: None,
                file: Some(FileCtx {
                    path: cstring_from_bytes(&ev.path),
                    flags: Some(format_openat_flags(ev.flags)),
                }),
                privilege_change: None,
                metadata: None,
            })
        }
        KIND_SETUID => {
            let ev = read_event::<SetuidEvent>(bytes)?;
            let pid = ev.header.pid as i32;
            let enrich = enrichment::enrich(ev.header.pid);
            Ok(IngestEvent {
                time: now,
                event_type: "privilege",
                ocsf_class_uid: CLASS_AUTHENTICATION,
                ocsf_activity_id: Some(1),
                action: Some("setuid".into()),
                process: Some(ProcessCtx {
                    pid: Some(pid),
                    parent_pid: enrich.parent_pid,
                    name: cstring_from_bytes(&ev.header.comm),
                    binary: enrich.exe,
                    args: None,
                    cwd: None,
                }),
                user: Some(UserCtx {
                    uid: Some(ev.header.uid as i32),
                    gid: Some(ev.header.gid as i32),
                    name: None,
                }),
                container: build_container_ctx(enrich.container_id, cri),
                network: None,
                file: None,
                privilege_change: Some(json!({
                    "from_uid": ev.old_uid,
                    "to_uid":   ev.new_uid,
                })),
                metadata: None,
            })
        }
        other => anyhow::bail!("unknown event kind {other}"),
    }
}

fn read_event<T: Copy>(bytes: &[u8]) -> Result<T> {
    anyhow::ensure!(
        bytes.len() >= std::mem::size_of::<T>(),
        "event too small: got {} need {}",
        bytes.len(),
        std::mem::size_of::<T>()
    );
    // SAFETY: kernel and userspace share the #[repr(C)] struct. Sizes match.
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const T) })
}

fn ip_from_family(family: u16, raw: &[u8; 16]) -> Option<String> {
    match family {
        2 => {
            // AF_INET — first 4 bytes
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            if ip.is_unspecified() {
                None
            } else {
                Some(IpAddr::V4(ip).to_string())
            }
        }
        10 => {
            // AF_INET6
            let mut seg = [0u16; 8];
            for (i, chunk) in raw.chunks_exact(2).enumerate() {
                seg[i] = u16::from_be_bytes([chunk[0], chunk[1]]);
            }
            let ip = Ipv6Addr::new(
                seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
            );
            if ip.is_unspecified() {
                None
            } else {
                Some(IpAddr::V6(ip).to_string())
            }
        }
        _ => None,
    }
}

fn format_openat_flags(flags: i32) -> String {
    // Mirror the semantic the detection engine cares about — read vs write
    // vs create — without trying to be comprehensive.
    let mut parts = Vec::new();
    if flags & 0x1 != 0 {
        parts.push("O_WRONLY");
    }
    if flags & 0x2 != 0 {
        parts.push("O_RDWR");
    }
    if flags & 0x40 != 0 {
        parts.push("O_CREAT");
    }
    if flags & 0x400 != 0 {
        parts.push("O_APPEND");
    }
    if parts.is_empty() {
        "O_RDONLY".into()
    } else {
        parts.join("|")
    }
}
