//! eBPF program loading + ring-buffer consumption.
//!
//! Loads the compiled BPF object, attaches the four v1 programs, wires a
//! `RingBuf` to an `AsyncFd`, and forwards decoded events to the shipper.
//!
//! Attach failures short-circuit the agent: if we can't load `execve`
//! we've got nothing useful to observe. Individual program failures for
//! the secondary hooks (connect / openat / setuid / lineage) are logged but
//! do not stop the agent.
//!
//! Lineage start-up order matters: tracepoint offsets go into `CONFIG` and
//! every running process goes into `PROCS` before `task_newtask` attaches,
//! so a child forked a moment later already finds its parent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use aya::{
    maps::{Array as AyaArray, HashMap as AyaHashMap, RingBuf},
    programs::{KProbe, TracePoint},
    Ebpf,
};
use chrono::Utc;
use serde_json::json;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use softguard_agent_common::{
    ConnectEvent, EventHeader, ExecveEvent, ExitEvent, OpenatEvent, SetuidEvent,
    CFG_NEWTASK_FLAGS_OFF, CFG_NEWTASK_PID_OFF, KIND_CONNECT, KIND_EXECVE, KIND_EXIT, KIND_OPENAT,
    KIND_SETUID,
};

use crate::config::Config;
use crate::identity::{Exec, Identity};
use crate::ocsf::{
    cstring_from_bytes, FileCtx, IngestEvent, NetworkCtx, UserCtx, CLASS_AUTHENTICATION,
    CLASS_FILE_ACTIVITY, CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY,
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

    if let Err(err) = attach_tracepoint(
        &mut ebpf,
        "sys_enter_setuid",
        "syscalls",
        "sys_enter_setuid",
    ) {
        warn!(error = ?err, "attach sys_enter_setuid failed");
    }

    // Lineage: offsets, then seed, then hooks.
    let mut identity = Identity::new(config, cri);
    match write_newtask_offsets(&mut ebpf) {
        Ok(()) => {
            match seed_procs(&mut ebpf, &mut identity) {
                Ok(n) => info!(processes = n, "seeded process table"),
                Err(err) => warn!(error = ?err, "seeding PROCS failed — lineage starts empty"),
            }
            if let Err(err) = attach_tracepoint(&mut ebpf, "task_newtask", "task", "task_newtask") {
                warn!(error = ?err, "attach task_newtask failed — no kernel lineage");
            }
        }
        Err(err) => warn!(error = ?err, "task_newtask format unreadable — no kernel lineage"),
    }
    if let Err(err) = attach_tracepoint(
        &mut ebpf,
        "sched_process_exit",
        "sched",
        "sched_process_exit",
    ) {
        warn!(error = ?err, "attach sched_process_exit failed");
    }

    // Wire the ring buffer and spawn the consumer.
    let ring: RingBuf<_> = ebpf
        .take_map("EVENTS")
        .context("EVENTS map not present in BPF object")?
        .try_into()?;
    let async_fd = AsyncFd::new(ring).context("registering RingBuf with tokio")?;

    let handle = tokio::spawn(async move {
        consume_loop(async_fd, shipper, identity).await;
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
    shipper: Shipper,
    mut identity: Identity,
) {
    // The agent's own activity (shipping batches to the ingest, resolving
    // its name, reading /proc) is not workload behaviour: reporting it
    // makes the agent trip outbound-connection and DNS rules on itself.
    let own = OwnProcess::detect();
    let mut skipped_own: u64 = 0;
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
            match decode(&entry, &mut identity) {
                Ok(ev) if own.matches(&ev) => {
                    skipped_own += 1;
                    if skipped_own == 1 {
                        info!(
                            pid = own.pid,
                            container = own.container_id.as_deref().unwrap_or("-"),
                            "not reporting the agent's own activity"
                        );
                    }
                }
                Ok(ev) => shipper.enqueue(ev).await,
                Err(err) => warn!(error = ?err, bytes = entry.len(), "event decode failed"),
            }
        }
        guard.clear_ready();
    }
}

/// How the agent recognises its own events.
///
/// The pid matches when the agent shares the kernel's root pid namespace
/// (--pid=host / hostPID on a normal host). When the "host" namespace is
/// itself nested (a container engine running inside a VM or another
/// container), the kernel reports pids the agent cannot see, so events from
/// the agent's own container are matched by container id as well. The agent
/// container runs nothing but the agent.
struct OwnProcess {
    pid: i32,
    container_id: Option<String>,
}

impl OwnProcess {
    fn detect() -> Self {
        let container_id = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|s| own_container_id(&s));
        Self {
            pid: std::process::id() as i32,
            container_id,
        }
    }

    fn matches(&self, ev: &IngestEvent) -> bool {
        if ev.process.as_ref().and_then(|p| p.pid) == Some(self.pid) {
            return true;
        }
        match (
            &self.container_id,
            ev.container.as_ref().and_then(|c| c.id.as_ref()),
        ) {
            (Some(own), Some(id)) => own == id,
            _ => false,
        }
    }
}

/// The container id in the agent's own `/proc/self/cgroup`, if it runs in
/// one. Every line is checked: cgroup v1 hosts list one line per hierarchy.
fn own_container_id(cgroup_file: &str) -> Option<String> {
    cgroup_file.lines().find_map(|line| {
        let path = line.splitn(3, ':').nth(2)?;
        match crate::workload::classify_cgroup(path) {
            crate::workload::CgroupKind::Container { id, .. } => Some(id),
            _ => None,
        }
    })
}

#[cfg(test)]
mod own_process_tests {
    use super::own_container_id;

    const ID: &str = "4c3122c0907a423506faabf20111d458cb8c7adf339aaaee56c6b564c7f37b4a";

    #[test]
    fn finds_docker_systemd_scope() {
        let f = format!("0::/system.slice/docker-{ID}.scope\n");
        assert_eq!(own_container_id(&f).as_deref(), Some(ID));
    }

    #[test]
    fn finds_cgroupfs_v1_line() {
        let f = format!("12:pids:/docker/{ID}\n0::/\n");
        assert_eq!(own_container_id(&f).as_deref(), Some(ID));
    }

    #[test]
    fn none_on_host() {
        assert_eq!(
            own_container_id("0::/system.slice/softguard-agent.service\n"),
            None
        );
        assert_eq!(own_container_id("0::/\n"), None);
    }
}

/// Offsets of `pid` and `clone_flags` in `task/task_newtask`, read from the
/// tracepoint's format file and handed to the kernel program.
fn write_newtask_offsets(ebpf: &mut Ebpf) -> Result<()> {
    let format = read_tracepoint_format("task", "task_newtask")?;
    let pid = field_offset(&format, "pid").context("no pid field")?;
    let flags = field_offset(&format, "clone_flags").context("no clone_flags field")?;
    let mut cfg: AyaArray<_, u32> = AyaArray::try_from(
        ebpf.map_mut("CONFIG")
            .context("CONFIG map not present in BPF object")?,
    )?;
    cfg.set(CFG_NEWTASK_PID_OFF, &pid, 0)?;
    cfg.set(CFG_NEWTASK_FLAGS_OFF, &flags, 0)?;
    info!(pid, clone_flags = flags, "task_newtask offsets");
    Ok(())
}

fn read_tracepoint_format(category: &str, name: &str) -> Result<String> {
    for root in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        if let Ok(s) = std::fs::read_to_string(format!("{root}/events/{category}/{name}/format")) {
            return Ok(s);
        }
    }
    anyhow::bail!("no format file for {category}/{name} under tracefs")
}

/// `field:<type> <name>;\toffset:<n>;` → n. Matches the name exactly, so
/// `pid` does not match `common_pid`.
pub fn field_offset(format: &str, field: &str) -> Option<u32> {
    format.lines().find_map(|line| {
        let decl = line.trim().strip_prefix("field:")?;
        let (decl, rest) = decl.split_once(';')?;
        let name = decl.split_whitespace().last()?.split('[').next()?;
        if name != field {
            return None;
        }
        rest.trim()
            .strip_prefix("offset:")?
            .split(';')
            .next()?
            .parse()
            .ok()
    })
}

/// Copy every running process into the kernel `PROCS` map.
fn seed_procs(ebpf: &mut Ebpf, identity: &mut Identity) -> Result<usize> {
    // aya's userspace HashMap also opens LRU hash maps.
    let mut procs: AyaHashMap<_, u32, [u8; 24]> = AyaHashMap::try_from(
        ebpf.map_mut("PROCS")
            .context("PROCS map not present in BPF object")?,
    )?;
    let seeded = identity.lineage.seed();
    let mut n = 0;
    for (tgid, ppid, start_ns, parent_start_ns) in seeded {
        // Byte layout of softguard_agent_common::ProcInfo (repr C):
        // start_ns u64, parent_start_ns u64, ppid u32, _pad u32.
        let mut v = [0u8; 24];
        v[..8].copy_from_slice(&start_ns.to_ne_bytes());
        v[8..16].copy_from_slice(&parent_start_ns.to_ne_bytes());
        v[16..20].copy_from_slice(&ppid.to_ne_bytes());
        if procs.insert(&tgid, &v, 0).is_ok() {
            n += 1;
        }
    }
    Ok(n)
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

fn user_of(h: &EventHeader) -> Option<UserCtx> {
    Some(UserCtx {
        uid: Some(h.uid as i32),
        gid: Some(h.gid as i32),
        name: None,
    })
}

/// An event with identity filled in and every type-specific part empty.
fn base_event(
    h: &EventHeader,
    identity: &mut Identity,
    exec: Option<Exec>,
    event_type: &'static str,
    class: i32,
    activity: i32,
    action: &str,
) -> IngestEvent {
    let id = identity.for_event(h, exec);
    IngestEvent {
        time: Utc::now(),
        event_type,
        ocsf_class_uid: class,
        ocsf_activity_id: Some(activity),
        action: Some(action.into()),
        process: Some(id.process),
        user: user_of(h),
        container: id.container,
        workload: Some(id.workload),
        network: None,
        file: None,
        privilege_change: None,
        metadata: None,
    }
}

fn decode(bytes: &[u8], identity: &mut Identity) -> Result<IngestEvent> {
    if bytes.len() < 4 {
        anyhow::bail!("event smaller than kind discriminator");
    }
    let kind = u32::from_ne_bytes(bytes[..4].try_into()?);

    match kind {
        KIND_EXECVE => {
            let ev = read_event::<ExecveEvent>(bytes)?;
            // Prefer the kernel-captured argv: it is what was actually
            // exec'd. The lineage table falls back to /proc/<pid>/cmdline.
            let exec = Exec {
                binary: cstring_from_bytes(&ev.filename),
                args: assemble_argv(&ev),
            };
            Ok(base_event(
                &ev.header,
                identity,
                Some(exec),
                "process",
                CLASS_PROCESS_ACTIVITY,
                1,
                "execve",
            ))
        }
        KIND_EXIT => {
            let ev = read_event::<ExitEvent>(bytes)?;
            let out = base_event(
                &ev.header,
                identity,
                None,
                "process",
                CLASS_PROCESS_ACTIVITY,
                2,
                "exit",
            );
            identity.on_exit(ev.header.tgid);
            Ok(out)
        }
        KIND_CONNECT => {
            let ev = read_event::<ConnectEvent>(bytes)?;
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "network",
                CLASS_NETWORK_ACTIVITY,
                6,
                "connect",
            );
            out.network = Some(NetworkCtx {
                destination_ip: ip_from_family(ev.family, &ev.daddr),
                destination_port: Some(u16::from_be(ev.dport) as i32),
                source_ip: ip_from_family(ev.family, &ev.saddr),
                source_port: Some(u16::from_be(ev.sport) as i32),
                protocol: Some(match ev.protocol {
                    6 => "tcp".into(),
                    17 => "udp".into(),
                    o => format!("proto-{o}"),
                }),
            });
            Ok(out)
        }
        KIND_OPENAT => {
            let ev = read_event::<OpenatEvent>(bytes)?;
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "file",
                CLASS_FILE_ACTIVITY,
                3,
                "openat",
            );
            out.file = Some(FileCtx {
                path: cstring_from_bytes(&ev.path),
                flags: Some(format_openat_flags(ev.flags)),
            });
            Ok(out)
        }
        KIND_SETUID => {
            let ev = read_event::<SetuidEvent>(bytes)?;
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "privilege",
                CLASS_AUTHENTICATION,
                1,
                "setuid",
            );
            out.privilege_change = Some(json!({
                "from_uid": ev.old_uid,
                "to_uid":   ev.new_uid,
            }));
            Ok(out)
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

#[cfg(test)]
mod tests {
    use super::field_offset;

    const FORK_72: &str = "name: sched_process_fork
ID: 312
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;
";

    const NEWTASK: &str = "format:
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;
\tfield:pid_t pid;\toffset:8;\tsize:4;\tsigned:1;
\tfield:char comm[16];\toffset:12;\tsize:16;\tsigned:0;
\tfield:unsigned long clone_flags;\toffset:32;\tsize:8;\tsigned:0;
";

    #[test]
    fn reads_offsets_from_format_files() {
        assert_eq!(field_offset(NEWTASK, "pid"), Some(8));
        assert_eq!(field_offset(NEWTASK, "clone_flags"), Some(32));
        assert_eq!(field_offset(NEWTASK, "comm"), Some(12));
        assert_eq!(field_offset(FORK_72, "child_pid"), Some(20));
        assert_eq!(field_offset(FORK_72, "parent_comm"), Some(8));
        assert_eq!(field_offset(NEWTASK, "missing"), None);
    }
}
