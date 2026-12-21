//! eBPF program loading + ring-buffer consumption.
//!
//! Loads the compiled BPF object, attaches the programs, wires a `RingBuf`
//! to an `AsyncFd`, and forwards decoded events to the shipper.
//!
//! Attach failures short-circuit the agent only for `execve`: without it
//! we've got nothing useful to observe. Every other hook is optional — a
//! syscall missing on this architecture (x86-only `rename`, `chmod`, ...)
//! or kernel is logged, reported in the batch's `sensor` block, and skipped.
//!
//! Lineage start-up order matters: tracepoint offsets go into `CONFIG` and
//! every running process goes into `PROCS` before `task_newtask` attaches,
//! so a child forked a moment later already finds its parent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use std::collections::BTreeMap;

use aya::{
    maps::{
        lpm_trie::{Key as TrieKey, LpmTrie},
        Array as AyaArray, HashMap as AyaHashMap, MapData, PerCpuArray, RingBuf,
    },
    programs::{KProbe, TracePoint},
    Ebpf,
};
use chrono::Utc;
use serde_json::json;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use softguard_agent_common::*;

use crate::config::Config;
use crate::identity::{Exec, Identity};
use crate::ocsf::{
    cstring_from_bytes, FileCtx, IngestEvent, NetworkCtx, UserCtx, CLASS_AUTHENTICATION,
    CLASS_DNS_ACTIVITY, CLASS_FILE_ACTIVITY, CLASS_KERNEL_ACTIVITY, CLASS_NETWORK_ACTIVITY,
    CLASS_PROCESS_ACTIVITY,
};
use crate::sensor;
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

    // Populate the SENSITIVE_PATHS trie *before* attaching the file hooks
    // so the kernel-side filter is complete from the first syscall.
    if let Err(err) = populate_sensitive_paths(&mut ebpf) {
        warn!(error = ?err, "populating SENSITIVE_PATHS failed — file hooks will drop everything");
    }

    // Required: execve (the exit half emits the event).
    for name in ["sys_exit_execve", "sys_enter_execve"] {
        attach_tracepoint(&mut ebpf, name, "syscalls", name)
            .with_context(|| format!("attaching {name}"))?;
        sensor::hook_attached(name);
    }

    // Optional hooks. Log and continue on failure — a broken secondary
    // hook shouldn't take down a live agent.
    for name in OPTIONAL_SYSCALL_TRACEPOINTS {
        match attach_tracepoint(&mut ebpf, name, "syscalls", name) {
            Ok(()) => sensor::hook_attached(name),
            Err(err) => {
                warn!(hook = name, error = %err, "optional hook not attached");
                sensor::hook_missing(name, &err.to_string());
            }
        }
    }
    for name in OPTIONAL_KPROBES {
        match attach_kprobe(&mut ebpf, name, name) {
            Ok(()) => sensor::hook_attached(name),
            Err(err) => {
                warn!(hook = name, error = %err, "optional hook not attached");
                sensor::hook_missing(name, &err.to_string());
            }
        }
    }

    // Lineage: offsets, then seed, then hooks.
    let mut identity = Identity::new(config, cri);
    match write_newtask_offsets(&mut ebpf) {
        Ok(()) => {
            match seed_procs(&mut ebpf, &mut identity) {
                Ok(n) => info!(processes = n, "seeded process table"),
                Err(err) => warn!(error = ?err, "seeding PROCS failed — lineage starts empty"),
            }
            match attach_tracepoint(&mut ebpf, "task_newtask", "task", "task_newtask") {
                Ok(()) => sensor::hook_attached("task_newtask"),
                Err(err) => {
                    warn!(error = ?err, "attach task_newtask failed — no kernel lineage");
                    sensor::hook_missing("task_newtask", &err.to_string());
                }
            }
        }
        Err(err) => warn!(error = ?err, "task_newtask format unreadable — no kernel lineage"),
    }
    match attach_tracepoint(
        &mut ebpf,
        "sched_process_exit",
        "sched",
        "sched_process_exit",
    ) {
        Ok(()) => sensor::hook_attached("sched_process_exit"),
        Err(err) => {
            warn!(error = ?err, "attach sched_process_exit failed");
            sensor::hook_missing("sched_process_exit", &err.to_string());
        }
    }

    // Kernel-side drop counters, summed across CPUs every 30 s.
    match ebpf
        .take_map("DROPS")
        .map(PerCpuArray::<MapData, u64>::try_from)
    {
        Some(Ok(drops)) => {
            tokio::spawn(drop_counter_loop(drops));
        }
        _ => warn!("DROPS map unavailable — dropped events will not be counted"),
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

/// Syscall tracepoints attached when present; the BPF program has the
/// same name as the tracepoint. Some do not exist on every architecture
/// (arm64 has no `rename`, `unlink`, `chmod`).
const OPTIONAL_SYSCALL_TRACEPOINTS: &[&str] = &[
    "sys_exit_execveat",
    "sys_enter_execveat",
    "sys_enter_openat",
    "sys_enter_unlink",
    "sys_enter_unlinkat",
    "sys_enter_rename",
    "sys_enter_renameat",
    "sys_enter_renameat2",
    "sys_enter_chmod",
    "sys_enter_fchmodat",
    "sys_enter_setuid",
    "sys_exit_setuid",
    "sys_enter_setreuid",
    "sys_exit_setreuid",
    "sys_enter_setresuid",
    "sys_exit_setresuid",
    "sys_enter_setfsuid",
    "sys_exit_setfsuid",
    "sys_enter_setgid",
    "sys_exit_setgid",
    "sys_enter_setregid",
    "sys_exit_setregid",
    "sys_enter_setresgid",
    "sys_exit_setresgid",
    "sys_enter_setfsgid",
    "sys_exit_setfsgid",
    "sys_enter_sendto",
    "sys_enter_sendmsg",
    "sys_enter_sendmmsg",
    "sys_enter_recvfrom",
    "sys_enter_recvmsg",
    "sys_exit_recvfrom",
    "sys_exit_recvmsg",
    "sys_enter_setns",
    "sys_enter_unshare",
    "sys_enter_mount",
    "sys_enter_ptrace",
    "sys_enter_bpf",
    "sys_enter_init_module",
    "sys_enter_finit_module",
    "sys_enter_delete_module",
    "sys_enter_memfd_create",
    "sys_enter_capset",
    "sys_enter_mmap",
    "sys_enter_mprotect",
];

const OPTIONAL_KPROBES: &[&str] = &[
    "tcp_v4_connect",
    "tcp_v6_connect",
    "udp_sendmsg",
    "udpv6_sendmsg",
];

/// How a watched path is matched and which opens are reported.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Watch {
    /// This exact path; every open.
    Exact,
    /// This exact path; opens for writing only.
    ExactWrites,
    /// Everything under this directory (trailing slash); every open.
    Under,
    /// Everything under this directory; opens for writing only.
    UnderWrites,
}

/// Paths the file hooks report. Credentials report every open (reading
/// them is the attack); persistence locations and files every process
/// reads (`/etc/passwd`) report writes only. Renames, unlinks and chmods
/// of any of them are always reported.
const SENSITIVE_PATHS: &[(&str, Watch)] = &[
    // Credentials and secrets.
    ("/etc/shadow", Watch::Exact),
    ("/etc/gshadow", Watch::Exact),
    ("/etc/sudoers", Watch::Exact),
    ("/etc/ssh/ssh_host_rsa_key", Watch::Exact),
    ("/etc/ssh/ssh_host_ed25519_key", Watch::Exact),
    ("/etc/ssh/ssh_host_ecdsa_key", Watch::Exact),
    ("/root/.ssh/", Watch::Under),
    ("/root/.aws/", Watch::Under),
    ("/root/.kube/", Watch::Under),
    ("/root/.docker/", Watch::Under),
    ("/root/.azure/", Watch::Under),
    ("/root/.config/gcloud/", Watch::Under),
    ("/root/.bash_history", Watch::Exact),
    ("/var/run/secrets/", Watch::Under),
    ("/run/secrets/", Watch::Under),
    ("/etc/kubernetes/pki/", Watch::Under),
    ("/proc/self/environ", Watch::Exact),
    ("/proc/kallsyms", Watch::Exact),
    ("/proc/kcore", Watch::Exact),
    ("/dev/mem", Watch::Exact),
    ("/dev/kmem", Watch::Exact),
    // Accounts and name resolution: read by nearly everything.
    ("/etc/passwd", Watch::ExactWrites),
    ("/etc/group", Watch::ExactWrites),
    ("/etc/hosts", Watch::ExactWrites),
    ("/etc/resolv.conf", Watch::ExactWrites),
    ("/etc/sudoers.d/", Watch::UnderWrites),
    ("/etc/pam.d/", Watch::UnderWrites),
    ("/etc/security/", Watch::UnderWrites),
    ("/etc/ssh/sshd_config", Watch::ExactWrites),
    ("/root/.ssh/authorized_keys", Watch::Exact),
    // Persistence.
    ("/etc/crontab", Watch::ExactWrites),
    ("/etc/cron.allow", Watch::ExactWrites),
    ("/etc/cron.deny", Watch::ExactWrites),
    ("/etc/cron.d/", Watch::UnderWrites),
    ("/etc/cron.hourly/", Watch::UnderWrites),
    ("/etc/cron.daily/", Watch::UnderWrites),
    ("/etc/cron.weekly/", Watch::UnderWrites),
    ("/etc/cron.monthly/", Watch::UnderWrites),
    ("/var/spool/cron/", Watch::UnderWrites),
    ("/etc/systemd/system/", Watch::UnderWrites),
    ("/lib/systemd/system/", Watch::UnderWrites),
    ("/usr/lib/systemd/system/", Watch::UnderWrites),
    ("/etc/init.d/", Watch::UnderWrites),
    ("/etc/rc.local", Watch::ExactWrites),
    ("/etc/profile", Watch::ExactWrites),
    ("/etc/profile.d/", Watch::UnderWrites),
    ("/etc/bash.bashrc", Watch::ExactWrites),
    ("/etc/environment", Watch::ExactWrites),
    ("/root/.bashrc", Watch::ExactWrites),
    ("/root/.profile", Watch::ExactWrites),
    ("/root/.bash_profile", Watch::ExactWrites),
    ("/etc/udev/rules.d/", Watch::UnderWrites),
    ("/etc/modules-load.d/", Watch::UnderWrites),
    ("/etc/ld.so.preload", Watch::ExactWrites),
    ("/etc/ld.so.conf", Watch::ExactWrites),
    ("/etc/ld.so.conf.d/", Watch::UnderWrites),
    // Container breakout surface: writing the runtime binary through
    // /proc/self/exe (CVE-2019-5736) and the host's kernel interfaces.
    ("/proc/self/exe", Watch::ExactWrites),
    ("/proc/sysrq-trigger", Watch::ExactWrites),
    ("/proc/sys/kernel/core_pattern", Watch::ExactWrites),
    ("/sys/kernel/uevent_helper", Watch::ExactWrites),
    ("/boot/", Watch::UnderWrites),
];

/// Trie key for a watched path: exact paths include their NUL terminator
/// so they cannot match as a prefix of a longer name.
fn trie_key(path: &str, watch: Watch) -> Option<(TrieKey<[u8; TRIE_PATH_LEN]>, u8)> {
    let bytes = path.as_bytes();
    let exact = matches!(watch, Watch::Exact | Watch::ExactWrites);
    let len = bytes.len() + usize::from(exact);
    if len > TRIE_PATH_LEN {
        return None;
    }
    let mut data = [0u8; TRIE_PATH_LEN];
    data[..bytes.len()].copy_from_slice(bytes);
    let flags = match watch {
        Watch::ExactWrites | Watch::UnderWrites => WATCH_WRITES_ONLY,
        _ => 0,
    };
    Some((TrieKey::new((len * 8) as u32, data), flags))
}

fn populate_sensitive_paths(ebpf: &mut Ebpf) -> Result<()> {
    let map = ebpf
        .map_mut("SENSITIVE_PATHS")
        .context("SENSITIVE_PATHS map not present in BPF object")?;
    let mut map: LpmTrie<_, [u8; TRIE_PATH_LEN], u8> = LpmTrie::try_from(map)?;

    let mut count = 0usize;
    for (path, watch) in SENSITIVE_PATHS {
        let Some((key, flags)) = trie_key(path, *watch) else {
            warn!(%path, "skipping — longer than the trie key");
            continue;
        };
        if let Err(err) = map.insert(&key, &flags, 0) {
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

fn kind_name(kind: u32) -> Option<&'static str> {
    Some(match kind {
        KIND_EXECVE => "exec",
        KIND_CONNECT => "connect",
        KIND_OPENAT => "open",
        KIND_SETUID => "privilege",
        KIND_EXIT => "exit",
        KIND_FILEOP => "file_op",
        KIND_DNS => "dns",
        KIND_KERNEL => "kernel",
        _ => return None,
    })
}

async fn drop_counter_loop(drops: PerCpuArray<MapData, u64>) {
    let mut last_total = 0u64;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
    loop {
        tick.tick().await;
        let mut totals = BTreeMap::new();
        let mut total = 0u64;
        for kind in 0..DROP_SLOTS {
            let Ok(per_cpu) = drops.get(&kind, 0) else {
                continue;
            };
            let n: u64 = per_cpu.iter().sum();
            if n > 0 {
                total += n;
                let name = kind_name(kind)
                    .map(str::to_string)
                    .unwrap_or(format!("kind-{kind}"));
                totals.insert(name, n);
            }
        }
        if total > last_total {
            warn!(
                dropped = total - last_total,
                "ring buffer full — events dropped in the kernel"
            );
            last_total = total;
        }
        sensor::set_dropped(totals);
    }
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
                Err(err) if err.to_string() == SKIP => {}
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
        dns: None,
        kernel: None,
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
            let filename = cstring_from_bytes(&ev.filename);
            let fileless = is_fileless(filename.as_deref(), ev.flags);
            let exec = Exec {
                binary: filename.clone(),
                args: assemble_argv(&ev),
            };
            let mut out = base_event(
                &ev.header,
                identity,
                Some(exec),
                "process",
                CLASS_PROCESS_ACTIVITY,
                1,
                if ev.dirfd == -100 && ev.flags == 0 {
                    "execve"
                } else {
                    "execveat"
                },
            );
            if fileless {
                if let Some(p) = out.process.as_mut() {
                    p.fileless = Some(true);
                }
            } else if let Some(cid) = out.container.as_ref().and_then(|c| c.id.clone()) {
                let drift = identity.drift(&ev.header, &cid, filename.as_deref());
                if let Some(p) = out.process.as_mut() {
                    p.drift = drift.filter(|d| *d);
                }
            }
            Ok(out)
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
                ..Default::default()
            });
            Ok(out)
        }
        KIND_FILEOP => {
            let ev = read_event::<FileOpEvent>(bytes)?;
            let action = match ev.op {
                FILEOP_RENAME => "rename",
                FILEOP_UNLINK => "unlink",
                FILEOP_CHMOD => "chmod",
                other => anyhow::bail!("unknown file op {other}"),
            };
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "file",
                CLASS_FILE_ACTIVITY,
                match ev.op {
                    FILEOP_RENAME => 5,
                    FILEOP_UNLINK => 4,
                    _ => 6,
                },
                action,
            );
            out.file = Some(FileCtx {
                path: cstring_from_bytes(&ev.path),
                target_path: cstring_from_bytes(&ev.path2),
                mode: (ev.op == FILEOP_CHMOD).then(|| format!("{:o}", ev.arg & 0o7777)),
                flags: None,
            });
            Ok(out)
        }
        KIND_DNS => {
            let ev = read_event::<DnsEvent>(bytes)?;
            let len = (ev.len as usize).min(ev.data.len());
            let msg = crate::dns::parse(&ev.data[..len]);
            let answer = ev.direction == DNS_ANSWER;
            // An answer that is not DNS (the thread read something else
            // after its query) is not an event.
            if answer && msg.as_ref().is_none_or(|m| !m.response) {
                anyhow::bail!(SKIP);
            }
            if !answer && len > 0 && msg.as_ref().is_none_or(|m| m.response) {
                anyhow::bail!(SKIP);
            }
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "dns",
                CLASS_DNS_ACTIVITY,
                if answer { 2 } else { 1 },
                if answer { "answer" } else { "query" },
            );
            if !answer {
                out.network = Some(NetworkCtx {
                    destination_ip: ip_from_family(ev.family, &ev.daddr),
                    destination_port: Some(53),
                    protocol: Some("udp".into()),
                    ..Default::default()
                });
            }
            out.dns = msg;
            Ok(out)
        }
        KIND_KERNEL => {
            let ev = read_event::<KernelEvent>(bytes)?;
            let (action, details) = kernel_details(&ev);
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "kernel",
                CLASS_KERNEL_ACTIVITY,
                1,
                action,
            );
            out.kernel = Some(details);
            Ok(out)
        }
        KIND_SETUID => {
            let ev = read_event::<SetuidEvent>(bytes)?;
            let (action, change) = privilege_change(&ev);
            let mut out = base_event(
                &ev.header,
                identity,
                None,
                "privilege",
                CLASS_AUTHENTICATION,
                1,
                action,
            );
            out.privilege_change = Some(change);
            Ok(out)
        }
        other => anyhow::bail!("unknown event kind {other}"),
    }
}

/// Decode error text for events that are deliberately not reported.
pub(crate) const SKIP: &str = "not reported";

/// Exec of a file descriptor (`execveat(fd, "", ..., AT_EMPTY_PATH)`,
/// fexecve's `/proc/self/fd/N` or `/dev/fd/N`) or of a memfd.
fn is_fileless(filename: Option<&str>, flags: u32) -> bool {
    const AT_EMPTY_PATH: u32 = 0x1000;
    let f = filename.unwrap_or("");
    (flags & AT_EMPTY_PATH != 0 && f.is_empty())
        || f.starts_with("/proc/self/fd/")
        || f.starts_with("/dev/fd/")
        || f.starts_with("/memfd:")
}

/// `u32::MAX` is "unchanged" (-1) in the setre*/setres* calls.
fn id_arg(v: u32) -> Option<u32> {
    (v != u32::MAX).then_some(v)
}

/// Action name and `privilege_change` for a setuid-family call. `to_uid`
/// is the effective id after the call when the call sets it (falling back
/// to the real id for setreuid/setresuid with an unchanged effective id).
fn privilege_change(ev: &SetuidEvent) -> (&'static str, serde_json::Value) {
    let [a, b, c] = ev.ids;
    let (action, gid) = match ev.op {
        PRIV_SETUID => ("setuid", false),
        PRIV_SETREUID => ("setreuid", false),
        PRIV_SETRESUID => ("setresuid", false),
        PRIV_SETFSUID => ("setfsuid", false),
        PRIV_SETGID => ("setgid", true),
        PRIV_SETREGID => ("setregid", true),
        PRIV_SETRESGID => ("setresgid", true),
        PRIV_SETFSGID => ("setfsgid", true),
        _ => ("setuid", false),
    };
    let target = match ev.op {
        PRIV_SETREUID | PRIV_SETREGID | PRIV_SETRESUID | PRIV_SETRESGID => id_arg(b).or(id_arg(a)),
        _ => id_arg(a),
    };
    let mut v = serde_json::Map::new();
    let (from_key, to_key) = if gid {
        ("from_gid", "to_gid")
    } else {
        ("from_uid", "to_uid")
    };
    v.insert(from_key.into(), json!(ev.old_id));
    if let Some(t) = target {
        v.insert(to_key.into(), json!(t));
    }
    match ev.op {
        PRIV_SETREUID | PRIV_SETREGID => {
            v.insert("real".into(), json!(id_arg(a)));
            v.insert("effective".into(), json!(id_arg(b)));
        }
        PRIV_SETRESUID | PRIV_SETRESGID => {
            v.insert("real".into(), json!(id_arg(a)));
            v.insert("effective".into(), json!(id_arg(b)));
            v.insert("saved".into(), json!(id_arg(c)));
        }
        _ => {}
    }
    (action, serde_json::Value::Object(v))
}

/// Names of the namespace bits in an unshare/setns/clone flags word.
fn namespace_names(flags: u64) -> Vec<&'static str> {
    const NS: &[(u64, &str)] = &[
        (0x0002_0000, "mnt"),
        (0x0200_0000, "cgroup"),
        (0x0400_0000, "uts"),
        (0x0800_0000, "ipc"),
        (0x1000_0000, "user"),
        (0x2000_0000, "pid"),
        (0x4000_0000, "net"),
        (0x0000_0080, "time"),
    ];
    NS.iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

fn ptrace_request(r: u64) -> String {
    match r {
        0 => "TRACEME".into(),
        4 => "POKETEXT".into(),
        5 => "POKEDATA".into(),
        6 => "POKEUSER".into(),
        13 => "SETREGS".into(),
        16 => "ATTACH".into(),
        0x4206 => "SEIZE".into(),
        o => format!("{o}"),
    }
}

/// Capability names set in a 64-bit capability mask (the ones attackers
/// and breakout techniques care about; the rest are counted).
fn cap_names(mask: u64) -> Vec<String> {
    const CAPS: &[(u32, &str)] = &[
        (0, "CHOWN"),
        (1, "DAC_OVERRIDE"),
        (2, "DAC_READ_SEARCH"),
        (6, "SETGID"),
        (7, "SETUID"),
        (12, "NET_ADMIN"),
        (13, "NET_RAW"),
        (16, "SYS_MODULE"),
        (17, "SYS_RAWIO"),
        (19, "SYS_PTRACE"),
        (21, "SYS_ADMIN"),
        (22, "SYS_BOOT"),
        (25, "SYS_TIME"),
        (27, "MKNOD"),
        (38, "PERFMON"),
        (39, "BPF"),
    ];
    let mut out: Vec<String> = CAPS
        .iter()
        .filter(|(bit, _)| mask & (1u64 << bit) != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let named: u64 = CAPS.iter().map(|(b, _)| 1u64 << b).sum();
    let others = (mask & !named).count_ones();
    if others > 0 {
        out.push(format!("+{others} more"));
    }
    out
}

fn kernel_details(ev: &KernelEvent) -> (&'static str, serde_json::Value) {
    let [a0, a1, a2] = ev.args;
    let s1 = cstring_from_bytes(&ev.s1);
    let s2 = cstring_from_bytes(&ev.s2);
    let s3 = cstring_from_bytes(&ev.s3);
    match ev.op {
        KOP_SETNS => (
            "setns",
            json!({ "op": "setns", "namespaces": namespace_names(a1), "fd": a0 as i64 }),
        ),
        KOP_UNSHARE => (
            "unshare",
            json!({ "op": "unshare", "namespaces": namespace_names(a0) }),
        ),
        KOP_MOUNT => (
            "mount",
            json!({ "op": "mount", "source": s1, "target": s2, "fstype": s3, "flags": a0 }),
        ),
        KOP_PTRACE => (
            "ptrace",
            json!({ "op": "ptrace", "request": ptrace_request(a0), "target_pid": a1 as i64 }),
        ),
        KOP_BPF_PROG_LOAD => (
            "bpf_prog_load",
            json!({ "op": "bpf_prog_load", "prog_type": a0 }),
        ),
        KOP_INIT_MODULE => (
            "init_module",
            json!({ "op": "init_module", "size": a0, "params": s1 }),
        ),
        KOP_FINIT_MODULE => (
            "finit_module",
            json!({ "op": "finit_module", "params": s1, "fd": a0 as i64, "flags": a1 }),
        ),
        KOP_DELETE_MODULE => (
            "delete_module",
            json!({ "op": "delete_module", "module": s1 }),
        ),
        KOP_MEMFD_CREATE => (
            "memfd_create",
            json!({ "op": "memfd_create", "name": s1, "flags": a0 }),
        ),
        KOP_CAPSET => (
            "capset",
            json!({ "op": "capset", "effective": cap_names(a0), "permitted": cap_names(a1) }),
        ),
        KOP_RWX_MMAP => (
            "rwx_mmap",
            json!({ "op": "rwx_mmap", "prot": a0, "flags": a1, "length": a2 }),
        ),
        KOP_RWX_MPROTECT => (
            "rwx_mprotect",
            json!({ "op": "rwx_mprotect", "prot": a0, "length": a2 }),
        ),
        other => ("kernel", json!({ "op": format!("op-{other}") })),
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
    use super::*;

    #[test]
    fn trie_keys_mark_exact_and_prefix() {
        let (k, f) = trie_key("/etc/shadow", Watch::Exact).unwrap();
        assert_eq!({ k.prefix_len() }, 12 * 8);
        assert_eq!(f, 0);
        let (k, f) = trie_key("/root/.aws/", Watch::Under).unwrap();
        assert_eq!({ k.prefix_len() }, 11 * 8);
        assert_eq!(f, 0);
        let (_, f) = trie_key("/etc/cron.d/", Watch::UnderWrites).unwrap();
        assert_eq!(f, WATCH_WRITES_ONLY);
        assert!(trie_key(&"a".repeat(200), Watch::Exact).is_none());
        for (p, w) in SENSITIVE_PATHS {
            assert!(trie_key(p, *w).is_some(), "{p}");
            let dir = matches!(w, Watch::Under | Watch::UnderWrites);
            assert_eq!(
                p.ends_with('/'),
                dir,
                "{p}: directories end in / and only they"
            );
        }
    }

    #[test]
    fn fileless_exec() {
        assert!(is_fileless(Some(""), 0x1000));
        assert!(is_fileless(Some("/proc/self/fd/3"), 0));
        assert!(is_fileless(Some("/dev/fd/5"), 0));
        assert!(!is_fileless(Some("/usr/bin/id"), 0));
        assert!(!is_fileless(Some("x"), 0x1000));
    }

    fn priv_ev(op: u32, old: u32, ids: [u32; 3]) -> SetuidEvent {
        SetuidEvent {
            header: unsafe { std::mem::zeroed() },
            op,
            old_id: old,
            ids,
            _pad: 0,
        }
    }

    #[test]
    fn privilege_change_targets() {
        let m = u32::MAX;
        let (a, v) = privilege_change(&priv_ev(PRIV_SETUID, 1000, [0, m, m]));
        assert_eq!(
            (a, v["from_uid"].as_u64(), v["to_uid"].as_u64()),
            ("setuid", Some(1000), Some(0))
        );
        let (_, v) = privilege_change(&priv_ev(PRIV_SETRESUID, 1000, [m, 0, m]));
        assert_eq!(v["to_uid"], 0);
        assert!(v["real"].is_null());
        let (_, v) = privilege_change(&priv_ev(PRIV_SETREUID, 1000, [0, m, m]));
        assert_eq!(v["to_uid"], 0);
        let (a, v) = privilege_change(&priv_ev(PRIV_SETGID, 1000, [0, m, m]));
        assert_eq!(a, "setgid");
        assert_eq!(v["to_gid"], 0);
        assert!(v.get("to_uid").is_none());
    }

    #[test]
    fn kernel_detail_names() {
        assert_eq!(
            namespace_names(0x2000_0000 | 0x0002_0000),
            vec!["mnt", "pid"]
        );
        assert_eq!(
            cap_names((1 << 21) | (1 << 40)),
            vec!["SYS_ADMIN".to_string(), "+1 more".to_string()]
        );
        assert_eq!(ptrace_request(16), "ATTACH");
    }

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
