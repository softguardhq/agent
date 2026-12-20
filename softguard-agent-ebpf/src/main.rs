//! Kernel-side BPF programs.
//!
//! All programs write into a single `BPF_MAP_TYPE_RINGBUF` named `EVENTS`.
//! Userspace demultiplexes based on the `kind` field in each event header.
//!
//! Hooks (v1):
//!   - `tp/syscalls/sys_enter_execve` — process exec (full argv collected)
//!   - `tp/syscalls/sys_enter_openat` — file open, **filtered in-kernel**
//!     via the `SENSITIVE_PATHS` map (exact match on first 64 bytes)
//!   - `kprobe/tcp_v4_connect`        — outbound IPv4 TCP
//!   - `kprobe/tcp_v6_connect`        — outbound IPv6 TCP
//!   - `tp/syscalls/sys_enter_setuid` — uid change
//!   - `tp/task/task_newtask`          — lineage: records each new process
//!     (not thread) in `PROCS` with its start time and parent
//!   - `tp/sched/sched_process_exit`   — emits an exit event, forgets the pid
//!
//! Lineage lives in the kernel so it survives short-lived processes: by the
//! time userspace reads `/proc/<pid>` for a process that ran for a few
//! milliseconds, it is gone. Every event header carries the parent tgid,
//! both start times and the cgroup id straight from `PROCS` and the helper,
//! without CO-RE access to `task_struct`.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_boot_ns, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{kprobe, map, tracepoint},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::{ProbeContext, TracePointContext},
    EbpfContext,
};
use softguard_agent_common::{
    ConnectEvent, EventHeader, ExecveEvent, ExitEvent, OpenatEvent, ProcInfo, SetuidEvent,
    ARGS_MAX_SLOTS, ARGS_SLOT_LEN, CFG_MAX, CFG_NEWTASK_FLAGS_OFF, CFG_NEWTASK_PID_OFF,
    CLONE_THREAD, KIND_CONNECT, KIND_EXECVE, KIND_EXIT, KIND_OPENAT, KIND_SETUID, PATH_LEN,
    TASK_COMM_LEN,
};

// 256 KiB ring buffer. Tune based on peak event rate (see README).
#[map(name = "EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

// Sensitive-path allowlist populated by userspace at startup. Key is the
// first 64 bytes of a `sys_enter_openat` filename, NUL-padded. Value is
// an ignored marker. Exact match only in v1 — an LPM_TRIE upgrade for
// prefix matching lands in v1.5.
#[map(name = "SENSITIVE_PATHS")]
static SENSITIVE_PATHS: HashMap<[u8; 64], u8> = HashMap::with_max_entries(256, 0);

// Live processes by tgid. Userspace seeds it from /proc before attaching
// the lineage hooks; `task_newtask` adds each new process and
// `sched_process_exit` removes it. LRU so a missed exit can never fill it.
#[map(name = "PROCS")]
static PROCS: LruHashMap<u32, ProcInfo> = LruHashMap::with_max_entries(65536, 0);

// Tracepoint field offsets read by userspace from each `format` file.
#[map(name = "CONFIG")]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_MAX, 0);

#[inline(always)]
fn config(idx: u32) -> u32 {
    CONFIG.get(idx).copied().unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Common helpers
// ---------------------------------------------------------------------------

#[inline(always)]
fn fill_header<C: EbpfContext>(_ctx: &C, kind: u32) -> EventHeader {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;

    let uid_gid = bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xffff_ffff) as u32;
    let gid = (uid_gid >> 32) as u32;

    let mut comm = [0u8; TASK_COMM_LEN];
    if let Ok(c) = bpf_get_current_comm() {
        let n = core::cmp::min(c.len(), TASK_COMM_LEN);
        comm[..n].copy_from_slice(&c[..n]);
    }

    let (ppid, start_ns, parent_start_ns) = match unsafe { PROCS.get(&tgid) } {
        Some(p) => (p.ppid, p.start_ns, p.parent_start_ns),
        None => (0, 0, 0),
    };

    EventHeader {
        kind,
        timestamp_ns: unsafe { bpf_ktime_get_ns() },
        pid,
        tgid,
        ppid,
        uid,
        gid,
        comm,
        start_ns,
        parent_start_ns,
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
    }
}

// ---------------------------------------------------------------------------
// sys_enter_execve — process execution + full argv capture
//
// Tracepoint format (stable across modern kernels):
//     field:const char * filename;      offset:16; size:8;
//     field:const char *const * argv;   offset:24; size:8;
//
// argv is a user-space pointer to a NULL-terminated array of user-space
// string pointers. We walk up to MAX_ARGS entries, concatenating each
// into the event's `args` buffer separated by NULs. The verifier
// enforces bounded loops and bounded pointer arithmetic — note the
// masking on `offset` below.
// ---------------------------------------------------------------------------

#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    try_execve(ctx).unwrap_or(1)
}

/// Fixed-slot argv capture. The kernel verifier rejects loops where the
/// destination offset is a runtime variable (the variable bound makes
/// stack-bounds analysis intractable). We work around that by unrolling
/// the slot writes — every `args_slots[N]` access is a compile-time
/// constant index, so the verifier sees a known-size store per slot.
///
/// Each slot is read via `bpf_probe_read_user_str_bytes` against
/// `argv[N]`, the Nth user-pointer in the argument vector. The first NULL
/// pointer (or a read error) ends the walk; later slots stay empty.
fn try_execve(ctx: TracePointContext) -> Result<u32, i64> {
    let filename_ptr: *const u8 = unsafe { ctx.read_at(16)? };
    let argv_ptr: *const *const u8 = unsafe { ctx.read_at(24)? };

    let header = fill_header(&ctx, KIND_EXECVE);

    let mut entry = match EVENTS.reserve::<ExecveEvent>(0) {
        Some(e) => e,
        None => return Ok(1),
    };

    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut (&mut (*ev).filename)[..]);

        // Zero the slots — must happen explicitly so the verifier sees the
        // memory as initialised. `[[0u8; 32]; 16]` doesn't help because we
        // write into a reserved ringbuf entry, not a stack slot.
        (*ev).args_slots = [[0u8; ARGS_SLOT_LEN]; ARGS_MAX_SLOTS];

        // Unrolled slot reads. The macro expands to N constant-index
        // statements — every write into args_slots[I] uses an immediate
        // offset, which is what the verifier requires.
        //
        // The NULL that ends argv must stop the walk: on a process's
        // initial stack the envp array follows it directly, so reading on
        // would capture environment variables (which often hold secrets)
        // as if they were arguments.
        let mut count: u32 = 0;
        let mut ended = false;
        macro_rules! read_slot {
            ($i:expr) => {{
                if !ended {
                    let elem_ptr: *const *const u8 = argv_ptr.add($i);
                    let user_ptr: *const u8 = match bpf_probe_read_user(elem_ptr) {
                        Ok(p) => p,
                        Err(_) => core::ptr::null(),
                    };
                    if user_ptr.is_null() {
                        ended = true;
                    } else {
                        let _ = bpf_probe_read_user_str_bytes(
                            user_ptr,
                            &mut (&mut (*ev).args_slots[$i])[..],
                        );
                        count = $i as u32 + 1;
                    }
                }
            }};
        }
        read_slot!(0);
        read_slot!(1);
        read_slot!(2);
        read_slot!(3);
        read_slot!(4);
        read_slot!(5);
        read_slot!(6);
        read_slot!(7);
        read_slot!(8);
        read_slot!(9);
        read_slot!(10);
        read_slot!(11);
        read_slot!(12);
        read_slot!(13);
        read_slot!(14);
        read_slot!(15);
        (*ev).args_count = count;
    }

    entry.submit(0);
    Ok(0)
}

// ---------------------------------------------------------------------------
// sys_enter_openat — file access, filtered in-kernel
//
// Tracepoint format:
//     field:int dfd;                     offset:16; size:8;
//     field:const char * filename;       offset:24; size:8;
//     field:int flags;                   offset:32; size:8;
//
// We read the first 64 bytes of the path, look it up in SENSITIVE_PATHS,
// and drop the event early if there's no match. This keeps the firehose
// of `openat`s off the ring buffer on a busy host.
// ---------------------------------------------------------------------------

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    try_openat(ctx).unwrap_or(1)
}

fn try_openat(ctx: TracePointContext) -> Result<u32, i64> {
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24)? };
    let flags: i32 = unsafe { ctx.read_at::<i64>(32)? as i32 };

    // Read the prefix key for the map lookup.
    let mut key: [u8; 64] = [0; 64];
    let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr, &mut key) };

    // Skip paths not in the allowlist. An empty map drops everything;
    // userspace populates it on startup (see loader::populate_sensitive_paths).
    if unsafe { SENSITIVE_PATHS.get(&key) }.is_none() {
        return Ok(0);
    }

    let header = fill_header(&ctx, KIND_OPENAT);

    let mut entry = match EVENTS.reserve::<OpenatEvent>(0) {
        Some(e) => e,
        None => return Ok(1),
    };

    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).flags = flags;

        // Copy the prefix we already read, then pull the tail so userspace
        // sees the full path if it's longer than 64 bytes.
        (&mut (*ev).path)[..64].copy_from_slice(&key);
        let tail = &mut (&mut (*ev).path)[64..];
        let _ = bpf_probe_read_user_str_bytes(filename_ptr.add(64), tail);
        // Defensive NUL-terminate at PATH_LEN-1.
        (*ev).path[PATH_LEN - 1] = 0;
    }

    entry.submit(0);
    Ok(0)
}

// ---------------------------------------------------------------------------
// tcp_v4_connect / tcp_v6_connect — outbound TCP
//
// We probe the kernel-internal connect functions rather than the connect
// syscall. Their signatures are stable:
//   int tcp_v4_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)
//   int tcp_v6_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)
//
// By the time these are called, the sockaddr has already been copied
// from userspace into kernel memory, so `bpf_probe_read_kernel` is the
// correct helper. sockaddr_in / sockaddr_in6 have POSIX-stable layouts
// so we define them locally — no BTF / vmlinux.rs needed.
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16, // big-endian
    sin_addr: u32, // big-endian
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockaddrIn6 {
    sin6_family: u16,
    sin6_port: u16, // big-endian
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[kprobe]
pub fn tcp_v4_connect(ctx: ProbeContext) -> u32 {
    try_tcp_connect_v4(ctx).unwrap_or(1)
}

fn try_tcp_connect_v4(ctx: ProbeContext) -> Result<u32, i64> {
    let uaddr: *const SockaddrIn = match ctx.arg(1) {
        Some(p) => p,
        None => return Ok(1),
    };
    let sa: SockaddrIn = match unsafe { bpf_probe_read_kernel(uaddr) } {
        Ok(s) => s,
        Err(_) => return Ok(1),
    };

    let header = fill_header(&ctx, KIND_CONNECT);

    let mut entry = match EVENTS.reserve::<ConnectEvent>(0) {
        Some(e) => e,
        None => return Ok(1),
    };

    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).family = 2; // AF_INET
        (*ev).protocol = 6; // IPPROTO_TCP
        (*ev)._pad = 0;
        (*ev).saddr = [0; 16];
        (*ev).daddr = [0; 16];

        // sin_addr holds the address in network order as it sits in memory;
        // copy those 4 bytes into daddr[0..4] unchanged. (`to_be_bytes` on
        // a little-endian CPU reversed them: 127.0.0.1 became 1.0.0.127.)
        let ip = sa.sin_addr.to_ne_bytes();
        (*ev).daddr[0] = ip[0];
        (*ev).daddr[1] = ip[1];
        (*ev).daddr[2] = ip[2];
        (*ev).daddr[3] = ip[3];

        // Ports stay in network byte order — userspace converts with from_be.
        (*ev).dport = sa.sin_port;
        (*ev).sport = 0;
    }

    entry.submit(0);
    Ok(0)
}

#[kprobe]
pub fn tcp_v6_connect(ctx: ProbeContext) -> u32 {
    try_tcp_connect_v6(ctx).unwrap_or(1)
}

fn try_tcp_connect_v6(ctx: ProbeContext) -> Result<u32, i64> {
    let uaddr: *const SockaddrIn6 = match ctx.arg(1) {
        Some(p) => p,
        None => return Ok(1),
    };
    let sa: SockaddrIn6 = match unsafe { bpf_probe_read_kernel(uaddr) } {
        Ok(s) => s,
        Err(_) => return Ok(1),
    };

    let header = fill_header(&ctx, KIND_CONNECT);

    let mut entry = match EVENTS.reserve::<ConnectEvent>(0) {
        Some(e) => e,
        None => return Ok(1),
    };

    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).family = 10; // AF_INET6
        (*ev).protocol = 6; // IPPROTO_TCP
        (*ev)._pad = 0;
        (*ev).saddr = [0; 16];
        (*ev).daddr = sa.sin6_addr;
        (*ev).dport = sa.sin6_port;
        (*ev).sport = 0;
    }

    entry.submit(0);
    Ok(0)
}

// ---------------------------------------------------------------------------
// setuid — uid change
//
// The `syscalls/sys_enter_setuid` tracepoint, like execve and openat: its
// argument layout is stable on every architecture (`uid_t uid` in an
// 8-byte slot at offset 16). A kprobe on the `__x64_sys_setuid` wrapper
// receives a `struct pt_regs *` as its only argument, not the uid, so the
// old kprobe fallback reported garbage uids.
// ---------------------------------------------------------------------------

#[tracepoint]
pub fn sys_enter_setuid(ctx: TracePointContext) -> u32 {
    let new_uid: u64 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return 1,
    };
    emit_setuid(&ctx, new_uid as u32)
}

fn emit_setuid<C: EbpfContext>(ctx: &C, new_uid: u32) -> u32 {
    let header = fill_header(ctx, KIND_SETUID);
    let mut entry = match EVENTS.reserve::<SetuidEvent>(0) {
        Some(e) => e,
        None => return 1,
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        let uid_gid = bpf_get_current_uid_gid();
        (*ev).old_uid = (uid_gid & 0xffff_ffff) as u32;
        (*ev).new_uid = new_uid;
    }
    entry.submit(0);
    0
}

// ---------------------------------------------------------------------------
// task_newtask — a new task was created. Runs in the parent's context, so
// the current tgid is the parent. Threads (CLONE_THREAD) share their
// parent's tgid and are skipped; only new processes get a PROCS entry.
//
// Field offsets come from CONFIG because the layout is not guaranteed
// across kernels (it is pid@8, clone_flags@32 on 6.8 and 7.2 today).
// ---------------------------------------------------------------------------

#[tracepoint]
pub fn task_newtask(ctx: TracePointContext) -> u32 {
    try_newtask(ctx).unwrap_or(1)
}

fn try_newtask(ctx: TracePointContext) -> Result<u32, i64> {
    let pid_off = config(CFG_NEWTASK_PID_OFF);
    let flags_off = config(CFG_NEWTASK_FLAGS_OFF);
    if pid_off == 0 || flags_off == 0 {
        return Ok(1);
    }
    let flags: u64 = unsafe { ctx.read_at(flags_off as usize)? };
    if flags & CLONE_THREAD != 0 {
        return Ok(0);
    }
    let child: i32 = unsafe { ctx.read_at(pid_off as usize)? };
    if child <= 0 {
        return Ok(1);
    }

    let parent = (bpf_get_current_pid_tgid() >> 32) as u32;
    let parent_start_ns = match unsafe { PROCS.get(&parent) } {
        Some(p) => p.start_ns,
        None => 0,
    };
    let info = ProcInfo {
        start_ns: unsafe { bpf_ktime_get_boot_ns() },
        parent_start_ns,
        ppid: parent,
        _pad: 0,
    };
    let _ = PROCS.insert(&(child as u32), &info, 0);
    Ok(0)
}

// ---------------------------------------------------------------------------
// sched_process_exit — runs in the exiting task's context, once per thread.
// Only the thread-group leader's exit (pid == tgid) ends the process.
// ---------------------------------------------------------------------------

#[tracepoint]
pub fn sched_process_exit(ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if (pid_tgid & 0xffff_ffff) as u32 != tgid {
        return 0;
    }
    let header = fill_header(&ctx, KIND_EXIT);
    if let Some(mut entry) = EVENTS.reserve::<ExitEvent>(0) {
        unsafe {
            (*entry.as_mut_ptr()).header = header;
        }
        entry.submit(0);
    }
    let _ = PROCS.remove(&tgid);
    0
}

// ---------------------------------------------------------------------------
// Mandatory boilerplate for `no_std` BPF binaries.
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
#[link_section = "license"]
// "Dual MIT/GPL" is GPL-compatible to the kernel (unlocks GPL-only BPF
// helpers) and matches this crate's MIT OR GPL-2.0-only licence.
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
