//! Kernel-side BPF programs.
//!
//! All programs write into a single `BPF_MAP_TYPE_RINGBUF` named `EVENTS`.
//! Userspace demultiplexes based on the `kind` field in each event header.
//!
//! Hooks:
//!   - `execve` / `execveat` — argv is captured at syscall entry and held
//!     per thread; the event is emitted only when the syscall returns 0, so
//!     failed attempts (a shell trying each PATH entry) are not reported
//!   - `openat` and `rename*` / `unlink*` / `chmod` / `fchmodat` —
//!     **filtered in-kernel** against `SENSITIVE_PATHS`, a longest-prefix
//!     trie (an entry that includes its NUL terminator matches exactly; one
//!     without matches as a prefix)
//!   - `udp_sendmsg` / `udpv6_sendmsg` (kprobes) + the send/recv syscalls —
//!     DNS: a query to port 53 is emitted with its message bytes, and the
//!     next replies the same thread reads are emitted as answers
//!   - `tcp_v4_connect` / `tcp_v6_connect` (kprobes) — outbound TCP
//!   - the setuid/setgid family — uid and gid changes
//!   - `setns`, `unshare`, `mount`, `ptrace` (attach/poke requests), `bpf`
//!     (program loads), `init_module` / `finit_module` / `delete_module`,
//!     `memfd_create`, `capset`, and the first writable+executable `mmap` /
//!     `mprotect` of each process
//!   - `task/task_newtask` — lineage: records each new process (not thread)
//!     in `PROCS` with its start time and parent
//!   - `sched/sched_process_exit` — emits an exit event, forgets the pid
//!
//! Lineage lives in the kernel so it survives short-lived processes: by the
//! time userspace reads `/proc/<pid>` for a process that ran for a few
//! milliseconds, it is gone. Every event header carries the parent tgid,
//! both start times and the cgroup id straight from `PROCS` and the helper,
//! without CO-RE access to `task_struct`.
//!
//! A full ring buffer drops the event and counts it in `DROPS` (per kind),
//! which userspace reports.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_boot_ns, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{kprobe, map, tracepoint},
    maps::{lpm_trie::Key, Array, LpmTrie, LruHashMap, PerCpuArray, RingBuf},
    programs::{ProbeContext, TracePointContext},
    EbpfContext,
};
use softguard_agent_common::*;

// 1 MiB ring buffer. Tune based on peak event rate (see README).
#[map(name = "EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

// Watched paths, populated by userspace before the file hooks attach. A
// longest-prefix trie over the first TRIE_PATH_LEN bytes of the path:
// userspace stores exact paths with their NUL terminator (so "/etc/shadow"
// does not match "/etc/shadow-") and directories without it (so
// "/root/.aws/" matches everything below). LPM tries require
// BPF_F_NO_PREALLOC (1).
#[map(name = "SENSITIVE_PATHS")]
static SENSITIVE_PATHS: LpmTrie<[u8; TRIE_PATH_LEN], u8> = LpmTrie::with_max_entries(1024, 1);

// Live processes by tgid. Userspace seeds it from /proc before attaching
// the lineage hooks; `task_newtask` adds each new process and
// `sched_process_exit` removes it. LRU so a missed exit can never fill it.
#[map(name = "PROCS")]
static PROCS: LruHashMap<u32, ProcInfo> = LruHashMap::with_max_entries(65536, 0);

// Tracepoint field offsets read by userspace from each `format` file.
#[map(name = "CONFIG")]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_MAX, 0);

// Exec events waiting for their syscall to return, by thread id.
#[map(name = "EXEC_STASH")]
static EXEC_STASH: LruHashMap<u32, ExecveEvent> = LruHashMap::with_max_entries(2048, 0);

// uid/gid changes waiting for their syscall to return, by thread id. Only
// calls that succeed are reported: a refused setuid(0) changes nothing.
#[map(name = "PRIV_STASH")]
static PRIV_STASH: LruHashMap<u32, SetuidEvent> = LruHashMap::with_max_entries(4096, 0);

// Per-CPU scratch for building an ExecveEvent (too big for the stack).
#[map(name = "EXEC_SCRATCH")]
static EXEC_SCRATCH: PerCpuArray<ExecveEvent> = PerCpuArray::with_max_entries(1, 0);

// The user buffer of the last send / recv syscall on this CPU.
#[map(name = "SEND_BUF")]
static SEND_BUF: PerCpuArray<UserBuf> = PerCpuArray::with_max_entries(1, 0);
#[map(name = "RECV_BUF")]
static RECV_BUF: PerCpuArray<UserBuf> = PerCpuArray::with_max_entries(1, 0);

// Threads that sent a DNS query, with how many replies to read.
#[map(name = "DNS_WAIT")]
static DNS_WAIT: LruHashMap<u32, u32> = LruHashMap::with_max_entries(4096, 0);

// Processes that already reported a writable+executable mapping.
#[map(name = "RWX_SEEN")]
static RWX_SEEN: LruHashMap<u32, u8> = LruHashMap::with_max_entries(8192, 0);

// Events dropped because the ring buffer was full, by kind.
#[map(name = "DROPS")]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(DROP_SLOTS, 0);

#[inline(always)]
fn dropped(kind: u32) {
    if let Some(p) = DROPS.get_ptr_mut(kind) {
        unsafe { *p += 1 };
    }
}

#[inline(always)]
fn tid() -> u32 {
    (bpf_get_current_pid_tgid() & 0xffff_ffff) as u32
}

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
    let filename: *const u8 = match unsafe { ctx.read_at(16) } {
        Ok(p) => p,
        Err(_) => return 1,
    };
    let argv: *const *const u8 = match unsafe { ctx.read_at(24) } {
        Ok(p) => p,
        Err(_) => return 1,
    };
    exec_enter(&ctx, filename, argv, 0, -100).unwrap_or(1)
}

// execveat: dfd@16, filename@24, argv@32, envp@40, flags@48.
#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let read = || -> Result<(i64, *const u8, *const *const u8, i64), i64> {
        unsafe { Ok((ctx.read_at(16)?, ctx.read_at(24)?, ctx.read_at(32)?, ctx.read_at(48)?)) }
    };
    match read() {
        Ok((dfd, filename, argv, flags)) => {
            exec_enter(&ctx, filename, argv, flags as u32, dfd as i32).unwrap_or(1)
        }
        Err(_) => 1,
    }
}

#[tracepoint]
pub fn sys_exit_execve(ctx: TracePointContext) -> u32 {
    exec_exit(&ctx)
}

#[tracepoint]
pub fn sys_exit_execveat(ctx: TracePointContext) -> u32 {
    exec_exit(&ctx)
}

/// Fixed-slot argv capture into a stashed event. The kernel verifier
/// rejects loops where the destination offset is a runtime variable, so the
/// slot writes are unrolled — every `args_slots[N]` access is a
/// compile-time constant index.
///
/// Each slot is read via `bpf_probe_read_user_str_bytes` against
/// `argv[N]`. The first NULL pointer (or a read error) ends the walk.
fn exec_enter<C: EbpfContext>(
    ctx: &C,
    filename_ptr: *const u8,
    argv_ptr: *const *const u8,
    flags: u32,
    dirfd: i32,
) -> Result<u32, i64> {
    let ev = match EXEC_SCRATCH.get_ptr_mut(0) {
        Some(p) => p,
        None => return Ok(1),
    };
    unsafe {
        (*ev).header = fill_header(ctx, KIND_EXECVE);
        (*ev).flags = flags;
        (*ev).dirfd = dirfd;
        (*ev).filename = [0u8; FILENAME_LEN];
        let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut (&mut (*ev).filename)[..]);
        (*ev).args_slots = [[0u8; ARGS_SLOT_LEN]; ARGS_MAX_SLOTS];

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
        EXEC_STASH.insert(&tid(), &*ev, 0)?;
    }
    Ok(0)
}

/// Emit the stashed exec if the syscall succeeded. A successful exec by a
/// non-leader thread changes its thread id to the tgid, so that (rare)
/// case finds no stash and is not reported.
fn exec_exit(ctx: &TracePointContext) -> u32 {
    let ret: i64 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let t = tid();
    if ret == 0 {
        if let Some(ev) = unsafe { EXEC_STASH.get(&t) } {
            if EVENTS.output(ev, 0).is_err() {
                dropped(KIND_EXECVE);
            }
        }
    }
    let _ = EXEC_STASH.remove(&t);
    0
}

// ---------------------------------------------------------------------------
// Watched-path file hooks, filtered in-kernel against SENSITIVE_PATHS so the
// firehose of file syscalls stays off the ring buffer. Paths relative to a
// directory fd are not resolved (they are matched as written).
//
// Tracepoint layouts (each syscall argument is an 8-byte slot from 16):
//   openat(dfd, filename, flags, mode)
//   unlink(pathname)               unlinkat(dfd, pathname, flag)
//   rename(old, new)               renameat(olddfd, old, newdfd, new)
//   renameat2(olddfd, old, newdfd, new, flags)
//   chmod(filename, mode)          fchmodat(dfd, filename, mode)
// ---------------------------------------------------------------------------

/// The watch flags of the user path at `ptr`, if it is watched.
#[inline(always)]
fn watch_flags(ptr: *const u8) -> Option<u8> {
    if ptr.is_null() {
        return None;
    }
    let mut key = Key::new((TRIE_PATH_LEN * 8) as u32, [0u8; TRIE_PATH_LEN]);
    if unsafe { bpf_probe_read_user_str_bytes(ptr, &mut key.data) }.is_err() {
        return None;
    }
    // A volatile read: with a plain `.copied()` LLVM dropped the load and
    // the writes-only test that depends on it (seen in the bytecode), so
    // writes-only paths reported every open.
    SENSITIVE_PATHS
        .get(&key)
        .map(|v| unsafe { core::ptr::read_volatile(v as *const u8) })
}

#[inline(always)]
fn watched(ptr: *const u8) -> bool {
    watch_flags(ptr).is_some()
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    try_openat(ctx).unwrap_or(1)
}

fn try_openat(ctx: TracePointContext) -> Result<u32, i64> {
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24)? };
    let flags: i32 = unsafe { ctx.read_at::<i64>(32)? as i32 };
    match watch_flags(filename_ptr) {
        None => return Ok(0),
        Some(f) if f & WATCH_WRITES_ONLY != 0 && flags & OPEN_WRITE_MASK == 0 => return Ok(0),
        Some(_) => {}
    }

    let header = fill_header(&ctx, KIND_OPENAT);
    let mut entry = match EVENTS.reserve::<OpenatEvent>(0) {
        Some(e) => e,
        None => {
            dropped(KIND_OPENAT);
            return Ok(1);
        }
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).flags = flags;
        (*ev).path = [0u8; PATH_LEN];
        let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut (&mut (*ev).path)[..]);
        (*ev).path[PATH_LEN - 1] = 0;
    }
    entry.submit(0);
    Ok(0)
}

fn emit_fileop<C: EbpfContext>(ctx: &C, op: u32, arg: u32, p1: *const u8, p2: *const u8) -> u32 {
    if !watched(p1) && !watched(p2) {
        return 0;
    }
    let header = fill_header(ctx, KIND_FILEOP);
    let mut entry = match EVENTS.reserve::<FileOpEvent>(0) {
        Some(e) => e,
        None => {
            dropped(KIND_FILEOP);
            return 1;
        }
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).op = op;
        (*ev).arg = arg;
        (*ev).path = [0u8; FILENAME_LEN];
        (*ev).path2 = [0u8; FILENAME_LEN];
        if !p1.is_null() {
            let _ = bpf_probe_read_user_str_bytes(p1, &mut (&mut (*ev).path)[..]);
        }
        if !p2.is_null() {
            let _ = bpf_probe_read_user_str_bytes(p2, &mut (&mut (*ev).path2)[..]);
        }
    }
    entry.submit(0);
    0
}

/// Read syscall argument `n` (0-based) of a `syscalls/sys_enter_*` tracepoint.
#[inline(always)]
fn arg<T>(ctx: &TracePointContext, n: usize) -> Option<T> {
    unsafe { ctx.read_at::<T>(16 + 8 * n).ok() }
}

#[inline(always)]
fn uptr(ctx: &TracePointContext, n: usize) -> *const u8 {
    arg::<u64>(ctx, n).unwrap_or(0) as *const u8
}

#[tracepoint]
pub fn sys_enter_unlink(ctx: TracePointContext) -> u32 {
    emit_fileop(&ctx, FILEOP_UNLINK, 0, uptr(&ctx, 0), core::ptr::null())
}

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let flag = arg::<u64>(&ctx, 2).unwrap_or(0) as u32;
    emit_fileop(&ctx, FILEOP_UNLINK, flag, uptr(&ctx, 1), core::ptr::null())
}

#[tracepoint]
pub fn sys_enter_rename(ctx: TracePointContext) -> u32 {
    emit_fileop(&ctx, FILEOP_RENAME, 0, uptr(&ctx, 0), uptr(&ctx, 1))
}

#[tracepoint]
pub fn sys_enter_renameat(ctx: TracePointContext) -> u32 {
    emit_fileop(&ctx, FILEOP_RENAME, 0, uptr(&ctx, 1), uptr(&ctx, 3))
}

#[tracepoint]
pub fn sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    let flags = arg::<u64>(&ctx, 4).unwrap_or(0) as u32;
    emit_fileop(&ctx, FILEOP_RENAME, flags, uptr(&ctx, 1), uptr(&ctx, 3))
}

#[tracepoint]
pub fn sys_enter_chmod(ctx: TracePointContext) -> u32 {
    let mode = arg::<u64>(&ctx, 1).unwrap_or(0) as u32;
    emit_fileop(&ctx, FILEOP_CHMOD, mode, uptr(&ctx, 0), core::ptr::null())
}

#[tracepoint]
pub fn sys_enter_fchmodat(ctx: TracePointContext) -> u32 {
    let mode = arg::<u64>(&ctx, 2).unwrap_or(0) as u32;
    emit_fileop(&ctx, FILEOP_CHMOD, mode, uptr(&ctx, 1), core::ptr::null())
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
        None => {
            dropped(KIND_CONNECT);
            return Ok(1);
        }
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
        None => {
            dropped(KIND_CONNECT);
            return Ok(1);
        }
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
// setuid / setgid family. `syscalls/sys_enter_*` tracepoints: argument
// layouts are stable on every architecture. (A kprobe on the
// `__x64_sys_setuid` wrapper receives `struct pt_regs *`, not the uid.)
// ---------------------------------------------------------------------------

fn emit_priv(ctx: &TracePointContext, op: u32, nargs: usize, gid: bool) -> u32 {
    let mut ids = [u32::MAX; 3];
    if nargs > 0 {
        ids[0] = arg::<u64>(ctx, 0).unwrap_or(u64::MAX) as u32;
    }
    if nargs > 1 {
        ids[1] = arg::<u64>(ctx, 1).unwrap_or(u64::MAX) as u32;
    }
    if nargs > 2 {
        ids[2] = arg::<u64>(ctx, 2).unwrap_or(u64::MAX) as u32;
    }
    let header = fill_header(ctx, KIND_SETUID);
    let ev = SetuidEvent {
        header,
        op,
        old_id: if gid { header.gid } else { header.uid },
        ids,
        _pad: 0,
    };
    let _ = PRIV_STASH.insert(&tid(), &ev, 0);
    0
}

/// Report the stashed uid/gid change if the syscall returned 0.
/// setfsuid/setfsgid return the previous id whether or not they changed
/// anything, so those are always reported (`any_ret`).
fn priv_exit(ctx: &TracePointContext, any_ret: bool) -> u32 {
    let ret: i64 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let t = tid();
    if ret == 0 || any_ret {
        if let Some(ev) = unsafe { PRIV_STASH.get(&t) } {
            if EVENTS.output(ev, 0).is_err() {
                dropped(KIND_SETUID);
            }
        }
    }
    let _ = PRIV_STASH.remove(&t);
    0
}

macro_rules! priv_hooks {
    ($($enter:ident, $exit:ident, $op:expr, $n:expr, $gid:expr, $any:expr;)*) => {$(
        #[tracepoint]
        pub fn $enter(ctx: TracePointContext) -> u32 {
            emit_priv(&ctx, $op, $n, $gid)
        }
        #[tracepoint]
        pub fn $exit(ctx: TracePointContext) -> u32 {
            priv_exit(&ctx, $any)
        }
    )*};
}

priv_hooks! {
    sys_enter_setuid, sys_exit_setuid, PRIV_SETUID, 1, false, false;
    sys_enter_setreuid, sys_exit_setreuid, PRIV_SETREUID, 2, false, false;
    sys_enter_setresuid, sys_exit_setresuid, PRIV_SETRESUID, 3, false, false;
    sys_enter_setfsuid, sys_exit_setfsuid, PRIV_SETFSUID, 1, false, true;
    sys_enter_setgid, sys_exit_setgid, PRIV_SETGID, 1, true, false;
    sys_enter_setregid, sys_exit_setregid, PRIV_SETREGID, 2, true, false;
    sys_enter_setresgid, sys_exit_setresgid, PRIV_SETRESGID, 3, true, false;
    sys_enter_setfsgid, sys_exit_setfsgid, PRIV_SETFSGID, 1, true, true;
}

// ---------------------------------------------------------------------------
// DNS
//
// The send/recv syscalls note their user buffer in a per-CPU slot (cheap:
// no hash update on every send). `udp_sendmsg` then decides whether the
// datagram goes to port 53 — from the kernel copy of the destination
// (`msg->msg_name`, the first field of `struct msghdr`) or, for a
// connected socket, `sk->__sk_common.skc_dport` (offset 12, unchanged
// since 2.6) — and emits the query with the bytes from the slot. The
// thread is then marked as waiting, and the replies it reads are emitted
// as answers. Userspace parses both and drops anything that is not DNS.
//
// Resolvers that send with write()/read() (Go's built-in resolver) are
// seen as a query to the server with no message bytes.
//
// User struct layouts (ABI-stable): msghdr { msg_name@0, msg_namelen@8,
// msg_iov@16, ... }, iovec { base@0, len@8 }; mmsghdr starts with msghdr.
// ---------------------------------------------------------------------------

const DNS_PORT_BE: u16 = 53u16.to_be();

#[inline(always)]
fn stash(slot: &PerCpuArray<UserBuf>, ptr: u64, len: u64) {
    if let Some(p) = slot.get_ptr_mut(0) {
        unsafe {
            (*p).tid = tid();
            (*p).ptr = ptr;
            (*p).len = len;
        }
    }
}

/// Port (network order) of a user sockaddr, or None.
#[inline(always)]
fn user_sockaddr_port(addr: u64) -> Option<u16> {
    if addr == 0 {
        return None;
    }
    unsafe { bpf_probe_read_user((addr + 2) as *const u16).ok() }
}

/// First iovec of a user msghdr: (base, len, msg_name).
#[inline(always)]
fn user_msghdr_iov(msg: u64) -> Option<(u64, u64, u64)> {
    if msg == 0 {
        return None;
    }
    unsafe {
        let name: u64 = bpf_probe_read_user(msg as *const u64).ok()?;
        let iov: u64 = bpf_probe_read_user((msg + 16) as *const u64).ok()?;
        if iov == 0 {
            return None;
        }
        let base: u64 = bpf_probe_read_user(iov as *const u64).ok()?;
        let len: u64 = bpf_probe_read_user((iov + 8) as *const u64).ok()?;
        Some((base, len, name))
    }
}

// sendto(fd, buff, len, flags, addr, addr_len)
#[tracepoint]
pub fn sys_enter_sendto(ctx: TracePointContext) -> u32 {
    let addr = arg::<u64>(&ctx, 4).unwrap_or(0);
    if let Some(port) = user_sockaddr_port(addr) {
        if port != DNS_PORT_BE {
            return 0;
        }
    }
    stash(&SEND_BUF, arg::<u64>(&ctx, 1).unwrap_or(0), arg::<u64>(&ctx, 2).unwrap_or(0));
    0
}

fn stash_msghdr(ctx: &TracePointContext) -> u32 {
    if let Some((base, len, name)) = user_msghdr_iov(arg::<u64>(ctx, 1).unwrap_or(0)) {
        if let Some(port) = user_sockaddr_port(name) {
            if port != DNS_PORT_BE {
                return 0;
            }
        }
        stash(&SEND_BUF, base, len);
    }
    0
}

// sendmsg(fd, msg, flags)
#[tracepoint]
pub fn sys_enter_sendmsg(ctx: TracePointContext) -> u32 {
    stash_msghdr(&ctx)
}

// sendmmsg(fd, mmsg, vlen, flags) — the first message is enough: glibc
// sends the A and AAAA queries for one name together.
#[tracepoint]
pub fn sys_enter_sendmmsg(ctx: TracePointContext) -> u32 {
    stash_msghdr(&ctx)
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KSockaddr {
    family: u16,
    port: u16,
    addr4: u32,
    _flow: u32,
    addr6: [u8; 16],
}

#[kprobe]
pub fn udp_sendmsg(ctx: ProbeContext) -> u32 {
    udp_send(&ctx).unwrap_or(1)
}

#[kprobe]
pub fn udpv6_sendmsg(ctx: ProbeContext) -> u32 {
    udp_send(&ctx).unwrap_or(1)
}

fn udp_send(ctx: &ProbeContext) -> Result<u32, i64> {
    let sk: u64 = ctx.arg(0).ok_or(1i64)?;
    let msg: u64 = ctx.arg(1).ok_or(1i64)?;
    let name: u64 = unsafe { bpf_probe_read_kernel(msg as *const u64)? };

    let mut family: u16 = 0;
    let mut daddr = [0u8; 16];
    let port: u16 = if name != 0 {
        let sa: KSockaddr = unsafe { bpf_probe_read_kernel(name as *const KSockaddr)? };
        family = sa.family;
        if family == 2 {
            daddr[..4].copy_from_slice(&sa.addr4.to_ne_bytes());
        } else if family == 10 {
            // sockaddr_in6: port@2, flowinfo@4, addr@8
            let a6: [u8; 16] = unsafe { bpf_probe_read_kernel((name + 8) as *const [u8; 16])? };
            daddr = a6;
        }
        sa.port
    } else {
        // Connected socket: skc_daddr@0 (v4), skc_dport@12.
        let p: u16 = unsafe { bpf_probe_read_kernel((sk + 12) as *const u16)? };
        let a: u32 = unsafe { bpf_probe_read_kernel(sk as *const u32)? };
        if a != 0 {
            family = 2;
            daddr[..4].copy_from_slice(&a.to_ne_bytes());
        }
        p
    };
    if port != DNS_PORT_BE {
        return Ok(0);
    }

    let t = tid();
    let mut entry = match EVENTS.reserve::<DnsEvent>(0) {
        Some(e) => e,
        None => {
            dropped(KIND_DNS);
            return Ok(1);
        }
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = fill_header(ctx, KIND_DNS);
        (*ev).direction = DNS_QUERY;
        (*ev).family = family;
        (*ev)._pad = [0; 6];
        (*ev).daddr = daddr;
        (*ev).len = 0;
        (*ev).data = [0u8; DNS_LEN];
        if let Some(b) = SEND_BUF.get_ptr_mut(0) {
            if (*b).tid == t && (*b).ptr != 0 {
                let mut n = (*b).len;
                if n > DNS_LEN as u64 {
                    n = DNS_LEN as u64;
                }
                if aya_ebpf::helpers::gen::bpf_probe_read_user(
                    (*ev).data.as_mut_ptr() as *mut _,
                    n as u32,
                    (*b).ptr as *const _,
                ) == 0
                {
                    (*ev).len = n as u32;
                }
                (*b).tid = 0;
            }
        }
    }
    entry.submit(0);

    let waiting = unsafe { DNS_WAIT.get(&t) }.copied().unwrap_or(0);
    let _ = DNS_WAIT.insert(&t, &(if waiting < 4 { waiting + 1 } else { 4 }), 0);
    Ok(0)
}

// recvfrom(fd, ubuf, size, flags, addr, addr_len)
#[tracepoint]
pub fn sys_enter_recvfrom(ctx: TracePointContext) -> u32 {
    if unsafe { DNS_WAIT.get(&tid()) }.is_none() {
        return 0;
    }
    stash(&RECV_BUF, arg::<u64>(&ctx, 1).unwrap_or(0), arg::<u64>(&ctx, 2).unwrap_or(0));
    0
}

// recvmsg(fd, msg, flags)
#[tracepoint]
pub fn sys_enter_recvmsg(ctx: TracePointContext) -> u32 {
    if unsafe { DNS_WAIT.get(&tid()) }.is_none() {
        return 0;
    }
    if let Some((base, len, _)) = user_msghdr_iov(arg::<u64>(&ctx, 1).unwrap_or(0)) {
        stash(&RECV_BUF, base, len);
    }
    0
}

#[tracepoint]
pub fn sys_exit_recvfrom(ctx: TracePointContext) -> u32 {
    recv_exit(&ctx).unwrap_or(1)
}

#[tracepoint]
pub fn sys_exit_recvmsg(ctx: TracePointContext) -> u32 {
    recv_exit(&ctx).unwrap_or(1)
}

fn recv_exit(ctx: &TracePointContext) -> Result<u32, i64> {
    let ret: i64 = unsafe { ctx.read_at(16)? };
    let t = tid();
    let b = match RECV_BUF.get_ptr_mut(0) {
        Some(b) => b,
        None => return Ok(0),
    };
    let (ptr, owner) = unsafe { ((*b).ptr, (*b).tid) };
    if owner != t || ptr == 0 {
        return Ok(0);
    }
    unsafe { (*b).tid = 0 };
    if ret <= 0 {
        return Ok(0);
    }
    let waiting = match unsafe { DNS_WAIT.get(&t) } {
        Some(w) => *w,
        None => return Ok(0),
    };
    if waiting <= 1 {
        let _ = DNS_WAIT.remove(&t);
    } else {
        let _ = DNS_WAIT.insert(&t, &(waiting - 1), 0);
    }

    let mut entry = match EVENTS.reserve::<DnsEvent>(0) {
        Some(e) => e,
        None => {
            dropped(KIND_DNS);
            return Ok(1);
        }
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = fill_header(ctx, KIND_DNS);
        (*ev).direction = DNS_ANSWER;
        (*ev).family = 0;
        (*ev)._pad = [0; 6];
        (*ev).daddr = [0u8; 16];
        (*ev).len = 0;
        (*ev).data = [0u8; DNS_LEN];
        let mut n = ret as u64;
        if n > DNS_LEN as u64 {
            n = DNS_LEN as u64;
        }
        if aya_ebpf::helpers::gen::bpf_probe_read_user(
            (*ev).data.as_mut_ptr() as *mut _,
            n as u32,
            ptr as *const _,
        ) == 0
        {
            (*ev).len = n as u32;
        }
    }
    entry.submit(0);
    Ok(0)
}

// ---------------------------------------------------------------------------
// Kernel operations: namespaces, mounts, ptrace, BPF loads, modules, memfd,
// capabilities and writable+executable memory.
// ---------------------------------------------------------------------------

fn emit_kernel(
    ctx: &TracePointContext,
    op: u32,
    args: [u64; 3],
    s1: *const u8,
    s2: *const u8,
    s3: *const u8,
) -> u32 {
    let header = fill_header(ctx, KIND_KERNEL);
    let mut entry = match EVENTS.reserve::<KernelEvent>(0) {
        Some(e) => e,
        None => {
            dropped(KIND_KERNEL);
            return 1;
        }
    };
    unsafe {
        let ev = entry.as_mut_ptr();
        (*ev).header = header;
        (*ev).op = op;
        (*ev)._pad = 0;
        (*ev).args = args;
        (*ev).s1 = [0u8; KSTR_LEN];
        (*ev).s2 = [0u8; KSTR_LEN];
        (*ev).s3 = [0u8; 32];
        if !s1.is_null() {
            let _ = bpf_probe_read_user_str_bytes(s1, &mut (&mut (*ev).s1)[..]);
        }
        if !s2.is_null() {
            let _ = bpf_probe_read_user_str_bytes(s2, &mut (&mut (*ev).s2)[..]);
        }
        if !s3.is_null() {
            let _ = bpf_probe_read_user_str_bytes(s3, &mut (&mut (*ev).s3)[..]);
        }
    }
    entry.submit(0);
    0
}

const NUL: *const u8 = core::ptr::null();

#[inline(always)]
fn a(ctx: &TracePointContext, n: usize) -> u64 {
    arg::<u64>(ctx, n).unwrap_or(0)
}

// setns(fd, nstype)
#[tracepoint]
pub fn sys_enter_setns(ctx: TracePointContext) -> u32 {
    emit_kernel(&ctx, KOP_SETNS, [a(&ctx, 0), a(&ctx, 1), 0], NUL, NUL, NUL)
}

// unshare(flags)
#[tracepoint]
pub fn sys_enter_unshare(ctx: TracePointContext) -> u32 {
    emit_kernel(&ctx, KOP_UNSHARE, [a(&ctx, 0), 0, 0], NUL, NUL, NUL)
}

// mount(dev_name, dir_name, type, flags, data)
#[tracepoint]
pub fn sys_enter_mount(ctx: TracePointContext) -> u32 {
    emit_kernel(
        &ctx,
        KOP_MOUNT,
        [a(&ctx, 3), 0, 0],
        uptr(&ctx, 0),
        uptr(&ctx, 1),
        uptr(&ctx, 2),
    )
}

// ptrace(request, pid, addr, data) — only requests that take control of
// or write into another process; PEEK/GETREGS floods during a debug
// session are left out.
#[tracepoint]
pub fn sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let req = a(&ctx, 0);
    // TRACEME, POKETEXT, POKEDATA, POKEUSER, SETREGS, ATTACH, SEIZE
    if !matches!(req, 0 | 4 | 5 | 6 | 13 | 16 | 0x4206) {
        return 0;
    }
    emit_kernel(&ctx, KOP_PTRACE, [req, a(&ctx, 1), 0], NUL, NUL, NUL)
}

// bpf(cmd, uattr, size) — program loads only (BPF_PROG_LOAD = 5). The
// program type is the first u32 of the attr.
#[tracepoint]
pub fn sys_enter_bpf(ctx: TracePointContext) -> u32 {
    if a(&ctx, 0) != 5 {
        return 0;
    }
    let attr = a(&ctx, 1);
    let prog_type: u32 = if attr != 0 {
        unsafe { bpf_probe_read_user(attr as *const u32) }.unwrap_or(0)
    } else {
        0
    };
    emit_kernel(&ctx, KOP_BPF_PROG_LOAD, [prog_type as u64, 0, 0], NUL, NUL, NUL)
}

// init_module(umod, len, uargs)
#[tracepoint]
pub fn sys_enter_init_module(ctx: TracePointContext) -> u32 {
    emit_kernel(&ctx, KOP_INIT_MODULE, [a(&ctx, 1), 0, 0], uptr(&ctx, 2), NUL, NUL)
}

// finit_module(fd, uargs, flags)
#[tracepoint]
pub fn sys_enter_finit_module(ctx: TracePointContext) -> u32 {
    emit_kernel(
        &ctx,
        KOP_FINIT_MODULE,
        [a(&ctx, 0), a(&ctx, 2), 0],
        uptr(&ctx, 1),
        NUL,
        NUL,
    )
}

// delete_module(name, flags)
#[tracepoint]
pub fn sys_enter_delete_module(ctx: TracePointContext) -> u32 {
    emit_kernel(&ctx, KOP_DELETE_MODULE, [a(&ctx, 1), 0, 0], uptr(&ctx, 0), NUL, NUL)
}

// memfd_create(uname, flags)
#[tracepoint]
pub fn sys_enter_memfd_create(ctx: TracePointContext) -> u32 {
    emit_kernel(&ctx, KOP_MEMFD_CREATE, [a(&ctx, 1), 0, 0], uptr(&ctx, 0), NUL, NUL)
}

// capset(header, data) — data is two __user_cap_data_struct
// { effective, permitted, inheritable } (u32 each) for 64-bit caps.
#[tracepoint]
pub fn sys_enter_capset(ctx: TracePointContext) -> u32 {
    let data = a(&ctx, 1);
    if data == 0 {
        return 0;
    }
    let read = |off: u64| -> u64 {
        unsafe { bpf_probe_read_user((data + off) as *const u32) }.unwrap_or(0) as u64
    };
    let effective = read(0) | (read(12) << 32);
    let permitted = read(4) | (read(16) << 32);
    emit_kernel(&ctx, KOP_CAPSET, [effective, permitted, 0], NUL, NUL, NUL)
}

const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const MAP_ANONYMOUS: u64 = 0x20;

/// Only the first writable+executable mapping per process: JIT runtimes
/// (JVM, V8, .NET) make many, and one is enough to know it happens.
#[inline(always)]
fn first_rwx() -> bool {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if unsafe { RWX_SEEN.get(&tgid) }.is_some() {
        return false;
    }
    let _ = RWX_SEEN.insert(&tgid, &1, 0);
    true
}

// mmap(addr, len, prot, flags, fd, off)
#[tracepoint]
pub fn sys_enter_mmap(ctx: TracePointContext) -> u32 {
    let prot = a(&ctx, 2);
    let flags = a(&ctx, 3);
    if prot & (PROT_WRITE | PROT_EXEC) != (PROT_WRITE | PROT_EXEC) || flags & MAP_ANONYMOUS == 0 {
        return 0;
    }
    if !first_rwx() {
        return 0;
    }
    emit_kernel(&ctx, KOP_RWX_MMAP, [prot, flags, a(&ctx, 1)], NUL, NUL, NUL)
}

// mprotect(start, len, prot)
#[tracepoint]
pub fn sys_enter_mprotect(ctx: TracePointContext) -> u32 {
    let prot = a(&ctx, 2);
    if prot & (PROT_WRITE | PROT_EXEC) != (PROT_WRITE | PROT_EXEC) {
        return 0;
    }
    if !first_rwx() {
        return 0;
    }
    emit_kernel(&ctx, KOP_RWX_MPROTECT, [prot, 0, a(&ctx, 1)], NUL, NUL, NUL)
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
    } else {
        dropped(KIND_EXIT);
    }
    let _ = RWX_SEEN.remove(&tgid);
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
