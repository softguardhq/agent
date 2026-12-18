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
//!   - `fentry/__sys_setuid`          — uid change
//!
//! Parent PID is intentionally not read here — userspace fills it from
//! `/proc/<pid>/status` in the enrichment pass. Doing it in kernel space
//! needs CO-RE field access on `task_struct.real_parent.tgid` which in
//! turn needs a generated `vmlinux.rs`. The userspace round-trip is
//! cheap enough for the event rates we expect in v1.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_probe_read_kernel, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{fentry, kprobe, map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::{FEntryContext, ProbeContext, TracePointContext},
    EbpfContext,
};
use softguard_agent_common::{
    ConnectEvent, EventHeader, ExecveEvent, OpenatEvent, SetuidEvent, ARGS_MAX_SLOTS,
    ARGS_SLOT_LEN, KIND_CONNECT, KIND_EXECVE, KIND_OPENAT, KIND_SETUID, PATH_LEN, TASK_COMM_LEN,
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

    EventHeader {
        kind,
        timestamp_ns: unsafe { bpf_ktime_get_ns() },
        pid,
        tgid,
        // ppid left 0 here — userspace /proc enrichment fills it.
        ppid: 0,
        uid,
        gid,
        comm,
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
/// `argv[N]`, the Nth user-pointer in the argument vector. A NULL
/// pointer (or a read error) stops the loop early.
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
        let mut count: u32 = 0;
        macro_rules! read_slot {
            ($i:expr) => {{
                let elem_ptr: *const *const u8 = argv_ptr.add($i);
                let user_ptr: *const u8 = match bpf_probe_read_user(elem_ptr) {
                    Ok(p) => p,
                    Err(_) => core::ptr::null(),
                };
                if !user_ptr.is_null() {
                    let _ = bpf_probe_read_user_str_bytes(
                        user_ptr,
                        &mut (&mut (*ev).args_slots[$i])[..],
                    );
                    count = $i as u32 + 1;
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

        // sin_addr is already big-endian; copy its 4 bytes into daddr[0..4].
        let ip = sa.sin_addr.to_be_bytes();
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
// We expose both an fentry (preferred, faster) and a kprobe (broader
// compat) handler. Userspace tries fentry first and falls back to the
// kprobe on kernels where the BTF type name isn't `__sys_setuid` (e.g.
// kernel 6+ on x86_64, where it's actually `__x64_sys_setuid`).
//
// Either way the first syscall arg is `uid_t uid` (the target uid).
// ---------------------------------------------------------------------------

#[fentry(function = "__sys_setuid")]
pub fn sys_setuid_fentry(ctx: FEntryContext) -> u32 {
    let new_uid: u32 = unsafe { ctx.arg(0) };
    emit_setuid(&ctx, new_uid)
}

#[kprobe]
pub fn sys_setuid_kprobe(ctx: ProbeContext) -> u32 {
    let new_uid: u32 = match ctx.arg(0) {
        Some(v) => v,
        None => return 1,
    };
    emit_setuid(&ctx, new_uid)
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
