//! Event structs shared between the kernel-side BPF programs and the
//! userspace loader. Everything here is `no_std` and `#[repr(C)]` so that
//! the layout is ABI-stable across the kernel ↔ user boundary.

#![no_std]

pub const TASK_COMM_LEN: usize = 16;
pub const FILENAME_LEN: usize = 256;
pub const PATH_LEN: usize = 512;

// Fixed-slot argv capture (commit R): the BPF verifier rejects variable-
// length writes into a single big buffer on older kernels. Splitting argv
// into a fixed grid of N slots × M bytes makes every write a compile-time
// constant offset, which the verifier handles cheaply.
//
// 16 args × 32 bytes = 512 bytes — same total as the old free-form buffer.
// Each slot holds a NUL-terminated string (truncated if longer than 31
// bytes); userspace recovers the strings by reading slot-by-slot until
// it hits an empty one or `args_count`.
pub const ARGS_MAX_SLOTS: usize = 16;
pub const ARGS_SLOT_LEN: usize = 32;

pub const KIND_EXECVE: u32 = 1;
pub const KIND_CONNECT: u32 = 2;
pub const KIND_OPENAT: u32 = 3;
pub const KIND_SETUID: u32 = 4;
/// A process (thread group) ended. Header only.
pub const KIND_EXIT: u32 = 5;
/// rename / unlink / chmod on a watched path.
pub const KIND_FILEOP: u32 = 6;
/// A DNS query sent or answer received (raw message bytes).
pub const KIND_DNS: u32 = 7;
/// Namespace, mount, ptrace, BPF, module, memfd, capability and
/// writable+executable memory operations.
pub const KIND_KERNEL: u32 = 8;

/// Number of slots in the `DROPS` per-CPU counter array (indexed by kind).
pub const DROP_SLOTS: u32 = 16;

// File operations (FileOpEvent.op).
pub const FILEOP_RENAME: u32 = 1;
pub const FILEOP_UNLINK: u32 = 2;
pub const FILEOP_CHMOD: u32 = 3;

// Kernel operations (KernelEvent.op).
pub const KOP_SETNS: u32 = 1;
pub const KOP_UNSHARE: u32 = 2;
pub const KOP_MOUNT: u32 = 3;
pub const KOP_PTRACE: u32 = 4;
pub const KOP_BPF_PROG_LOAD: u32 = 5;
pub const KOP_INIT_MODULE: u32 = 6;
pub const KOP_FINIT_MODULE: u32 = 7;
pub const KOP_DELETE_MODULE: u32 = 8;
pub const KOP_MEMFD_CREATE: u32 = 9;
pub const KOP_CAPSET: u32 = 10;
pub const KOP_RWX_MMAP: u32 = 11;
pub const KOP_RWX_MPROTECT: u32 = 12;

// Privilege operations (SetuidEvent.op).
pub const PRIV_SETUID: u32 = 1;
pub const PRIV_SETREUID: u32 = 2;
pub const PRIV_SETRESUID: u32 = 3;
pub const PRIV_SETFSUID: u32 = 4;
pub const PRIV_SETGID: u32 = 5;
pub const PRIV_SETREGID: u32 = 6;
pub const PRIV_SETRESGID: u32 = 7;
pub const PRIV_SETFSGID: u32 = 8;

/// Bytes of a DNS message captured (the classic UDP limit).
pub const DNS_LEN: usize = 512;
/// Watched-path trie value: report only opens for writing (renames,
/// unlinks and chmods are always reported). Without it, every open is.
pub const WATCH_WRITES_ONLY: u8 = 1;
/// open flags that mean "for writing": O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND.
pub const OPEN_WRITE_MASK: i32 = 0x1 | 0x2 | 0x40 | 0x200 | 0x400;

/// Bytes of each path in the watched-path trie key.
pub const TRIE_PATH_LEN: usize = 128;
/// Bytes of each string argument in a KernelEvent.
pub const KSTR_LEN: usize = 128;

// Indexes into the `CONFIG` array map. Userspace reads each tracepoint's
// `format` file at startup and writes the field offsets here, because the
// layouts move between kernels (sched_process_fork's child_pid is at 44 on
// 6.8 and at 20 on 7.x). An offset of 0 means "unknown": the hook bails.
pub const CFG_NEWTASK_PID_OFF: u32 = 0;
pub const CFG_NEWTASK_FLAGS_OFF: u32 = 1;
pub const CFG_MAX: u32 = 8;

/// `clone_flags` bit for a new thread in an existing thread group.
pub const CLONE_THREAD: u64 = 0x0001_0000;

/// What the kernel remembers about each live process, keyed by tgid in the
/// `PROCS` map. Times are CLOCK_BOOTTIME nanoseconds, the clock behind
/// `task_struct.start_boottime` and `/proc/<pid>/stat` field 22, so a
/// process seeded from /proc at agent start and one first seen at fork
/// agree once userspace rounds both to clock ticks.
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct ProcInfo {
    pub start_ns: u64,
    pub parent_start_ns: u64,
    pub ppid: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct EventHeader {
    pub kind: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    /// Parent tgid from the kernel's `PROCS` map; 0 when the process was
    /// not seen at fork and was not seeded (userspace falls back to /proc).
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// Process start, CLOCK_BOOTTIME ns. 0 when unknown.
    pub start_ns: u64,
    /// Parent's start, CLOCK_BOOTTIME ns. 0 when unknown.
    pub parent_start_ns: u64,
    /// cgroup v2 id of the task (the cgroup directory's inode number).
    pub cgroup_id: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExecveEvent {
    pub header: EventHeader,
    /// `execveat` flags (AT_EMPTY_PATH = 0x1000 means "run this fd", the
    /// fileless-exec pattern); 0 for `execve`.
    pub flags: u32,
    /// `execveat` directory fd; -100 (AT_FDCWD) for `execve`.
    pub dirfd: i32,
    pub filename: [u8; FILENAME_LEN],
    /// Fixed-slot argv. Each slot is NUL-terminated; entries past
    /// `args_count` are zero-padded. Use `args_count` instead of scanning
    /// for the first empty slot — argv[i] could legitimately be empty.
    pub args_slots: [[u8; ARGS_SLOT_LEN]; ARGS_MAX_SLOTS],
    pub args_count: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConnectEvent {
    pub header: EventHeader,
    pub family: u16,  // AF_INET = 2, AF_INET6 = 10
    pub protocol: u8, // IPPROTO_TCP = 6, IPPROTO_UDP = 17
    pub _pad: u8,
    pub saddr: [u8; 16], // v4 uses first 4 bytes, v6 uses all 16
    pub daddr: [u8; 16],
    pub sport: u16,
    pub dport: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct OpenatEvent {
    pub header: EventHeader,
    pub flags: i32,
    pub path: [u8; PATH_LEN],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SetuidEvent {
    pub header: EventHeader,
    /// One of the PRIV_* constants.
    pub op: u32,
    /// The caller's uid (or gid, for the gid calls) before the call.
    pub old_id: u32,
    /// Syscall arguments in order (real, effective, saved); u32::MAX means
    /// "unchanged" (-1) or "not an argument of this call".
    pub ids: [u32; 3],
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExitEvent {
    pub header: EventHeader,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct FileOpEvent {
    pub header: EventHeader,
    /// One of the FILEOP_* constants.
    pub op: u32,
    /// chmod mode; renameat2 / unlinkat flags.
    pub arg: u32,
    pub path: [u8; FILENAME_LEN],
    /// rename target.
    pub path2: [u8; FILENAME_LEN],
}

/// Direction of a DnsEvent.
pub const DNS_QUERY: u32 = 1;
pub const DNS_ANSWER: u32 = 2;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct DnsEvent {
    pub header: EventHeader,
    pub direction: u32,
    /// Bytes of `data` that hold the message (0 when the payload could not
    /// be read, e.g. a resolver that sends with write()).
    pub len: u32,
    pub family: u16,
    pub _pad: [u8; 6],
    /// Server address for a query (v4 in the first 4 bytes).
    pub daddr: [u8; 16],
    pub data: [u8; DNS_LEN],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct KernelEvent {
    pub header: EventHeader,
    /// One of the KOP_* constants.
    pub op: u32,
    pub _pad: u32,
    pub args: [u64; 3],
    pub s1: [u8; KSTR_LEN],
    pub s2: [u8; KSTR_LEN],
    pub s3: [u8; 32],
}

/// A user buffer seen at syscall entry, matched up later in the same
/// thread (per-CPU slot; `tid` guards against a migration in between).
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct UserBuf {
    pub tid: u32,
    pub _pad: u32,
    pub ptr: u64,
    pub len: u64,
}

// Plugin-friendly: future event types can add their own struct and
// reserve the next u32 kind constant here.
