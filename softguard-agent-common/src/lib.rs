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
    pub old_uid: u32,
    pub new_uid: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExitEvent {
    pub header: EventHeader,
}

// Plugin-friendly: future event types can add their own struct and
// reserve the next u32 kind constant here.
