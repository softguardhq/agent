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

#[repr(C)]
#[derive(Copy, Clone)]
pub struct EventHeader {
    pub kind: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; TASK_COMM_LEN],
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

// Plugin-friendly: future event types can add their own struct and
// reserve the next u32 kind constant here.
