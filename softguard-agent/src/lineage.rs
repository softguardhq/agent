//! Process lineage: a userspace table of every live process, keyed by tgid,
//! that gives each one a stable **exec id** and lets any event carry its
//! full ancestry.
//!
//! The kernel keeps the authoritative parent links in the `PROCS` map
//! (see the eBPF crate) and stamps them on every event header, so lineage
//! survives processes that exit before userspace could read `/proc`. This
//! table adds what the kernel does not keep: names, binaries and argv, and
//! the walk up the tree.
//!
//! Exec id: `<boot id prefix>-<tgid>-<start ticks>`. Start ticks are the
//! process start in clock ticks since boot, the unit of `/proc/<pid>/stat`
//! field 22. Kernel start times (CLOCK_BOOTTIME ns) are floored to ticks so
//! a process seeded from /proc and one first seen at fork get the same id.
//! A pid is never reused within one tick, and the boot id separates reboots
//! and hosts, so the id is unique per tenant.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;

/// How long an exited process stays in the table, for events that arrive
/// after its exit (ring-buffer order is per CPU) and for its children's
/// ancestry.
const EXITED_TTL: Duration = Duration::from_secs(120);
/// Deepest ancestry sent with an event. Real trees are 5–10 deep
/// (systemd → containerd → shim → entrypoint → app → shell → tool).
pub const MAX_ANCESTRY: usize = 16;

/// What the kernel told us about the process on an event.
#[derive(Debug, Clone, Default)]
pub struct KernelView {
    pub tgid: u32,
    pub ppid: u32,
    pub start_ns: u64,
    pub parent_start_ns: u64,
    pub comm: Option<String>,
}

/// One process as read from `/proc/<pid>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcSnapshot {
    pub ppid: u32,
    pub start_ticks: u64,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub cmdline: Option<Vec<String>>,
}

/// Where the table reads processes it did not see start. Real agents use
/// [`ProcFs`]; tests use a fake.
pub trait ProcSource {
    fn read(&self, pid: u32) -> Option<ProcSnapshot>;
    fn pids(&self) -> Vec<u32>;
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Ancestor {
    pub exec_id: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Proc {
    pub tgid: u32,
    pub start_ticks: u64,
    pub ppid: u32,
    /// 0 when unknown (parent started before the agent and was not seeded).
    pub parent_start_ticks: u64,
    pub name: Option<String>,
    pub binary: Option<String>,
    pub args: Option<Vec<String>>,
    exited_at: Option<Instant>,
}

/// Everything an event needs to say about its process's place in the tree.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub exec_id: String,
    pub parent_exec_id: Option<String>,
    pub ppid: Option<u32>,
    pub start_time: DateTime<Utc>,
    pub name: Option<String>,
    pub binary: Option<String>,
    pub args: Option<Vec<String>>,
    /// Set the first time a process is reported in this agent run, and on
    /// every exec. Nearest ancestor first. `None` once already announced,
    /// so the ingest learns each chain once instead of on every event.
    pub ancestry: Option<Vec<Ancestor>>,
}

pub struct Lineage<S: ProcSource> {
    source: S,
    boot_prefix: String,
    tick_ns: u64,
    boot_epoch: DateTime<Utc>,
    procs: HashMap<u32, Proc>,
    announced: HashSet<String>,
    last_gc: Instant,
}

impl<S: ProcSource> Lineage<S> {
    pub fn new(source: S, boot_id: &str, tick_hz: u64, boot_epoch: DateTime<Utc>) -> Self {
        let boot_prefix: String = boot_id.chars().filter(|c| *c != '-').take(8).collect();
        Self {
            source,
            boot_prefix: if boot_prefix.is_empty() {
                "00000000".into()
            } else {
                boot_prefix
            },
            tick_ns: 1_000_000_000 / tick_hz.max(1),
            boot_epoch,
            procs: HashMap::new(),
            announced: HashSet::new(),
            last_gc: Instant::now(),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.procs.len()
    }

    fn ticks(&self, ns: u64) -> u64 {
        ns / self.tick_ns
    }

    pub fn exec_id(&self, tgid: u32, start_ticks: u64) -> String {
        format!("{}-{}-{}", self.boot_prefix, tgid, start_ticks)
    }

    /// Load every process currently in /proc. Returns `(tgid, ProcInfo-ish)`
    /// tuples for the caller to copy into the kernel `PROCS` map, start
    /// times in CLOCK_BOOTTIME ns.
    pub fn seed(&mut self) -> Vec<(u32, u32, u64, u64)> {
        for pid in self.source.pids() {
            if let Some(snap) = self.source.read(pid) {
                self.insert_snapshot(pid, snap);
            }
        }
        // Second pass: parent start times, now that every parent is loaded.
        let starts: HashMap<u32, u64> = self
            .procs
            .iter()
            .map(|(pid, p)| (*pid, p.start_ticks))
            .collect();
        for p in self.procs.values_mut() {
            p.parent_start_ticks = starts.get(&p.ppid).copied().unwrap_or(0);
        }
        self.procs
            .values()
            .map(|p| {
                (
                    p.tgid,
                    p.ppid,
                    p.start_ticks * self.tick_ns,
                    p.parent_start_ticks * self.tick_ns,
                )
            })
            .collect()
    }

    fn insert_snapshot(&mut self, pid: u32, snap: ProcSnapshot) -> &mut Proc {
        let parent_start_ticks = self
            .procs
            .get(&snap.ppid)
            .map(|p| p.start_ticks)
            .unwrap_or(0);
        self.procs.insert(
            pid,
            Proc {
                tgid: pid,
                start_ticks: snap.start_ticks,
                ppid: snap.ppid,
                parent_start_ticks,
                name: snap.comm,
                binary: snap.exe,
                args: snap.cmdline,
                exited_at: None,
            },
        );
        self.procs.get_mut(&pid).expect("just inserted")
    }

    /// Make sure the table has a current entry for the process behind an
    /// event, creating or refreshing it from the kernel view and /proc.
    fn ensure(&mut self, k: &KernelView) {
        let kernel_ticks = (k.start_ns != 0).then(|| self.ticks(k.start_ns));
        let stale = match (self.procs.get(&k.tgid), kernel_ticks) {
            (None, _) => true,
            // Same pid, different start: the old process is gone and the
            // pid was reused.
            (Some(p), Some(t)) => p.start_ticks != t,
            (Some(_), None) => false,
        };
        if stale {
            let snap = self.source.read(k.tgid).filter(|s| match kernel_ticks {
                Some(t) => s.start_ticks == t,
                None => true,
            });
            match snap {
                Some(s) => {
                    self.insert_snapshot(k.tgid, s);
                }
                None => {
                    // Gone from /proc already (short-lived): build the entry
                    // from the kernel view alone.
                    let start_ticks = kernel_ticks.unwrap_or(0);
                    self.procs.insert(
                        k.tgid,
                        Proc {
                            tgid: k.tgid,
                            start_ticks,
                            ppid: k.ppid,
                            parent_start_ticks: 0,
                            name: k.comm.clone(),
                            binary: None,
                            args: None,
                            exited_at: None,
                        },
                    );
                }
            }
        }
        let tick_ns = self.tick_ns;
        let p = self.procs.get_mut(&k.tgid).expect("ensured");
        // The kernel's parent link wins over /proc: it was recorded at fork,
        // before any reparenting to init or a subreaper.
        if k.ppid != 0 {
            p.ppid = k.ppid;
            if k.parent_start_ns != 0 {
                p.parent_start_ticks = k.parent_start_ns / tick_ns;
            }
        }
        if p.name.is_none() {
            p.name = k.comm.clone();
        }
    }

    /// Resolve an event's process. Call [`Lineage::on_exec`] first for exec
    /// events so the new binary is recorded.
    pub fn resolve(&mut self, k: &KernelView) -> Resolved {
        self.ensure(k);
        let p = self.procs.get(&k.tgid).expect("ensured").clone();
        let exec_id = self.exec_id(p.tgid, p.start_ticks);
        let parent_exec_id = self.parent_exec_id(&p);
        let ancestry = if self.announced.insert(exec_id.clone()) {
            Some(self.ancestry(k.tgid))
        } else {
            None
        };
        // runc's init stages (runc:[0:PARENT], [1:CHILD], [2:INIT]) set up a
        // container and then exec its entrypoint in the same process. When
        // the table first read this pid from /proc after that exec, the entry
        // names the entrypoint, but the kernel says the event came from runc
        // before it. Trust the kernel's name and drop the image details that
        // belong to the later program.
        let runc_stage = k
            .comm
            .as_deref()
            .filter(|c| c.starts_with("runc:[") && p.name.as_deref() != Some(*c));
        let (name, binary, args) = match runc_stage {
            Some(c) => (Some(c.to_string()), None, None),
            None => (p.name, p.binary, p.args),
        };
        Resolved {
            exec_id,
            parent_exec_id,
            ppid: (p.ppid != 0).then_some(p.ppid),
            start_time: self.boot_epoch
                + chrono::Duration::nanoseconds((p.start_ticks * self.tick_ns) as i64),
            name,
            binary,
            args,
            ancestry,
        }
    }

    fn parent_exec_id(&self, p: &Proc) -> Option<String> {
        if p.ppid == 0 {
            return None;
        }
        let start = if p.parent_start_ticks != 0 {
            p.parent_start_ticks
        } else {
            self.procs.get(&p.ppid)?.start_ticks
        };
        Some(self.exec_id(p.ppid, start))
    }

    /// Record a new program image. The exec id does not change across
    /// execve; the binary, argv and name do. Re-announce so the ingest sees
    /// the new binary on this process's row.
    pub fn on_exec(&mut self, k: &KernelView, binary: Option<String>, args: Option<Vec<String>>) {
        self.ensure(k);
        let tick_id = {
            let p = self.procs.get(&k.tgid).expect("ensured");
            self.exec_id(p.tgid, p.start_ticks)
        };
        let p = self.procs.get_mut(&k.tgid).expect("ensured");
        if binary.is_some() {
            p.name = binary
                .as_deref()
                .and_then(|b| b.rsplit('/').next())
                .map(|s| s.chars().take(15).collect());
            p.binary = binary;
        }
        if args.is_some() {
            p.args = args;
        }
        self.announced.remove(&tick_id);
    }

    pub fn on_exit(&mut self, tgid: u32) {
        if let Some(p) = self.procs.get_mut(&tgid) {
            p.exited_at = Some(Instant::now());
        }
        self.maybe_gc();
    }

    /// Nearest ancestor first, stopping at pid 1 (or 0), at a parent the
    /// table does not know, at a pid reused since (start mismatch), or at
    /// [`MAX_ANCESTRY`].
    pub fn ancestry(&self, tgid: u32) -> Vec<Ancestor> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let Some(mut cur) = self.procs.get(&tgid) else {
            return out;
        };
        while out.len() < MAX_ANCESTRY && cur.ppid != 0 && seen.insert(cur.tgid) {
            let Some(parent) = self.procs.get(&cur.ppid) else {
                break;
            };
            if cur.parent_start_ticks != 0 && parent.start_ticks != cur.parent_start_ticks {
                break;
            }
            out.push(Ancestor {
                exec_id: self.exec_id(parent.tgid, parent.start_ticks),
                pid: parent.tgid,
                name: parent.name.clone(),
                binary: parent.binary.clone(),
            });
            if parent.tgid <= 1 {
                break;
            }
            cur = parent;
        }
        out
    }

    fn maybe_gc(&mut self) {
        if self.last_gc.elapsed() < Duration::from_secs(10) {
            return;
        }
        self.last_gc = Instant::now();
        let dead: Vec<(u32, String)> = self
            .procs
            .values()
            .filter(|p| p.exited_at.is_some_and(|t| t.elapsed() > EXITED_TTL))
            .map(|p| (p.tgid, self.exec_id(p.tgid, p.start_ticks)))
            .collect();
        for (pid, id) in dead {
            self.procs.remove(&pid);
            self.announced.remove(&id);
        }
    }

    #[cfg(test)]
    fn force_gc(&mut self) {
        self.last_gc = Instant::now() - Duration::from_secs(60);
        self.maybe_gc();
    }
}

// ---------------------------------------------------------------------------
// /proc
// ---------------------------------------------------------------------------

pub struct ProcFs;

impl ProcSource for ProcFs {
    fn read(&self, pid: u32) -> Option<ProcSnapshot> {
        let base = std::path::PathBuf::from(format!("/proc/{pid}"));
        let stat = std::fs::read_to_string(base.join("stat")).ok()?;
        let (comm, ppid, start_ticks) = parse_stat(&stat)?;
        let cmdline = std::fs::read(base.join("cmdline")).ok().and_then(|raw| {
            let v: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            (!v.is_empty()).then_some(v)
        });
        let exe = std::fs::read_link(base.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        Some(ProcSnapshot {
            ppid,
            start_ticks,
            comm: Some(comm),
            exe,
            cmdline,
        })
    }

    fn pids(&self) -> Vec<u32> {
        std::fs::read_dir("/proc")
            .map(|rd| {
                rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// `(comm, ppid, starttime)` from `/proc/<pid>/stat`. comm is in parens and
/// may itself contain spaces or `)`, so split on the last `)`.
pub fn parse_stat(stat: &str) -> Option<(String, u32, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    // rest[0] is field 3 (state); ppid is field 4, starttime field 22.
    let ppid = rest.get(1)?.parse().ok()?;
    let start = rest.get(19)?.parse().ok()?;
    Some((comm, ppid, start))
}

/// `/proc/sys/kernel/random/boot_id`, random per boot.
pub fn read_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Wall-clock time of boot, from `/proc/uptime` (centisecond precision).
pub fn read_boot_epoch() -> DateTime<Utc> {
    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);
    Utc::now() - chrono::Duration::milliseconds((uptime * 1000.0) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeProc(RefCell<HashMap<u32, ProcSnapshot>>);

    impl FakeProc {
        fn add(&self, pid: u32, ppid: u32, start: u64, exe: &str) {
            self.0.borrow_mut().insert(
                pid,
                ProcSnapshot {
                    ppid,
                    start_ticks: start,
                    comm: Some(exe.rsplit('/').next().unwrap().to_string()),
                    exe: Some(exe.to_string()),
                    cmdline: Some(vec![exe.to_string()]),
                },
            );
        }
        fn kill(&self, pid: u32) {
            self.0.borrow_mut().remove(&pid);
        }
    }

    impl ProcSource for &FakeProc {
        fn read(&self, pid: u32) -> Option<ProcSnapshot> {
            self.0.borrow().get(&pid).cloned()
        }
        fn pids(&self) -> Vec<u32> {
            self.0.borrow().keys().copied().collect()
        }
    }

    const TICK: u64 = 10_000_000; // 100 Hz

    fn table(fake: &FakeProc) -> Lineage<&FakeProc> {
        Lineage::new(
            fake,
            "8f2c1a9e-0000-4000-8000-000000000000",
            100,
            Utc::now(),
        )
    }

    fn host(fake: &FakeProc) {
        fake.add(1, 0, 1, "/usr/lib/systemd/systemd");
        fake.add(500, 1, 300, "/usr/bin/containerd");
        fake.add(900, 500, 4_000, "/usr/bin/containerd-shim-runc-v2");
        fake.add(950, 900, 4_010, "/usr/bin/java");
    }

    #[test]
    fn parses_stat_with_awkward_comm() {
        let line = "4242 (my (odd) prog) S 17 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 50 18446744073709551615";
        assert_eq!(parse_stat(line), Some(("my (odd) prog".into(), 17, 98765)));
    }

    #[test]
    fn seeds_from_proc_with_parent_starts() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        let seeded = t.seed();
        let java = seeded.iter().find(|s| s.0 == 950).unwrap();
        assert_eq!(*java, (950, 900, 4_010 * TICK, 4_000 * TICK));
    }

    #[test]
    fn short_lived_child_gets_ancestry_from_kernel_view() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        // java forks sh (exec'd, then gone from /proc before we look).
        let sh = KernelView {
            tgid: 1200,
            ppid: 950,
            start_ns: 5_000 * TICK + 123_456,
            parent_start_ns: 4_010 * TICK,
            comm: Some("java".into()),
        };
        t.on_exec(
            &sh,
            Some("/bin/sh".into()),
            Some(vec!["sh".into(), "-c".into(), "id".into()]),
        );
        let r = t.resolve(&sh);
        assert_eq!(r.exec_id, "8f2c1a9e-1200-5000");
        assert_eq!(r.parent_exec_id.as_deref(), Some("8f2c1a9e-950-4010"));
        assert_eq!(r.binary.as_deref(), Some("/bin/sh"));
        assert_eq!(r.name.as_deref(), Some("sh"));
        let chain: Vec<u32> = r.ancestry.unwrap().iter().map(|a| a.pid).collect();
        assert_eq!(chain, vec![950, 900, 500, 1]);
    }

    #[test]
    fn runc_init_events_are_not_named_after_the_entrypoint() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        // By the time the table reads pid 950 from /proc it already runs the
        // entrypoint (java); the event itself came from runc's init stage.
        let k = KernelView {
            tgid: 950,
            ppid: 900,
            start_ns: 4_010 * TICK,
            parent_start_ns: 4_000 * TICK,
            comm: Some("runc:[2:INIT]".into()),
        };
        let r = t.resolve(&k);
        assert_eq!(r.name.as_deref(), Some("runc:[2:INIT]"));
        assert_eq!(r.binary, None);
        assert_eq!(r.args, None);
        // Later events from the same process, now the entrypoint, keep the
        // entry's details.
        let later = KernelView {
            comm: Some("java".into()),
            ..k
        };
        let r = t.resolve(&later);
        assert_eq!(r.name.as_deref(), Some("java"));
        assert!(r.binary.is_some());
    }

    #[test]
    fn ancestry_is_sent_once_then_again_after_exec() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        let k = KernelView {
            tgid: 950,
            ppid: 900,
            start_ns: 4_010 * TICK,
            parent_start_ns: 4_000 * TICK,
            comm: None,
        };
        assert!(t.resolve(&k).ancestry.is_some());
        assert!(t.resolve(&k).ancestry.is_none());
        t.on_exec(&k, Some("/usr/bin/java".into()), None);
        assert!(t.resolve(&k).ancestry.is_some());
    }

    #[test]
    fn reused_pid_is_a_new_process() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        fake.kill(950);
        fake.add(950, 1, 9_000, "/usr/bin/nginx");
        let k = KernelView {
            tgid: 950,
            ppid: 1,
            start_ns: 9_000 * TICK,
            parent_start_ns: TICK,
            comm: None,
        };
        let r = t.resolve(&k);
        assert_eq!(r.exec_id, "8f2c1a9e-950-9000");
        assert_eq!(r.binary.as_deref(), Some("/usr/bin/nginx"));
        assert_eq!(r.parent_exec_id.as_deref(), Some("8f2c1a9e-1-1"));
    }

    #[test]
    fn ancestry_stops_at_reused_parent_pid() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        // Child claims a parent 950 that started at 7000, but the table's
        // 950 started at 4010: the real parent is gone and the pid reused.
        let k = KernelView {
            tgid: 1300,
            ppid: 950,
            start_ns: 8_000 * TICK,
            parent_start_ns: 7_000 * TICK,
            comm: Some("x".into()),
        };
        let r = t.resolve(&k);
        assert_eq!(r.parent_exec_id.as_deref(), Some("8f2c1a9e-950-7000"));
        assert!(r.ancestry.unwrap().is_empty());
    }

    #[test]
    fn exited_processes_age_out() {
        let fake = FakeProc::default();
        host(&fake);
        let mut t = table(&fake);
        t.seed();
        let k = KernelView {
            tgid: 1400,
            ppid: 950,
            start_ns: 6_000 * TICK,
            parent_start_ns: 4_010 * TICK,
            comm: Some("curl".into()),
        };
        t.resolve(&k);
        let before = t.len();
        t.on_exit(1400);
        t.force_gc();
        assert_eq!(t.len(), before, "kept for EXITED_TTL after exit");
        t.procs.get_mut(&1400).unwrap().exited_at = Some(Instant::now() - EXITED_TTL * 2);
        t.force_gc();
        assert_eq!(t.len(), before - 1);
    }
}
