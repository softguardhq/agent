//! Drift: a container ran a program that is not part of its image.
//!
//! A container's root filesystem is an overlay: the image layers are
//! read-only (`lowerdir`) and everything written after the container started
//! lands in its writable layer (`upperdir`). If the executable a process runs
//! is present in the writable layer, it was added or modified after the
//! container started, so it did not come from the image.
//!
//! The writable layer is read from the root mount in `/proc/<pid>/mountinfo`,
//! which works the same for Docker (overlay2 or the containerd snapshotter),
//! containerd and CRI-O. The host filesystem is reached through
//! `/proc/1/root` (the agent runs in the host pid namespace).
//!
//! Programs on volumes and bind mounts are not in the overlay at all and are
//! never reported as drift.
//!
//! The kernel reports pids from the root pid namespace. When the agent's
//! `/proc` is in a nested one (no `--pid=host`, or a nested VM), those pids
//! name other processes or none, so a pid is only used after checking it
//! is in the event's cgroup; otherwise a live member of the cgroup (listed
//! in the agent's own pid namespace) is used for the mount table, and the
//! path the kernel captured at exec for the program.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(600);
const CACHE_MAX: usize = 4096;

pub struct Drift {
    proc_root: PathBuf,
    host_root: PathBuf,
    cgroup_root: PathBuf,
    /// Writable layer per container id. Misses are not cached: a
    /// container's first process (the runtime's init) runs before its root
    /// is switched to the overlay.
    upper: HashMap<String, (PathBuf, Instant)>,
}

impl Drift {
    pub fn new(
        proc_root: impl Into<PathBuf>,
        host_root: impl Into<PathBuf>,
        cgroup_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            proc_root: proc_root.into(),
            host_root: host_root.into(),
            cgroup_root: cgroup_root.into(),
            upper: HashMap::new(),
        }
    }

    /// Whether the program process `pid` (in container `container_id`,
    /// cgroup `cgroup`, relative to the cgroup root) just exec'd lives in
    /// the container's writable layer. `None` when that cannot be told.
    pub fn check(
        &mut self,
        pid: u32,
        container_id: &str,
        cgroup: &str,
        filename: Option<&str>,
    ) -> Option<bool> {
        let own = self.pid_in_cgroup(pid, cgroup);
        let Some(upper) = self.upper_dir(own.then_some(pid), container_id, cgroup) else {
            tracing::debug!(pid, container_id, own, "drift: no overlay root");
            return None;
        };
        let exe = own
            .then(|| std::fs::read_link(self.proc_root.join(pid.to_string()).join("exe")).ok())
            .flatten()
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| filename.filter(|f| f.starts_with('/')).map(str::to_string))?;
        // The program was deleted after it started: it is not in the image
        // any more either way (droppers delete themselves).
        if exe.ends_with(" (deleted)") {
            return Some(true);
        }
        if exe.contains("/../") || exe.contains("/./") {
            return None;
        }
        let in_upper =
            join_abs(&self.host_root, &upper).and_then(|u| join_abs(&u, Path::new(&exe)));
        let drift = in_upper
            .as_ref()
            .is_some_and(|p| p.symlink_metadata().is_ok());
        tracing::debug!(pid, %exe, drift, "drift: checked");
        Some(drift)
    }

    /// `pid` in the agent's /proc is a process of this cgroup.
    fn pid_in_cgroup(&self, pid: u32, cgroup: &str) -> bool {
        std::fs::read_to_string(self.proc_root.join(pid.to_string()).join("cgroup"))
            .ok()
            .and_then(|t| crate::workload::v2_path_from_cgroup_file(&t))
            .is_some_and(|p| p == cgroup)
    }

    fn upper_dir(&mut self, pid: Option<u32>, container_id: &str, cgroup: &str) -> Option<PathBuf> {
        if let Some((u, at)) = self.upper.get(container_id) {
            if at.elapsed() < CACHE_TTL {
                return Some(u.clone());
            }
        }
        let members = join_abs(&self.cgroup_root, Path::new(cgroup))
            .and_then(|d| std::fs::read_to_string(d.join("cgroup.procs")).ok())
            .unwrap_or_default();
        let candidates = pid.into_iter().chain(
            members
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .take(8),
        );
        let u = candidates.into_iter().find_map(|p: u32| {
            let m = std::fs::read_to_string(self.proc_root.join(p.to_string()).join("mountinfo"))
                .ok()?;
            root_upper_dir(&m)
        })?;
        if self.upper.len() >= CACHE_MAX {
            self.upper.retain(|_, (_, at)| at.elapsed() < CACHE_TTL);
        }
        self.upper
            .insert(container_id.to_string(), (u.clone(), Instant::now()));
        Some(u)
    }
}

/// `base` + absolute `p` (`/a` + `/b/c` = `/a/b/c`).
fn join_abs(base: &Path, p: &Path) -> Option<PathBuf> {
    let rel = p.strip_prefix("/").ok()?;
    Some(base.join(rel))
}

/// The `upperdir=` of the overlay mounted at `/`, from a mountinfo file.
///
/// Line format: `id parent major:minor root mountpoint options [optional...] - fstype source superoptions`.
pub fn root_upper_dir(mountinfo: &str) -> Option<PathBuf> {
    mountinfo.lines().rev().find_map(|line| {
        let (pre, post) = line.split_once(" - ")?;
        let mut f = pre.split(' ');
        let mountpoint = f.nth(4)?;
        if mountpoint != "/" {
            return None;
        }
        let mut p = post.splitn(3, ' ');
        if p.next()? != "overlay" {
            return None;
        }
        let opts = p.nth(1)?;
        opts.split(',')
            .find_map(|o| o.strip_prefix("upperdir="))
            .map(|u| PathBuf::from(unescape(u)))
    })
}

/// mountinfo escapes space, tab, newline and backslash as `\ooo`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..=i + 3].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTAINERD: &str = "\
1361 1360 0:22 / /sys ro,nosuid - sysfs sysfs ro
467 156 0:46 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/containerd/x/snapshots/1/fs:/var/lib/containerd/x/snapshots/2/fs,upperdir=/var/lib/containerd/x/snapshots/7793/fs,workdir=/var/lib/containerd/x/snapshots/7793/work,nouserxattr
468 467 0:49 / /proc rw,nosuid - proc proc rw
";

    #[test]
    fn finds_the_root_overlay_upper_dir() {
        assert_eq!(
            root_upper_dir(CONTAINERD),
            Some(PathBuf::from("/var/lib/containerd/x/snapshots/7793/fs"))
        );
        // Optional fields before the separator.
        let docker = "500 400 0:60 / / rw,relatime master:1 shared:2 - overlay overlay rw,lowerdir=/l,upperdir=/var/lib/docker/overlay2/ab\\040c/diff,workdir=/w\n";
        assert_eq!(
            root_upper_dir(docker),
            Some(PathBuf::from("/var/lib/docker/overlay2/ab c/diff"))
        );
        // A host process: root is ext4, no drift possible.
        assert_eq!(
            root_upper_dir("25 1 8:1 / / rw - ext4 /dev/sda1 rw\n"),
            None
        );
    }

    #[test]
    fn programs_in_the_writable_layer_are_drift() {
        let tmp = std::env::temp_dir().join(format!("sg-drift-{}", std::process::id()));
        let proc_root = tmp.join("proc");
        let host = tmp.join("host");
        let cg_root = tmp.join("cgroup");
        let cg = "/system.slice/docker-c1.scope";
        std::fs::create_dir_all(cg_root.join("system.slice/docker-c1.scope")).unwrap();
        let upper = "/snap/9/fs";
        let pid_dir = proc_root.join("4242");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("cgroup"), format!("0::{cg}\n")).unwrap();
        std::fs::write(
            pid_dir.join("mountinfo"),
            format!(
                "1 0 0:1 / / rw - overlay overlay rw,lowerdir=/l,upperdir={upper},workdir=/w\n"
            ),
        )
        .unwrap();
        std::fs::create_dir_all(host.join("snap/9/fs/tmp")).unwrap();
        std::fs::write(host.join("snap/9/fs/tmp/x"), b"").unwrap();

        let mut d = Drift::new(&proc_root, &host, &cg_root);
        // No exe link in the fake proc: falls back to the exec'd path.
        assert_eq!(d.check(4242, "c1", cg, Some("/tmp/x")), Some(true));
        assert_eq!(d.check(4242, "c1", cg, Some("/usr/bin/curl")), Some(false));
        assert_eq!(d.check(4242, "c1", cg, Some("curl")), None);
        assert_eq!(d.check(4242, "c1", cg, Some("/tmp/../tmp/x")), None);

        // Nested pid namespace: the kernel's pid (77) is not in this /proc,
        // but the cgroup lists a member (4242) whose mount table is readable.
        std::fs::write(
            cg_root.join("system.slice/docker-c1.scope/cgroup.procs"),
            "4242\n",
        )
        .unwrap();
        let mut d = Drift::new(&proc_root, &host, &cg_root);
        assert_eq!(d.check(77, "c1", cg, Some("/tmp/x")), Some(true));
        // A pid that exists but belongs to another cgroup is not trusted.
        std::fs::create_dir_all(proc_root.join("88")).unwrap();
        std::fs::write(
            proc_root.join("88/cgroup"),
            "0::/user.slice/session-1.scope\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("88/mountinfo"),
            "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        )
        .unwrap();
        let mut d = Drift::new(&proc_root, &host, &cg_root);
        assert_eq!(d.check(88, "c1", cg, Some("/tmp/x")), Some(true));
        // No member and no matching pid: unknown.
        let mut d = Drift::new(&proc_root, &host, &cg_root);
        assert_eq!(
            d.check(1, "c2", "/system.slice/docker-c2.scope", Some("/tmp/x")),
            None
        );
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
