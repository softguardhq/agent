//! Sensor health the agent reports with every batch: which hooks are
//! attached, which could not be (and why), and how many events the kernel
//! dropped because the ring buffer was full.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{json, Value};

#[derive(Default)]
struct Stats {
    attached: Vec<String>,
    missing: BTreeMap<String, String>,
    dropped: BTreeMap<String, u64>,
}

static STATS: Mutex<Option<Stats>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Stats) -> R) -> R {
    let mut g = STATS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Stats::default))
}

pub fn hook_attached(name: &str) {
    with(|s| s.attached.push(name.to_string()));
}

pub fn hook_missing(name: &str, reason: &str) {
    with(|s| {
        s.missing
            .insert(name.to_string(), reason.chars().take(200).collect());
    });
}

/// Totals since the agent started, by event kind name.
pub fn set_dropped(totals: BTreeMap<String, u64>) {
    with(|s| s.dropped = totals);
}

pub fn snapshot() -> Option<Value> {
    let g = STATS.lock().unwrap_or_else(|e| e.into_inner());
    let s = g.as_ref()?;
    Some(json!({
        "hooks_attached": s.attached.len(),
        "hooks_missing": s.missing,
        "events_dropped": s.dropped,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reports_hooks_and_drops() {
        hook_attached("sys_enter_execve");
        hook_missing("sys_enter_rename", "tracepoint not found");
        let mut d = BTreeMap::new();
        d.insert("dns".to_string(), 3);
        set_dropped(d);
        let v = snapshot().unwrap();
        assert!(v["hooks_attached"].as_u64().unwrap() >= 1);
        assert_eq!(
            v["hooks_missing"]["sys_enter_rename"],
            "tracepoint not found"
        );
        assert_eq!(v["events_dropped"]["dns"], 3);
    }
}
