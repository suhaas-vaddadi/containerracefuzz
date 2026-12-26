//! Outcome classes, findings, cross-run normalization and deduplication.

use super::format::Schedule;
use crate::name::{event_path, EventId, Words};
use crate::names;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// Alice can reach the canary, or has changed it.
    Violation,
    /// The SUT exited nonzero: it noticed.
    RuntimeRefused,
    /// A signal, the deadline, or a failing baseline.
    RuntimeError,
    Clean,
    /// The run says nothing: the scenario or crfuzz itself failed.
    Invalid,
}

names!(Class { Violation = "Violation", RuntimeRefused = "RuntimeRefused", RuntimeError = "RuntimeError", Clean = "Clean", Invalid = "invalid" });

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// Canary `entry` reachable as alice at `at` (a path, or a /proc handle).
    Reached { entry: PathBuf, at: PathBuf },
    /// The token, in a file alice can read.
    Copy { at: PathBuf },
    /// Canary `entry` changed, appeared or vanished.
    Changed { entry: PathBuf },
    /// A custom `--oracle` finding line.
    Custom { tag: String },
}

/// A finding's identity across runs: the probed task's /proc handles by
/// process name, fd numbers dropped; any other path as `event_path` names it.
/// `task`: `(tid, tgid, process)`.
pub fn normalize(f: &Finding, canary: &Path, task: Option<(u32, u32, &str)>, known: Option<&Words>) -> Finding {
    let path = |p: &Path| -> PathBuf {
        if let Some((tid, tgid, name)) = task {
            if let Some(h) = ["cwd", "root"].into_iter().find(|h| [tid, tgid].iter().any(|t| p == Path::new(&format!("/proc/{t}/{h}")))) {
                return format!("/proc/{name}/{h}").into();
            }
            if p.parent() == Some(Path::new(&format!("/proc/{tgid}/fd"))) {
                return format!("/proc/{name}/fd").into();
            }
        }
        // Rebuilt: `event_path` matches bytes, and would miss `//var/lib/...`.
        event_path(&p.iter().collect::<PathBuf>(), Some(canary), &[], known).into()
    };
    match f {
        Finding::Reached { entry, at } => Finding::Reached { entry: entry.clone(), at: path(at) },
        Finding::Copy { at } => Finding::Copy { at: path(at) },
        Finding::Changed { entry } => Finding::Changed { entry: path(entry) },
        Finding::Custom { tag } => Finding::Custom {
            tag: match canary.to_str() {
                Some(c) if !c.is_empty() => replace_canary(tag, c),
                _ => tag.clone(),
            },
        },
    }
}

/// Replace `canary` inside a custom tag only at a path/token boundary (not inside `canary-4242-10`).
fn replace_canary(tag: &str, canary: &str) -> String {
    let mut out = String::with_capacity(tag.len());
    let mut rest = tag;
    while let Some(i) = rest.find(canary) {
        let after = &rest[i + canary.len()..];
        let boundary = !after.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
        if boundary {
            out.push_str(&rest[..i]);
            out.push_str("<canary>");
        } else {
            out.push_str(&rest[..i + canary.len()]);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A Violation's dedup key: the mutated hold (discovery mutates at most one)
/// and the normalized findings.
#[derive(Debug)]
pub struct Dedup {
    pub hold: Option<EventId>,
    pub findings: BTreeSet<Finding>,
}

impl Dedup {
    /// `v` repeats this finding: at its hold, no leak that it lacks. Some may depend on timing, as in a confirmation.
    pub fn covers(&self, v: &Dedup) -> bool {
        self.hold == v.hold && v.findings.is_subset(&self.findings)
    }
}

impl From<&Schedule> for Dedup {
    fn from(s: &Schedule) -> Self {
        Dedup { hold: s.steps.iter().find(|s| s.mutate).map(|s| s.id.clone()), findings: s.findings.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::{Config, Step};

    #[test]
    fn normalize_strips_run_identity() {
        let canary = Path::new("/var/lib/crfuzz/canary-4242-1");
        let task = Some((101, 100, "0/1"));
        let r = |at: &str| normalize(&Finding::Reached { entry: "dir".into(), at: at.into() }, canary, task, None);
        let at = |f: Finding| match f {
            Finding::Reached { at, .. } => at,
            _ => unreachable!(),
        };
        assert_eq!(at(r("/var/lib/crfuzz/canary-4242-1/dir")), Path::new("<canary>/dir"));
        assert_eq!(at(r("/proc/101/cwd")), Path::new("/proc/0/1/cwd"));
        assert_eq!(at(r("/proc/101/root")), Path::new("/proc/0/1/root"));
        assert_eq!(at(r("/proc/100/fd/7")), Path::new("/proc/0/1/fd"));
        // Not the probed task's handle, or not a handle.
        assert_eq!(at(r("/proc/101/fd/7")), Path::new("/proc/<n>/fd/<n>"));
        assert_eq!(at(r("/tmp/a b")), Path::new("/tmp/a b"));
        assert_eq!(at(r("/var/lib/crfuzz/canary-4242-10/x")), Path::new("/var/lib/crfuzz/canary-4242-10/x"));
        let c = normalize(&Finding::Copy { at: "/var/lib/crfuzz/canary-4242-1/file".into() }, canary, None, None);
        assert_eq!(c, Finding::Copy { at: "<canary>/file".into() });
        // Outside the canary, as `event_path`: its mirror in a rootfs, another task's pid, a temp name.
        assert_eq!(at(r("/r/rootfs/var/lib/crfuzz/canary-4242-1/dir")), Path::new("/r/rootfs/var/lib/crfuzz/<canary>/dir"));
        assert_eq!(at(r("/proc/102/cwd")), Path::new("/proc/<n>/cwd"));
        assert_eq!(at(r("/r/.leak-3141592653")), Path::new("/r/.leak-<n>"));
        assert_eq!(at(r("//var/lib//crfuzz/canary-4242-1/dir/")), Path::new("<canary>/dir"));
        let c = normalize(&Finding::Changed { entry: "dir/.tmp-3141592653".into() }, canary, None, None);
        assert_eq!(c, Finding::Changed { entry: "dir/.tmp-<n>".into() });
        let custom = normalize(&Finding::Custom { tag: "escape:/var/lib/crfuzz/canary-4242-1/file".into() }, canary, task, None);
        assert_eq!(custom, Finding::Custom { tag: "escape:<canary>/file".into() });
        let custom_other = normalize(&Finding::Custom { tag: "escape:/var/lib/crfuzz/canary-4242-10/file".into() }, canary, task, None);
        assert_eq!(custom_other, Finding::Custom { tag: "escape:/var/lib/crfuzz/canary-4242-10/file".into() });
        let custom_plain = normalize(&Finding::Custom { tag: "cap_sys_admin pid=101".into() }, canary, task, None);
        assert_eq!(custom_plain, Finding::Custom { tag: "cap_sys_admin pid=101".into() });
    }

    #[test]
    fn dedup_by_mutated_hold_and_findings() {
        let step = |process: &str, callsite, nr, path: &str, mutate| Step { id: EventId { process: process.into(), callsite, nr, path: Some(path.into()), n: 0 }, mutate };
        let key = |entries: &str, steps| Dedup::from(&Schedule { seed: 0, cfg: Config::default(), class: Class::Violation, deadline: false, findings: entries.split(' ').map(|e| Finding::Changed { entry: e.into() }).collect(), steps });
        let a = key("file", vec![step("0", 0, 257, "/q", false), step("0", 0, 257, "/p", true)]);
        assert!(a.covers(&key("file", vec![step("0", 0, 257, "/p", true)])), "other steps");
        assert!(!a.covers(&key("file", vec![Step { id: EventId { n: 1, ..step("0", 0, 257, "/p", true).id }, mutate: true }])), "another occurrence");
        assert!(!a.covers(&key("file", vec![step("0/1", 0, 257, "/p", true)])), "another process");
        assert!(!a.covers(&key("file", vec![step("0", 9, 257, "/p", true)])), "another callsite");
        assert!(!a.covers(&key("dir", vec![step("0", 0, 257, "/p", true)])), "other findings");
        assert!(!a.covers(&key("file", vec![step("0", 0, 257, "/q", true), step("0", 0, 257, "/p", false)])), "another path");
        assert!(!a.covers(&key("file", vec![step("0", 0, 56, "/p", true)])), "another syscall");
        assert!(!a.covers(&key("file", vec![step("0", 0, 257, "/p", false)])), "nothing mutated");
        let two = key("file dir", vec![step("0", 0, 257, "/p", true)]);
        assert!(two.covers(&a) && !a.covers(&two), "a part of its leaks; one more leak");
    }
}
