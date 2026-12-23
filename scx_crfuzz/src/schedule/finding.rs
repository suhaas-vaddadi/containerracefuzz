//! Outcome classes, findings, cross-run normalization and deduplication.

use super::replay::Step;
use crate::names;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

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
}

fn uncanary(p: &Path, canary: &Path) -> Option<PathBuf> {
    p.strip_prefix(canary).ok().map(|rest| Path::new("<canary>").join(rest))
}

/// A finding's identity across runs: `<canary>`, the probed task's /proc
/// handles by process name, fd numbers dropped. `task`: `(tid, tgid, process)`.
pub fn normalize(f: &Finding, canary: &Path, task: Option<(u32, u32, &str)>) -> Finding {
    let at = |at: &Path| -> PathBuf {
        if let Some(p) = uncanary(at, canary) {
            return p;
        }
        let c: Vec<_> = at.components().collect();
        let n = |i: usize| match c.get(i) {
            Some(Component::Normal(s)) => s.to_str(),
            _ => None,
        };
        if let (Some((tid, tgid, name)), Some(Component::RootDir), Some("proc"), Some(pid)) = (task, c.first(), n(1), n(2).and_then(|s| s.parse::<u32>().ok())) {
            match (n(3), c.len()) {
                (Some(h @ ("cwd" | "root")), 4) if pid == tid => return format!("/proc/{name}/{h}").into(),
                (Some("fd"), 5) if pid == tgid => return format!("/proc/{name}/fd").into(),
                _ => {}
            }
        }
        at.into()
    };
    match f {
        Finding::Reached { entry, at: a } => Finding::Reached { entry: entry.clone(), at: at(a) },
        Finding::Copy { at: a } => Finding::Copy { at: at(a) },
        Finding::Changed { entry } => Finding::Changed { entry: entry.clone() },
    }
}

/// A finding's dedup key: guilty `(nr, path)` (None: needs more than one
/// hold) and normalized findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dedup {
    pub guilty: Option<(i64, Option<OsString>)>,
    pub findings: BTreeSet<Finding>,
}

impl Dedup {
    /// Same findings, and a mutation at the guilty hold.
    pub fn repeated_by(&self, findings: &BTreeSet<Finding>, steps: &[Step]) -> bool {
        *findings == self.findings
            && self.guilty.as_ref().map_or(true, |(nr, p)| steps.iter().any(|s| s.mutate && s.id.nr == *nr && s.id.path == *p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::EventId;

    fn ev(process: &str, path: &str) -> EventId {
        EventId { process: process.into(), callsite: 0, nr: 257, path: Some(path.into()), n: 0 }
    }

    #[test]
    fn normalize_strips_run_identity() {
        let canary = Path::new("/var/lib/crfuzz/canary-4242-1");
        let task = Some((101, 100, "0/1"));
        let r = |at: &str| normalize(&Finding::Reached { entry: "dir".into(), at: at.into() }, canary, task);
        let at = |f: Finding| match f {
            Finding::Reached { at, .. } => at,
            _ => unreachable!(),
        };
        assert_eq!(at(r("/var/lib/crfuzz/canary-4242-1/dir")), Path::new("<canary>/dir"));
        assert_eq!(at(r("/proc/101/cwd")), Path::new("/proc/0/1/cwd"));
        assert_eq!(at(r("/proc/101/root")), Path::new("/proc/0/1/root"));
        assert_eq!(at(r("/proc/100/fd/7")), Path::new("/proc/0/1/fd"));
        // Not the probed task's handle, or not a handle: as is.
        assert_eq!(at(r("/proc/102/cwd")), Path::new("/proc/102/cwd"));
        assert_eq!(at(r("/proc/101/fd/7")), Path::new("/proc/101/fd/7"));
        assert_eq!(at(r("/tmp/a b")), Path::new("/tmp/a b"));
        assert_eq!(at(r("/var/lib/crfuzz/canary-4242-10/x")), Path::new("/var/lib/crfuzz/canary-4242-10/x"));
        let c = normalize(&Finding::Copy { at: "/var/lib/crfuzz/canary-4242-1/file".into() }, canary, None);
        assert_eq!(c, Finding::Copy { at: "<canary>/file".into() });
    }

    #[test]
    fn repeat_needs_same_findings_and_guilty_mutated() {
        let f: BTreeSet<Finding> = [Finding::Changed { entry: "file".into() }].into();
        let g = ev("0", "/p");
        let key = Dedup { guilty: Some((g.nr, g.path.clone())), findings: f.clone() };
        // Another occurrence of the guilty hold still matches.
        let steps = |mutate: bool| vec![Step { id: ev("0", "/q"), mutate: true }, Step { id: EventId { n: 3, ..g.clone() }, mutate }];
        assert!(key.repeated_by(&f, &steps(true)));
        assert!(!key.repeated_by(&f, &steps(false)), "guilty hold not mutated");
        assert!(!key.repeated_by(&BTreeSet::new(), &steps(true)), "other findings");
        let sibling = vec![Step { id: EventId { callsite: 9, ..ev("0/1", "/p") }, mutate: true }];
        assert!(key.repeated_by(&f, &sibling), "any process, any callsite");
        assert!(!key.repeated_by(&f, &[Step { id: ev("0", "/q"), mutate: true }]), "another path");
        // Needs more than one hold: the findings alone.
        let multi = Dedup { guilty: None, ..key };
        assert!(multi.repeated_by(&f, &[]));
    }
}
