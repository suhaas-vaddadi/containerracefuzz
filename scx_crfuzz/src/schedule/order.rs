//! Canonical representative of a run's conflict partial order.

use crate::name::EventId;
use crate::pos::Keys;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

/// A canonical member of the log's partial order (ordered iff keys conflict;
/// ties to the smallest `EventId`). Equal outputs, same order. No
/// program-order edge: under M:N it would falsely order goroutines.
pub fn canonical(log: &[(&EventId, &Keys)]) -> Vec<EventId> {
    let mut after = vec![Vec::new(); log.len()];
    let mut waits = vec![0usize; log.len()];
    let mut last_all = None;
    let mut keys: BTreeMap<_, (Option<usize>, Vec<usize>)> = BTreeMap::new();
    for (j, (_, k)) in log.iter().enumerate() {
        debug_assert!(k.writes.is_subset(&k.reads));
        let mut pre: Vec<usize> = last_all.into_iter().collect();
        if k.all {
            pre.extend(last_all.map_or(0, |a| a + 1)..j);
            last_all = Some(j);
        } else {
            for key in &k.reads {
                let (w, rs) = keys.entry(key).or_default();
                pre.extend(*w);
                if k.writes.contains(key) {
                    pre.append(rs);
                    *w = Some(j);
                }
                rs.push(j);
            }
        }
        pre.sort_unstable();
        pre.dedup();
        waits[j] = pre.len();
        pre.into_iter().for_each(|i| after[i].push(j));
    }
    let mut ready: BinaryHeap<_> = (0..log.len()).filter(|&j| waits[j] == 0).map(|j| Reverse((log[j].0, j))).collect();
    let mut out = Vec::with_capacity(log.len());
    while let Some(Reverse((id, i))) = ready.pop() {
        out.push(id.clone());
        for &j in &after[i] {
            waits[j] -= 1;
            if waits[j] == 0 {
                ready.push(Reverse((log[j].0, j)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pos::Key;
    use std::collections::BTreeSet;

    fn ev(process: &str, path: &str) -> EventId {
        EventId { process: process.into(), callsite: 0, nr: 257, path: Some(path.into()), n: 0 }
    }

    #[test]
    fn canonical_partial_order() {
        let k = |r: &[u64], w: &[u64]| {
            let s = |v: &[u64]| v.iter().map(|&i| Key::Ino(0, i)).collect::<BTreeSet<_>>();
            Keys { reads: s(r).union(&s(w)).cloned().collect(), writes: s(w), all: false }
        };
        let (a, b, c, d) = (ev("0", "/a"), ev("0/1", "/b"), ev("0/2", "/a"), ev("0", "/z"));
        let (ka, kb, kw) = (k(&[1], &[]), k(&[2], &[]), k(&[], &[1]));
        let order = |log: &[(&EventId, &Keys)]| canonical(log);
        // Independent: swapping them is the same partial order.
        assert_eq!(order(&[(&b, &kb), (&a, &ka)]), order(&[(&a, &ka), (&b, &kb)]));
        // Conflicting (c rebinds what a reads): a different one.
        assert_ne!(order(&[(&c, &kw), (&a, &ka)]), order(&[(&a, &ka), (&c, &kw)]));
        // Same process, independent keys: the same one (its events are in
        // program order in every feasible run).
        assert_eq!(order(&[(&d, &kb), (&a, &ka)]), order(&[(&a, &ka), (&d, &kb)]));
        // `all` conflicts with everything.
        let all = Keys { all: true, ..Keys::default() };
        assert_ne!(order(&[(&b, &all), (&a, &ka)]), order(&[(&a, &ka), (&b, &all)]));
    }

    #[test]
    fn canonical_matches_rescan() {
        // The old O(n³) rescan: the smallest ready decision, each step.
        let rescan = |log: &[(&EventId, &Keys)]| {
            let before = |i: usize, j: usize| log[i].1.conflicts(log[j].1);
            let mut done = vec![false; log.len()];
            let mut out = Vec::new();
            while out.len() < log.len() {
                let j = (0..log.len()).filter(|&j| !done[j] && (0..j).all(|i| done[i] || !before(i, j))).min_by_key(|&j| log[j].0).unwrap();
                done[j] = true;
                out.push(log[j].0.clone());
            }
            out
        };
        // Deterministic jumbles: 1 to 4 processes, 4 inodes, some writes, some
        // `all` (most, when skewed), and ids that often repeat (the tie-break).
        let mut x = 0x9e3779b97f4a7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for case in 0..60u64 {
            let (procs, alls) = (case % 4 + 1, if case % 3 == 0 { 12 } else { 1 });
            let evs: Vec<(EventId, Keys)> = (0..case * 5)
                .map(|_| {
                    let r = next();
                    let id = EventId { process: format!("0/{}", r % procs), callsite: 0, nr: 257, path: Some(format!("/p{}", r >> 8 & 1).into()), n: (r >> 12 & 1) as u32 };
                    let (a, b) = (Key::Ino(0, r >> 16 & 3), Key::Ino(0, r >> 20 & 3));
                    let keys = match r >> 24 & 15 {
                        n if n < alls => Keys { all: true, ..Keys::default() },
                        12.. => Keys { reads: [a.clone(), b].into(), writes: [a].into(), all: false },
                        _ => Keys { reads: [a, b].into(), ..Keys::default() },
                    };
                    (id, keys)
                })
                .collect();
            let log: Vec<_> = evs.iter().map(|(id, k)| (id, k)).collect();
            assert_eq!(canonical(&log), rescan(&log), "case {case}");
        }
    }
}
