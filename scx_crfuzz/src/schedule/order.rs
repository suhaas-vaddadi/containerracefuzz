//! Canonical representative of a run's conflict partial order.

use crate::name::EventId;
use crate::pos::{Key, Keys};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

const NONE: usize = usize::MAX;

#[derive(Clone, Copy)]
struct Node {
    waits: usize,
    seen: usize,
    head: usize,
}

/// Permutation of `0..log.len()` giving the canonical member of `log`'s
/// conflict partial order (ordered iff keys conflict; ties to the smallest
/// `(EventId, index)`). Mapping `i => log[i].0` yields `canonical(log)`.
/// No program-order edge: under M:N it would falsely order goroutines.
pub fn canonical_indices(log: &[(&EventId, &Keys)]) -> Vec<usize> {
    let n = log.len();
    if n <= 1 {
        return (0..n).collect();
    }
    let mut nodes = vec![Node { waits: 0, seen: NONE, head: NONE }; n];
    let mut edges: Vec<(usize, usize)> = Vec::with_capacity(n);
    let mut readers: Vec<(usize, usize)> = Vec::new();
    // Per-key `(epoch, last_write, readers_head)`; `epoch == last_all` avoids
    // O(capacity) `HashMap::clear()` scans on repeated `all` barriers.
    let mut keys: HashMap<&Key, (usize, usize, usize)> = HashMap::new();
    let mut last_all = NONE;

    let mut add = |i: usize, j: usize| {
        if nodes[i].seen != j {
            nodes[i].seen = j;
            nodes[j].waits += 1;
            let e = edges.len();
            edges.push((j, nodes[i].head));
            nodes[i].head = e;
        }
    };

    for (j, (_, k)) in log.iter().enumerate() {
        if k.all {
            let start = if last_all == NONE { 0 } else { last_all };
            for i in start..j {
                add(i, j);
            }
            last_all = j;
            // Every event < j now has a path to j, and every event > j will
            // depend on j (directly or via a later `all` barrier). `readers`
            // holds Copy tuples so `clear()` is O(1); `keys` resets lazily via
            // `epoch != last_all`.
            readers.clear();
        } else {
            if last_all != NONE {
                add(last_all, j);
            }
            let mut ws = k.writes.iter().peekable();
            for key in &k.reads {
                let is_write = ws.next_if_eq(&key).is_some();
                let (epoch, last_w, rhead) = keys.entry(key).or_insert((last_all, NONE, NONE));
                if *epoch != last_all {
                    *epoch = last_all;
                    *last_w = NONE;
                    *rhead = NONE;
                }
                if *last_w != NONE {
                    add(*last_w, j);
                }
                if is_write {
                    let mut r = *rhead;
                    while r != NONE {
                        let (i, next) = readers[r];
                        add(i, j);
                        r = next;
                    }
                    *rhead = NONE;
                    *last_w = j;
                } else {
                    let r = readers.len();
                    readers.push((j, *rhead));
                    *rhead = r;
                }
            }
            debug_assert!(ws.peek().is_none(), "writes must be a subset of reads");
        }
    }

    let mut ready: BinaryHeap<_> = (0..n)
        .filter(|&j| nodes[j].waits == 0)
        .map(|j| Reverse((log[j].0, j)))
        .collect();
    let mut out = Vec::with_capacity(n);
    while let Some(Reverse((_, i))) = ready.pop() {
        out.push(i);
        let mut e = nodes[i].head;
        while e != NONE {
            let (j, next) = edges[e];
            nodes[j].waits -= 1;
            if nodes[j].waits == 0 {
                ready.push(Reverse((log[j].0, j)));
            }
            e = next;
        }
    }
    out
}

/// A canonical member of the log's partial order (ordered iff keys conflict;
/// ties to the smallest `EventId`). Equal outputs, same order. No
/// program-order edge: under M:N it would falsely order goroutines.
pub fn canonical(log: &[(&EventId, &Keys)]) -> Vec<EventId> {
    canonical_indices(log).into_iter().map(|i| log[i].0.clone()).collect()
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

    #[test]
    fn canonical_edge_cases_and_multi_key() {
        let k_ino = |r: &[u64], w: &[u64]| {
            let s = |v: &[u64]| v.iter().map(|&i| Key::Ino(0, i)).collect::<BTreeSet<_>>();
            Keys { reads: s(r).union(&s(w)).cloned().collect(), writes: s(w), all: false }
        };
        let k_name = |r: &[&str], w: &[&str]| {
            let s = |v: &[&str]| v.iter().map(|&n| Key::Name(1, 2, n.into())).collect::<BTreeSet<_>>();
            Keys { reads: s(r).union(&s(w)).cloned().collect(), writes: s(w), all: false }
        };
        let all = Keys { all: true, ..Keys::default() };

        // Empty and single-element logs.
        assert!(canonical(&[]).is_empty());
        assert!(canonical_indices(&[]).is_empty());
        let a = ev("0", "/a");
        let ka = k_ino(&[1], &[]);
        assert_eq!(canonical(&[(&a, &ka)]), vec![a.clone()]);
        assert_eq!(canonical_indices(&[(&a, &ka)]), vec![0]);

        // Pure antichain in reverse order sorts by EventId.
        let (b, c, d) = (ev("0", "/b"), ev("0", "/c"), ev("0", "/d"));
        let empty = Keys::default();
        assert_eq!(
            canonical_indices(&[(&d, &empty), (&b, &empty), (&c, &empty), (&a, &empty)]),
            vec![3, 1, 2, 0]
        );

        // Consecutive `all` barriers and barrier at index 0 with stale keys.
        let kw = k_ino(&[], &[1]);
        assert_eq!(
            canonical_indices(&[(&d, &all), (&c, &ka), (&b, &all), (&a, &all), (&a, &kw)]),
            vec![0, 1, 2, 3, 4]
        );
        // `all` clears pre-barrier readers: post-barrier write still ordered after barrier.
        assert_eq!(
            canonical_indices(&[(&d, &ka), (&c, &all), (&b, &kw), (&a, &k_ino(&[2], &[]))]),
            vec![0, 1, 3, 2]
        );

        // W -> W chain with no intervening readers (tracked via `last_w`, not `readers`),
        // followed by W -> R and R -> W.
        assert_eq!(
            canonical_indices(&[(&d, &kw), (&c, &kw), (&b, &ka), (&a, &kw)]),
            vec![0, 1, 2, 3]
        );

        // Same key reused across multiple `all` barriers (`epoch != last_all` reset),
        // including `W -> all -> R` and trailing `all`.
        assert_eq!(
            canonical_indices(&[
                (&d, &kw),
                (&c, &all),
                (&b, &ka),
                (&a, &ka),
                (&d, &all),
                (&c, &kw),
                (&b, &ka),
                (&a, &all),
            ]),
            vec![0, 1, 3, 2, 4, 5, 6, 7]
        );

        // Duplicate EventId tie-breaking: independent equal IDs keep input index order.
        let k2 = k_ino(&[2], &[]);
        assert_eq!(
            canonical_indices(&[(&a, &ka), (&a, &k2), (&a, &empty)]),
            vec![0, 1, 2]
        );
        // Independent equal IDs where only index 0 unlocks a smaller ID `e0 < a`.
        let e0 = ev("0", "/0");
        assert_eq!(
            canonical_indices(&[(&a, &ka), (&a, &k2), (&e0, &kw)]),
            vec![0, 2, 1]
        );

        // Multiple shared keys between the same pair (i, j) must not double-count `waits[j]`.
        let k_multi_r = k_ino(&[1, 2, 3, 4], &[]);
        let k_multi_w = k_ino(&[], &[1, 2, 3, 4]);
        assert_eq!(
            canonical_indices(&[(&d, &k_multi_r), (&c, &k_multi_w), (&b, &k_multi_r), (&a, &k_multi_w)]),
            vec![0, 1, 2, 3]
        );

        // Key::Name distinguishes names under the same (dev, ino).
        let kn_ab = k_name(&["alpha", "beta"], &[]);
        let kn_w_alpha = k_name(&[], &["alpha"]);
        let kn_w_gamma = k_name(&[], &["gamma"]);
        assert_eq!(
            canonical_indices(&[(&c, &kn_ab), (&b, &kn_w_gamma), (&a, &kn_w_alpha)]),
            vec![1, 0, 2]
        );

        // Randomized multi-key (Ino + Name) fuzz against reference O(n^3) rescan.
        let rescan_idx = |log: &[(&EventId, &Keys)]| {
            let mut done = vec![false; log.len()];
            let mut out = Vec::with_capacity(log.len());
            while out.len() < log.len() {
                let j = (0..log.len())
                    .filter(|&j| !done[j] && (0..j).all(|i| done[i] || !log[i].1.conflicts(log[j].1)))
                    .min_by_key(|&j| log[j].0)
                    .unwrap();
                done[j] = true;
                out.push(j);
            }
            out
        };
        let pool = [
            Key::Ino(0, 1),
            Key::Ino(0, 2),
            Key::Ino(0, 3),
            Key::Ino(1, 1),
            Key::Name(0, 1, "foo".into()),
            Key::Name(0, 1, "bar".into()),
            Key::Name(0, 2, "foo".into()),
            Key::Name(0, 2, "baz".into()),
        ];
        let mut x = 0x517cc1b727220a95u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for case in 0..40usize {
            let len = (case * 7) % 90 + 1;
            let evs: Vec<(EventId, Keys)> = (0..len)
                .map(|_| {
                    let r = next();
                    let id = EventId {
                        process: format!("0/{}", r & 3),
                        callsite: (r >> 2) & 3,
                        nr: 257,
                        path: Some(format!("/p{}", (r >> 4) & 3).into()),
                        n: ((r >> 6) & 1) as u32,
                    };
                    let keys = if (r >> 8) & 15 == 0 {
                        Keys { all: true, ..Keys::default() }
                    } else {
                        let mut reads = BTreeSet::new();
                        let mut writes = BTreeSet::new();
                        let rmask = (r >> 12) & 0xff;
                        let wmask = (r >> 20) & 0xff;
                        for (bit, key) in pool.iter().enumerate() {
                            if (wmask >> bit) & 1 != 0 {
                                reads.insert(key.clone());
                                writes.insert(key.clone());
                            } else if (rmask >> bit) & 1 != 0 {
                                reads.insert(key.clone());
                            }
                        }
                        Keys { reads, writes, all: false }
                    };
                    (id, keys)
                })
                .collect();
            let log: Vec<_> = evs.iter().map(|(id, k)| (id, k)).collect();
            let got = canonical_indices(&log);
            let want = rescan_idx(&log);
            assert_eq!(got, want, "multi-key case {case}");
            let got_ids: Vec<EventId> = got.iter().map(|&i| log[i].0.clone()).collect();
            assert_eq!(canonical(&log), got_ids, "canonical wrapper mismatch case {case}");
        }
    }
}
