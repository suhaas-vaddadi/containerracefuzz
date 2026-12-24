//! POS: seeded per-event priorities; release the max, redraw the ready events
//! that conflict with it.

use crate::name::{splitmix, EventId, Fnv};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `(dev, ino)` of a directory walked or of the target.
    Ino(u64, u64),
    /// `(dev, ino)` of a parent directory and one name in it.
    Name(u64, u64, OsString),
}

/// What resolving an event's paths touches; `writes` ⊆ `reads`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keys {
    pub reads: BTreeSet<Key>,
    pub writes: BTreeSet<Key>,
    /// Unknown footprint: conflicts with everything.
    pub all: bool,
}

impl Keys {
    pub fn conflicts(&self, other: &Keys) -> bool {
        self.all
            || other.all
            || !self.writes.is_disjoint(&other.reads)
            || !other.writes.is_disjoint(&self.reads)
    }
}

/// One run's names and priorities.
pub struct Pos {
    seed: u64,
    /// Events so far by the hash of their name up to `n`; a collision would only shift an `n`.
    seen: HashMap<u64, u32>,
    /// In the caller's order, each held event's priority, hash of its name up to `n`, and redraws.
    held: Vec<(u64, u64, u32)>,
}

impl Pos {
    pub fn new(seed: u64) -> Self {
        Self { seed, seen: HashMap::new(), held: Vec::new() }
    }

    /// Name a newly held event; call once per event, as it arrives.
    pub fn id(&mut self, process: &str, callsite: u64, nr: i64, path: Option<OsString>) -> EventId {
        let mut id = EventId { process: process.into(), callsite, nr, path, n: 0 };
        let name = self.hash(&id);
        let n = self.seen.entry(name).or_default();
        id.n = *n;
        *n += 1;
        self.held.push((draw(name, &[id.n, 0]), name, 0));
        id
    }

    /// Drop the `i`-th held event, released as occurrence `n`: the mutator's seed at its hold.
    pub fn release(&mut self, i: usize, n: u32) -> u64 {
        draw(self.held.remove(i).1, &[n])
    }

    fn hash(&self, id: &EventId) -> u64 {
        let mut h = Fnv::new(self.seed);
        h.write(&(id.process.len() as u64).to_le_bytes());
        h.write(id.process.as_bytes());
        h.write(&id.callsite.to_le_bytes());
        h.write(&id.nr.to_le_bytes());
        match &id.path {
            Some(p) => {
                h.write(&[1]);
                h.write(p.as_bytes());
            }
            None => h.write(&[0]),
        }
        h.0
    }

    /// Index of the event to release, redrawing those that conflict with it.
    /// `ready`: every held event, by arrival.
    pub fn pick<'a>(&mut self, ready: impl Iterator<Item = (&'a EventId, &'a Keys)> + Clone) -> Option<usize> {
        let (top, ((_, won), _)) = ready.clone().zip(&self.held).enumerate().max_by_key(|(_, ((id, _), h))| (h.0, Reverse(*id)))?;
        for (i, ((id, keys), (prio, name, redraws))) in ready.zip(&mut self.held).enumerate() {
            if i != top && keys.conflicts(won) {
                *redraws += 1;
                *prio = draw(*name, &[id.n, *redraws]);
            }
        }
        Some(top)
    }
}

/// From the seed and the event alone, never arrival order.
fn draw(name: u64, tail: &[u32]) -> u64 {
    let mut h = Fnv(name);
    tail.iter().for_each(|t| h.write(&t.to_le_bytes()));
    splitmix(h.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::{Divergence, Fixed, Step};

    const OPEN: i64 = 1;
    const RENAME: i64 = 2;
    const STAT: i64 = 3;

    /// A scripted thread: the syscalls it hits, in order.
    type Script = Vec<(i64, &'static str, Keys)>;

    fn keys(reads: &[u64], writes: &[u64]) -> Keys {
        let k = |s: &[u64]| s.iter().map(|&i| Key::Ino(0, i)).collect::<BTreeSet<_>>();
        let mut r = k(reads);
        r.extend(k(writes));
        Keys { reads: r, writes: k(writes), all: false }
    }

    /// Stub engine: every thread parks at its next syscall, so each frontier is
    /// complete; a thread released runs to its next one. Events of a frontier
    /// are handed to POS in the order `arrival(k)` gives for decision `k`.
    fn run(seed: u64, threads: &[Script], arrival: impl Fn(usize, &mut Vec<usize>)) -> Vec<EventId> {
        run_with(&mut Pos::new(seed), threads, arrival, |pos, r| Ok(pos.pick(r.iter().copied()))).unwrap()
    }

    /// `run` with the pick supplied (POS, or a fixed schedule); `pos` names events.
    fn run_with(
        pos: &mut Pos,
        threads: &[Script],
        arrival: impl Fn(usize, &mut Vec<usize>),
        mut pick: impl FnMut(&mut Pos, &[(&EventId, &Keys)]) -> Result<Option<usize>, Divergence>,
    ) -> Result<Vec<EventId>, Divergence> {
        let mut next = vec![0; threads.len()];
        // held: (thread, id), in arrival order.
        let mut held: Vec<(usize, EventId)> = Vec::new();
        let mut log = Vec::new();
        for k in 0.. {
            let mut newly: Vec<usize> = (0..threads.len())
                .filter(|&t| next[t] < threads[t].len() && !held.iter().any(|h| h.0 == t))
                .collect();
            arrival(k, &mut newly);
            for t in newly {
                let (nr, p, _) = &threads[t][next[t]];
                held.push((t, pos.id(&t.to_string(), 0, *nr, Some(p.into()))));
            }
            let ready: Vec<_> = held.iter().map(|(t, id)| (id, &threads[*t][next[*t]].2)).collect();
            let Some(i) = pick(pos, &ready)? else { break };
            let (t, id) = held.remove(i);
            assert_eq!(pos.release(i, id.n), draw(pos.hash(&id), &[id.n]));
            assert!(held.iter().zip(&pos.held).all(|((_, id), h)| h.1 == pos.hash(id) && h.0 == draw(h.1, &[id.n, h.2])));
            next[t] += 1;
            log.push(id);
        }
        Ok(log)
    }

    /// Two threads open `/f` (occurrence assignment depends on arrival), one
    /// read-only and one creating it, and a stat of `/f` conflicts with only
    /// the creator; a rename of a directory two others walk.
    fn threads() -> Vec<Script> {
        vec![
            vec![(OPEN, "/f", keys(&[1, 2], &[])), (OPEN, "/d/x", keys(&[1, 3, 4], &[])), (OPEN, "/g", keys(&[1, 5], &[]))],
            vec![(OPEN, "/f", keys(&[1], &[2])), (RENAME, "/d", keys(&[1], &[3, 6])), (OPEN, "/f", keys(&[1, 2], &[]))],
            vec![(OPEN, "/h", keys(&[1, 7], &[])), (OPEN, "/d/y", keys(&[1, 3, 8], &[]))],
            vec![(STAT, "/f", keys(&[1, 2], &[]))],
        ]
    }

    /// Every permutation of `v`.
    fn perms(v: Vec<usize>) -> Vec<Vec<usize>> {
        if v.len() <= 1 {
            return vec![v];
        }
        let mut out = Vec::new();
        for i in 0..v.len() {
            let mut rest = v.clone();
            let x = rest.remove(i);
            for mut p in perms(rest) {
                p.insert(0, x);
                out.push(p);
            }
        }
        out
    }

    /// Same seed ⇒ same sampled order, whatever order each
    /// frontier's events arrive in. Complete frontiers make that a total order,
    /// which implies the partial one.
    #[test]
    fn same_seed_same_order_across_arrival_permutations() {
        let ts = threads();
        let mut orders = BTreeSet::new();
        for seed in 0..32 {
            let base = run(seed, &ts, |_, _| {});
            assert_eq!(base.len(), 9);
            // Permute the first frontier exhaustively, later ones by a per-decision rotation.
            for p in perms(vec![0, 1, 2, 3]) {
                for rot in 0..4 {
                    let got = run(seed, &ts, |k, v| {
                        if k == 0 {
                            *v = p.clone();
                        } else if !v.is_empty() {
                            let r = (rot + k) % v.len();
                            v.rotate_left(r);
                        }
                    });
                    assert_eq!(got, base, "seed {seed}, first frontier {p:?}, rotation {rot}");
                }
            }
            orders.insert(base);
        }
        assert!(orders.len() > 1, "the seed never changed the order");
    }

    /// Random scripts over a small path pool, so threads often meet at one
    /// `(nr, path)`, with keys drawn per event: same-`(nr, path)` events with
    /// different keys (other flags, other cwd), which the fixed script lacks.
    #[test]
    fn same_seed_same_order_random_scripts() {
        let paths = ["/a", "/b", "/c"];
        for s in 0..300u64 {
            let mut r = s;
            let mut rand = |n: u64| {
                r = splitmix(r.wrapping_add(0x9e37_79b9_7f4a_7c15));
                r % n
            };
            let set = |rand: &mut dyn FnMut(u64) -> u64| (1..=6).filter(|_| rand(3) == 0).collect::<Vec<u64>>();
            let ts: Vec<Script> = (0..2 + rand(3))
                .map(|_| {
                    (0..1 + rand(4))
                        .map(|_| {
                            let (rd, wr) = (set(&mut rand), if rand(2) == 0 { set(&mut rand) } else { vec![] });
                            (if rand(4) == 0 { RENAME } else { OPEN }, paths[rand(3) as usize], keys(&rd, &wr))
                        })
                        .collect()
                })
                .collect();
            for seed in 0..4 {
                let base = run(seed, &ts, |_, _| {});
                for p in 1..5u64 {
                    // Shuffle every frontier's arrivals, differently per decision.
                    let got = run(seed, &ts, |k, v| {
                        let mut x = splitmix(p ^ (k as u64) << 8);
                        for i in (1..v.len()).rev() {
                            x = splitmix(x);
                            v.swap(i, (x % (i as u64 + 1)) as usize);
                        }
                    });
                    assert_eq!(got, base, "script {s}, seed {seed}, shuffle {p}: {ts:?}");
                }
            }
        }
    }

    #[test]
    fn redraw_only_conflicting() {
        let (a, b, c) = (keys(&[1, 3], &[]), keys(&[1], &[3]), keys(&[1, 9], &[]));
        assert!(a.conflicts(&b) && b.conflicts(&a));
        assert!(!a.conflicts(&c), "shared root is a read on both sides");
        assert!(!b.conflicts(&c));
        let unknown = Keys { all: true, ..Keys::default() };
        assert!(unknown.conflicts(&c) && c.conflicts(&unknown));

        let mut pos = Pos::new(7);
        let ids: Vec<EventId> = ["/a", "/b", "/c"].iter().map(|p| pos.id("0", 0, OPEN, Some(p.into()))).collect();
        let before: Vec<u64> = pos.held.iter().map(|h| h.0).collect();
        // Give the rebind to whichever event wins; one other walks what it renames.
        let top = (0..3).max_by_key(|&i| before[i]).unwrap();
        let k = |i| if i == top { &b } else if i == (top + 1) % 3 { &a } else { &c };
        let ready: Vec<_> = (0..3).map(|i| (&ids[i], k(i))).collect();
        assert_eq!(pos.pick(ready.iter().copied()), Some(top));
        let after: Vec<u64> = pos.held.iter().map(|h| h.0).collect();
        for i in 0..3 {
            let redrawn = i != top && ready[i].1.conflicts(ready[top].1);
            assert_eq!(before[i] != after[i], redrawn, "event {i}");
        }
    }

    #[test]
    fn occurrence_counts_per_process_callsite_syscall_and_path() {
        let mut pos = Pos::new(0);
        let p = || Some(OsString::from("/f"));
        assert_eq!(pos.id("0", 0, OPEN, p()).n, 0);
        assert_eq!(pos.id("0", 0, OPEN, p()).n, 1);
        assert_eq!(pos.id("0/0", 0, OPEN, p()).n, 0, "per process");
        assert_eq!(pos.id("0", 1, OPEN, p()).n, 0, "per callsite");
        assert_eq!(pos.id("0", 0, RENAME, p()).n, 0);
        assert_eq!(pos.id("0", 0, OPEN, None).n, 0);
        assert_eq!(pos.id("0", 0, OPEN, Some("/f/".into())).n, 0, "per raw path");
    }

    /// The fixed-schedule pick releases the recorded order whatever
    /// the seed and arrival order, and flags a schedule the run leaves.
    #[test]
    fn fixed_schedule_follows_and_diverges() {
        let ts = threads();
        let shuffle = |k: usize, v: &mut Vec<usize>| {
            v.reverse();
            if !v.is_empty() {
                let r = k % v.len();
                v.rotate_left(r);
            }
        };
        for seed in 0..8 {
            let log = run(seed, &ts, |_, _| {});
            let steps: Vec<Step> = log.iter().map(|id| Step { id: id.clone(), mutate: false }).collect();
            let replay = |steps: &[Step]| {
                let mut f = Fixed { steps, next: 0, checked: 0, deadline: false };
                // Another seed: only the naming comes from POS.
                let r = run_with(&mut Pos::new(seed + 100), &ts, shuffle, |_, r| {
                    let held: Vec<_> = r.iter().map(|(id, _)| (*id).clone()).collect();
                    f.pick(&held).map(|p| p.map(|p| p.0)).map_err(|e| Divergence { step: f.next, expected: e.cloned(), held })
                });
                r.and_then(|got| f.finish().map(|()| got))
            };
            assert_eq!(replay(&steps).unwrap(), log, "seed {seed}");
            // A step the run never offers (a callsite it never reaches; an
            // occurrence alone would match symmetrically): the frontier is
            // complete without it.
            let mut wrong = steps.clone();
            wrong[3].id.callsite = 9;
            let d = replay(&wrong).unwrap_err();
            assert_eq!((d.step, d.expected.as_ref()), (3, Some(&wrong[3].id)));
            assert!(!d.held.is_empty() && !d.held.contains(&wrong[3].id));
            // Held after the last step; the SUT ending before it.
            let d = replay(&steps[..5]).unwrap_err();
            assert_eq!((d.step, d.expected), (5, None));
            let mut long = steps.clone();
            long.push(steps[0].clone());
            let d = replay(&long).unwrap_err();
            assert_eq!((d.step, d.held.len()), (9, 0));
        }
    }
}
