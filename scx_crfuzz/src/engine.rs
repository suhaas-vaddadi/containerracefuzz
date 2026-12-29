//! The run loop: wait for a frontier, pick (POS or a replayed schedule), fire
//! the mutator, release; with a judge, probe at the final hold.

use crate::backend::{Advance, Backend, Event};
use crate::name::{self, EventId, Words};
use crate::oracle::{Alice, Canary, Finding};
use crate::pos::{Key, Keys, Pos};
use crate::schedule::{self, Divergence, Fixed, Step};
use crate::sensor::{wait_frontier, Frontier};
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Well under sched_ext's 30 s watchdog.
const MUTATOR_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a frontier may stay incomplete before deciding anyway.
const LIMIT: Duration = Duration::from_millis(200);

/// How far the clock moves per decision over an incomplete frontier: what runs may wait for
/// another thread's sleep of some microseconds, as Go's sweeper does while the world is being
/// stopped. No more, as what a longer timeout bounds may be held.
const TICK: Duration = Duration::from_millis(1);

/// How long a replay waits for its next step past a complete frontier (its
/// thread may be asleep in an unwatched syscall).
const LATE: Duration = Duration::from_secs(1);

/// One decision.
#[derive(Clone, PartialEq, Eq)]
pub struct Decision {
    pub id: EventId,
    pub keys: Keys,
    /// Resolved final name/inode keys of the syscall's path(s), for Check→Use ranking.
    pub tail: Vec<Key>,
    /// Stack frames behind the callsite (1 outside Go).
    pub frames: u32,
    /// Decided at `LIMIT` over an incomplete frontier.
    pub partial: bool,
    /// A thread was asleep on a timer here; looked up in unmutated runs only.
    pub sleepers: bool,
    /// The mutator fired here: its exit status, or why it has none.
    pub mutation: Option<Result<ExitStatus, String>>,
}

impl std::fmt::Debug for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let mut d = f.debug_struct("Decision");
        d.field("id", &self.id).field("frames", &self.frames).field("partial", &self.partial);
        d.field("sleepers", &self.sleepers).field("mutation", &self.mutation).finish()
    }
}

pub fn project(log: &[Decision]) -> Vec<Step> {
    log.iter().map(|d| Step { id: d.id.clone(), mutate: d.mutation.is_some() }).collect()
}

pub struct Replay<'a> {
    pub fixed: Fixed<'a>,
    /// Minimization: mutate at this step alone, tolerating divergence past it.
    /// None (confirmation): every recorded mutation, no divergence.
    pub only: Option<usize>,
    pub diverged: Option<Divergence>,
}

impl Replay<'_> {
    fn left(&mut self, d: Divergence) -> Option<Divergence> {
        if schedule::tolerated(self.only, &d) {
            self.diverged = Some(d);
            return None;
        }
        Some(d)
    }
}

pub struct Judge<'a> {
    pub canary: &'a Canary,
    pub alice: Alice,
    pub oracle: Option<&'a Path>,
    /// As `name::event_path` takes it.
    pub known: Option<&'a Words>,
    /// None: nothing was probed.
    pub reached: Option<Vec<Finding>>,
    /// The probed `(tid, tgid, process)`.
    pub task: Option<(u32, u32, String)>,
    /// Either probe ran (even if the root never reached `exit_group`).
    pub probed: bool,
    /// The probe ran from the run's deadline path (`timed_out`).
    pub timed_out: bool,
}

/// How a run ended; an `Err` from `run` means it says nothing.
#[derive(Debug)]
pub enum End {
    Exited,
    /// Still running at the deadline: `RuntimeError`, not invalid.
    Deadline,
    Interrupted,
    Diverged(Divergence),
    /// Alice got past the canary gate; the caller judges whether the SUT opened it.
    SelfCheck,
}

static STOP: AtomicBool = AtomicBool::new(false);

pub fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// The first SIGINT/SIGTERM sets `stopped()`; a second kills. A SIGHUP sets it too, unless `nohup`
/// has it ignored: the target has no terminal, so its end would not reach it.
pub fn stop_on_signals() {
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
        }
    }
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        for sig in [libc::SIGINT, libc::SIGTERM] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
        if libc::signal(libc::SIGHUP, sa.sa_sigaction) == libc::SIG_IGN {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
        }
    }
}

/// Probe for what the root's `exit_group` came too early to show. False: the self-check failed.
fn probe_rest<B: Backend>(be: &mut B, j: &mut Judge) -> Result<bool> {
    j.probed = true;
    let rest = match be.probe_rest(&j.alice, j.canary, j.oracle, MUTATOR_TIMEOUT) {
        // What the final hold already found still counts.
        Err(e) if j.reached.as_ref().is_some_and(|r| !r.is_empty()) => {
            eprintln!("{e:#}");
            return Ok(true);
        }
        r => r?,
    };
    let Some(rest) = rest else { return Ok(false) };
    let reached = j.reached.get_or_insert_default();
    reached.extend(rest);
    reached.sort();
    reached.dedup();
    Ok(true)
}

/// A daemon may outlive the root, or a root die without its `exit_group`: the tree still runs, but its files stay.
fn timed_out<B: Backend>(be: &mut B, judge: Option<&mut Judge>) -> Result<End> {
    let ok = judge.map_or(Ok(true), |j| {
        j.timed_out = true;
        probe_rest(be, j)
    })?;
    Ok(if ok { End::Deadline } else { End::SelfCheck })
}

/// Surface a deferred `jail_exit` oracle error unless the built-in canary (or an earlier probe)
/// already recorded findings; if it did, log the error and preserve the findings.
fn finish_jail_err(end: End, judge: Option<&Judge>, jail_err: Option<anyhow::Error>) -> Result<End> {
    if let Some(e) = jail_err {
        if matches!(end, End::Exited | End::Deadline) {
            if judge.is_some_and(|j| j.reached.as_ref().is_some_and(|r| !r.is_empty())) {
                eprintln!("{e:#}");
            } else {
                return Err(e);
            }
        }
    }
    Ok(end)
}

/// Run the SUT until it exits, appending each decision to `log`. With a
/// `mutator`, fire it at the hold `target`; a replay fires where its schedule says.
/// With a `judge`, mutate as alice and probe the root's `exit_group`.
#[allow(clippy::too_many_arguments)]
pub fn run<B: Backend>(
    be: &mut B,
    pos: &mut Pos,
    dirs: &[PathBuf],
    mutator: Option<&Path>,
    target: Option<&EventId>,
    mut replay: Option<&mut Replay>,
    mut judge: Option<&mut Judge>,
    deadline: Instant,
    log: &mut Vec<Decision>,
) -> Result<End> {
    let root = be.root_pid();
    if let Some(j) = &judge {
        be.judge(&j.alice, j.canary, j.oracle.is_some());
    }
    let vbudget = deadline.saturating_duration_since(Instant::now());
    let mut held: Vec<Event> = Vec::new();
    let mut ids: Vec<EventId> = Vec::new();
    // Replaying: when the next step was first missing.
    let mut late: Option<Instant> = None;
    // The last frontier was left as it was.
    let mut idle = false;
    // The last decision mutated.
    let mut mutated = false;
    // First oracle error from a `jail_exit` probe; deferred so the run still reaches built-in canary probes.
    let mut jail_err: Option<anyhow::Error> = None;
    loop {
        if stopped() {
            return Ok(End::Interrupted);
        }
        let complete = match wait_frontier(be, &mut held, deadline.min(Instant::now() + LIMIT), idle)? {
            Frontier::Exited => {
                if let Some(j) = judge.as_deref_mut() {
                    if !probe_rest(be, j)? {
                        return Ok(End::SelfCheck);
                    }
                }
                let left = replay.filter(|r| r.diverged.is_none()).and_then(|r| r.fixed.finish().err().and_then(|d| r.left(d)));
                return finish_jail_err(left.map_or(End::Exited, End::Diverged), judge.as_deref(), jail_err);
            }
            f => f == Frontier::Complete,
        };
        idle = true;
        // After the wait: never pick from a frontier cut short by the deadline.
        if Instant::now() >= deadline {
            let end = timed_out(be, judge.as_deref_mut())?;
            return finish_jail_err(end, judge.as_deref(), jail_err);
        }
        let (canary, known) = judge.as_deref().map_or((None, None), |j| (Some(j.canary.dir.as_path()), j.known));
        // Keys from before a mutation are stale. Only now: what was let go then has come to rest.
        if std::mem::take(&mut mutated) {
            held[..ids.len()].iter_mut().for_each(|e| be.rekey(e));
        }
        ids.extend(held[ids.len()..].iter().map(|e| {
            let path = e.path.as_deref().map(|p| name::event_path(p, canary, dirs, known));
            pos.id(&e.process, e.callsite, e.nr, path)
        }));
        // What a thread was held at never runs once the target has killed it: no decision, no step.
        for i in (0..held.len()).rev() {
            if !be.alive(&held[i]) {
                held.remove(i);
                ids.remove(i);
                pos.release(i, 0);
                if let Some(r) = replay.as_deref_mut() {
                    r.fixed.checked = 0;
                }
            }
        }
        if !complete && !held.is_empty() {
            be.advance_clock(TICK, vbudget)?;
        }
        if be.gated() {
            bail!("POS decision under a tree hold");
        }
        // Replaying: the recorded step, under its name (a symmetric stand-in takes it).
        let (mut pick, mut fire) = (None, None);
        if let Some(r) = replay.as_deref_mut() {
            if r.diverged.is_none() {
                match r.fixed.pick(&ids) {
                    Ok(p) => {
                        if let Some((i, s)) = p {
                            fire = Some(r.fixed.steps[s].mutate && r.only.map_or(true, |k| k == s));
                            ids[i].n = r.fixed.steps[s].id.n;
                            late = None;
                        }
                        pick = Some(p.map(|p| p.0));
                    }
                    Err(expected) => {
                        // `PastDeadline` is no reason to give up: a timer is not all a step can wait for.
                        if complete && expected.is_some() && be.advance_clock(Duration::MAX, vbudget)? == Advance::Woke {
                            (idle, late) = (false, None);
                            continue;
                        }
                        if expected.is_some() && late.get_or_insert_with(Instant::now).elapsed() < LATE {
                            continue;
                        }
                        if let Some(d) = r.left(Divergence { step: r.fixed.next, expected: expected.cloned(), held: ids.clone() }) {
                            return Ok(End::Diverged(d));
                        }
                    }
                }
            }
            if r.diverged.is_some() {
                fire = Some(false);
            }
        }
        let pick = pick.unwrap_or_else(|| pos.pick(ids.iter().zip(held.iter().map(|e| &e.keys))));
        let Some(i) = pick else {
            // Advance even after `LIMIT` (`!complete`) when nothing is held: e.g. a Go
            // worker parked in `stealWork` on `g0` can hold a P while another thread spins
            // waiting for STW.
            if held.is_empty() {
                // While something runs, virtual time must not outrun real time,
                // or a timeout overtakes the work it bounds.
                let step = if complete { Duration::MAX } else { LIMIT };
                match be.advance_clock(step, vbudget)? {
                    Advance::Woke => idle = false,
                    Advance::PastDeadline => {
                        let end = timed_out(be, judge.as_deref_mut())?;
                        return finish_jail_err(end, judge.as_deref(), jail_err);
                    }
                    Advance::None => {}
                }
            }
            continue;
        };
        let (mut ev, id) = (held.remove(i), ids.remove(i));
        let seed = pos.release(i, id.n);
        let hit = target == Some(&id);
        let sleepers = mutator.is_none() && be.sleepers();
        log.push(Decision { id, keys: std::mem::take(&mut ev.keys), tail: std::mem::take(&mut ev.tail), frames: ev.frames, partial: !complete, sleepers, mutation: None });
        let judged = judge.as_deref().map(|j| (&j.alice, j.canary));
        mutated = match mutator {
            Some(prog) if ev.path.is_some() && fire.unwrap_or(hit) => {
                let r = be.mutate(&ev, prog, judged, seed, MUTATOR_TIMEOUT);
                // None: the self-check failed and ends the run; any error is a primitive failure.
                let ended = matches!(r, Ok(None));
                log.last_mut().expect("pushed above").mutation = Some(match r {
                    Ok(Some(status)) => Ok(status),
                    Ok(None) => Err("self-check: alice's credentials are not stopped by the canary gate".into()),
                    Err(e) => Err(format!("{e:#}")),
                });
                if ended {
                    if be.gated() {
                        be.ungate_tree()?;
                    }
                    return Ok(End::SelfCheck);
                }
                true
            }
            _ => false,
        };
        // The final hold (root's exit_group), or a jailed task's exit_group when --oracle is set.
        let probe = match judge.as_deref_mut() {
            Some(j) if ev.nr == libc::SYS_exit_group && ev.tgid == root => {
                j.probed = true;
                j.task = Some((ev.tid, ev.tgid, ev.process.clone()));
                Some((true, be.probe(&ev, &j.alice, j.canary, j.oracle, MUTATOR_TIMEOUT)))
            }
            Some(j) if ev.nr == libc::SYS_exit_group && ev.jailed && j.oracle.is_some() => {
                Some((false, be.probe_oracle(&ev, &j.alice, j.canary, j.oracle.unwrap(), MUTATOR_TIMEOUT).map(Some)))
            }
            _ => None,
        };
        // Answer before ungating, so a signal can't restart the syscall.
        let released = be.release(&ev);
        if be.gated() {
            be.ungate_tree()?;
        }
        released?;
        idle = false;
        if let (Some((is_root, res)), Some(j)) = (probe, judge.as_deref_mut()) {
            match res {
                Ok(Some(found)) => {
                    let reached = j.reached.get_or_insert_default();
                    reached.extend(found);
                    reached.sort();
                    reached.dedup();
                }
                Ok(None) if is_root => return Ok(End::SelfCheck),
                Ok(None) => {}
                Err(e) if !is_root => {
                    if jail_err.is_none() {
                        jail_err = Some(e);
                    }
                }
                Err(e) if j.reached.as_ref().is_some_and(|r| !r.is_empty()) => eprintln!("{e:#}"),
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Poll;
    use std::collections::VecDeque;

    struct MockBackend {
        polls: VecDeque<Poll>,
        gated: bool,
        ungates: usize,
        mutate_result: Option<Result<Option<ExitStatus>>>,
    }

    impl Backend for MockBackend {
        fn root_pid(&self) -> u32 { 1 }
        fn gated(&self) -> bool { self.gated }
        fn quiet_epoch(&self) -> Result<Option<u64>> { Ok(Some(0)) }
        fn poll(&mut self, _: Duration) -> Result<Poll> { Ok(self.polls.pop_front().unwrap_or(Poll::Closed)) }
        fn advance_clock(&mut self, _: Duration, _: Duration) -> Result<Advance> { Ok(Advance::PastDeadline) }
        fn release(&mut self, _: &Event) -> Result<()> { Ok(()) }
        fn ungate_tree(&mut self) -> Result<()> {
            self.gated = false;
            self.ungates += 1;
            Ok(())
        }
        /// Event 0 is killed when the last poll returns.
        fn alive(&self, e: &Event) -> bool { e.id != 0 || !self.polls.is_empty() }
        fn rekey(&self, e: &mut Event) { e.keys.all = self.polls.is_empty() }
        fn sleepers(&self) -> bool { false }
        fn mutate(&mut self, _: &Event, _: &Path, _: Option<(&Alice, &Canary)>, _: u64, _: Duration) -> Result<Option<ExitStatus>> {
            self.gated = true;
            self.mutate_result.take().unwrap()
        }
        fn probe(&mut self, _: &Event, _: &Alice, _: &Canary, _: Option<&Path>, _: Duration) -> Result<Option<Vec<Finding>>> { Ok(None) }
    }

    fn ev(callsite: u64, path: Option<&str>) -> Event {
        Event { id: 1, tid: 1, tgid: 1, process: "0".into(), callsite, frames: 1, nr: libc::SYS_openat, path: path.map(Into::into), dirfd: None, in_root: false, jailed: false, keys: Keys::default(), tail: Vec::new(), args: [0; 6] }
    }

    /// A stand-in is logged under the recorded name;
    /// what is held past the last step goes to POS once tolerated.
    #[test]
    fn replay_logs_recorded_names_then_diverges() {
        let steps = [Step { id: EventId { process: "0".into(), callsite: 7, nr: libc::SYS_openat, path: None, n: 3 }, mutate: false }];
        for only in [None, Some(0)] {
            let mut be = MockBackend { polls: [Poll::Events(vec![ev(8, None), ev(7, None)]), Poll::Idle].into(), gated: false, ungates: 0, mutate_result: None };
            let mut r = Replay { fixed: Fixed { steps: &steps, next: 0, checked: 0, deadline: false }, only, diverged: None };
            let mut log = Vec::new();
            let end = run(&mut be, &mut Pos::new(0), &[], None, None, Some(&mut r), None, Instant::now() + Duration::from_secs(5), &mut log).unwrap();
            let d = if let End::Diverged(d) = end { d } else { r.diverged.unwrap() };
            assert_eq!((d.step, d.expected, d.held.len(), d.held[0].callsite), (1, None, 1, 8));
            assert_eq!(log[0].id, steps[0].id);
            assert_eq!(log.len(), if only.is_some() { 2 } else { 1 });
        }
    }

    /// A step that never comes is a divergence, not a run at its deadline; one
    /// that comes after the timers have run out still counts.
    #[test]
    fn missing_step_at_the_virtual_deadline() {
        let steps = [Step { id: EventId { process: "0".into(), callsite: 7, nr: libc::SYS_openat, path: None, n: 0 }, mutate: false }];
        for sites in [&[8][..], &[8, 7]] {
            let polls = sites.iter().map(|&c| Poll::Events(vec![ev(c, None)])).collect();
            let mut be = MockBackend { polls, gated: false, ungates: 0, mutate_result: None };
            let mut r = Replay { fixed: Fixed { steps: &steps, next: 0, checked: 0, deadline: false }, only: None, diverged: None };
            let end = run(&mut be, &mut Pos::new(0), &[], None, None, Some(&mut r), None, Instant::now() + Duration::from_secs(5), &mut Vec::new()).unwrap();
            assert!(matches!((&end, sites.len()), (End::Diverged(_), 1) | (End::Exited, 2)), "{sites:?}: {end:?}");
        }
    }

    /// A hold whose thread the target has killed is no decision, and in a replay neither
    /// its step's stand-in, nor what is held past the last step, nor in the way of a late one.
    #[test]
    fn killed_holds_decide_nothing() {
        let killed = |callsite| Event { id: 0, ..ev(callsite, None) };
        let steps = [Step { id: EventId { process: "0".into(), callsite: 7, nr: libc::SYS_openat, path: None, n: 0 }, mutate: false }];
        let run = |polls: Vec<Poll>, replay: Option<&mut Replay>| {
            let (mut be, mut log) = (MockBackend { polls: polls.into(), gated: false, ungates: 0, mutate_result: None }, Vec::new());
            let end = run(&mut be, &mut Pos::new(0), &[], None, None, replay, None, Instant::now() + Duration::from_secs(5), &mut log).unwrap();
            (matches!(end, End::Exited), log.iter().map(|d| d.id.callsite).collect::<Vec<_>>())
        };
        let twins = || vec![Poll::Events(vec![killed(7), ev(7, None), killed(8)])];
        assert_eq!(run(twins(), None), (true, vec![7]));
        for polls in [twins(), vec![Poll::Events(vec![killed(8)]), Poll::Events(vec![ev(7, None)])]] {
            let mut r = Replay { fixed: Fixed { steps: &steps, next: 0, checked: 0, deadline: false }, only: None, diverged: None };
            assert_eq!(run(polls, Some(&mut r)), (true, vec![7]));
        }
    }

    /// Keyed again once the released syscall has run, not while it may.
    #[test]
    fn rekeys_at_the_frontier_after_a_mutation() {
        let step = |callsite, mutate| Step { id: EventId { process: "0".into(), callsite, nr: libc::SYS_openat, path: Some("/f".into()), n: 0 }, mutate };
        let steps = [step(1, true), step(2, false)];
        let mut be = MockBackend { polls: [Poll::Events(vec![ev(1, Some("/f")), ev(2, Some("/f"))]), Poll::Idle].into(), gated: false, ungates: 0, mutate_result: Some(Ok(Some(ExitStatus::default()))) };
        let mut r = Replay { fixed: Fixed { steps: &steps, next: 0, checked: 0, deadline: false }, only: None, diverged: None };
        let mut log = Vec::new();
        run(&mut be, &mut Pos::new(0), &[], Some(Path::new("/bin/true")), None, Some(&mut r), None, Instant::now() + Duration::from_secs(5), &mut log).unwrap();
        assert_eq!(log.iter().map(|d| d.keys.all).collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn mutate_self_check_ungates_before_returning() {
        let target = EventId { process: "0".into(), callsite: 42, nr: libc::SYS_openat, path: Some("/alice/f".into()), n: 0 };
        let mut be = MockBackend { polls: [Poll::Events(vec![ev(42, Some("/alice/f"))])].into(), gated: false, ungates: 0, mutate_result: Some(Ok(None)) };
        let mut log = Vec::new();
        let end = run(&mut be, &mut Pos::new(0), &[], Some(Path::new("/bin/true")), Some(&target), None, None, Instant::now() + Duration::from_secs(5), &mut log).unwrap();
        assert!(matches!(end, End::SelfCheck));
        assert!(!be.gated(), "tree must be ungated on SelfCheck");
        assert_eq!(be.ungates, 1);
    }
}
