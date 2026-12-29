//! Is no SUT thread running? One read of the gate's busy count and wakeup epoch
//! (`GateMap::quiet_epoch`).

use crate::backend::{Backend, Event, Poll};
use anyhow::Result;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(1);

#[derive(Debug, PartialEq, Eq)]
pub enum Frontier {
    Complete,
    Partial,
    Exited,
}

/// Wait until no SUT thread can run, adding held syscalls to `held`. `idle`:
/// the last frontier was left as it was, so wait for a trap first. Complete:
/// quiet, drain, quiet again at the same wakeup epoch (if anything woke during
/// the drain—an out-of-scope syscall let go, a timer, or a sibling—the epoch
/// advances and we look again).
pub fn wait_frontier<B: Backend>(be: &mut B, held: &mut Vec<Event>, deadline: Instant, mut idle: bool) -> Result<Frontier> {
    loop {
        let quiet = be.quiet_epoch()?;
        match be.poll(if quiet.is_some() && !idle { Duration::ZERO } else { INTERVAL })? {
            Poll::Events(evs) => held.extend(evs),
            Poll::Closed => {
                // Re-check `escaped` so an escape right before exit is never swallowed.
                be.quiet_epoch()?;
                return Ok(Frontier::Exited);
            }
            Poll::Idle => {}
        }
        if quiet.is_some() && be.quiet_epoch()? == quiet {
            return Ok(Frontier::Complete);
        }
        if Instant::now() >= deadline {
            be.quiet_epoch()?;
            return Ok(Frontier::Partial);
        }
        idle = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{Alice, Canary, Finding};
    use crate::pos::Keys;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::path::Path;
    use std::process::ExitStatus;

    struct FakeBackend {
        quiets: RefCell<VecDeque<Result<Option<u64>>>>,
        polls: VecDeque<Poll>,
        timeouts: Vec<Duration>,
    }

    impl Backend for FakeBackend {
        fn root_pid(&self) -> u32 { 1 }
        fn gated(&self) -> bool { false }
        fn quiet_epoch(&self) -> Result<Option<u64>> { self.quiets.borrow_mut().pop_front().unwrap_or(Ok(Some(0))) }
        fn poll(&mut self, timeout: Duration) -> Result<Poll> {
            self.timeouts.push(timeout);
            Ok(self.polls.pop_front().unwrap_or(Poll::Idle))
        }
        fn release(&mut self, _: &Event) -> Result<()> { Ok(()) }
        fn ungate_tree(&mut self) -> Result<()> { Ok(()) }
        fn alive(&self, _: &Event) -> bool { true }
        fn rekey(&self, _: &mut Event) {}
        fn sleepers(&self) -> bool { false }
        fn mutate(&mut self, _: &Event, _: &Path, _: Option<(&Alice, &Canary)>, _: u64, _: Duration) -> Result<Option<ExitStatus>> { Ok(None) }
        fn probe(&mut self, _: &Event, _: &Alice, _: &Canary, _: Option<&Path>, _: Duration) -> Result<Option<Vec<Finding>>> { Ok(None) }
    }

    fn ev(id: u64) -> Event {
        Event { id, tid: 1, tgid: 1, process: "0".into(), callsite: 0, frames: 1, nr: 56, path: None, dirfd: None, in_root: false, jailed: false, keys: Keys::default(), tail: Vec::new(), args: [0; 6] }
    }

    #[test]
    fn frontier_requires_quiet_before_and_after_drain() {
        let mut be = FakeBackend {
            // Tick 1: quiet at epoch 1, drain wakes an out-of-scope task -> still busy (None).
            // Tick 2: quiet at epoch 2, drain yields ev(1) -> still epoch 2 => Complete.
            quiets: RefCell::new([Ok(Some(1)), Ok(None), Ok(Some(2)), Ok(Some(2))].into()),
            polls: [Poll::Idle, Poll::Events(vec![ev(1)])].into(),
            timeouts: vec![],
        };
        let mut held = vec![];
        let f = wait_frontier(&mut be, &mut held, Instant::now() + Duration::from_secs(1), false).unwrap();
        assert_eq!(f, Frontier::Complete);
        assert_eq!(held.len(), 1);
        assert_eq!(be.timeouts, [Duration::ZERO, Duration::ZERO]);
    }

    #[test]
    fn frontier_retries_when_epoch_advances_across_drain() {
        let mut be = FakeBackend {
            // Tick 1: quiet at epoch 1, drain lets an out-of-scope syscall go; thread runs,
            // traps ev(1), and sleeps before the second read -> quiet again, but epoch 2 != 1.
            // Tick 2: quiet at epoch 2, drain collects ev(1) -> still epoch 2 => Complete.
            quiets: RefCell::new([Ok(Some(1)), Ok(Some(2)), Ok(Some(2)), Ok(Some(2))].into()),
            polls: [Poll::Idle, Poll::Events(vec![ev(1)])].into(),
            timeouts: vec![],
        };
        let mut held = vec![];
        let f = wait_frontier(&mut be, &mut held, Instant::now() + Duration::from_secs(1), false).unwrap();
        assert_eq!(f, Frontier::Complete);
        assert_eq!(held.len(), 1);
        assert_eq!(be.timeouts, [Duration::ZERO, Duration::ZERO]);
    }

    #[test]
    fn frontier_busy_tick_does_not_stall_next_quiet_tick() {
        let mut be = FakeBackend {
            // Tick 1: busy (None), poll(INTERVAL) drains an out-of-scope syscall and returns Idle.
            // Tick 2: already quiet at epoch 5 -> immediate poll(ZERO) and Complete (no second INTERVAL).
            quiets: RefCell::new([Ok(None), Ok(Some(5)), Ok(Some(5))].into()),
            polls: [Poll::Idle, Poll::Idle].into(),
            timeouts: vec![],
        };
        let mut held = vec![];
        let f = wait_frontier(&mut be, &mut held, Instant::now() + Duration::from_secs(1), false).unwrap();
        assert_eq!(f, Frontier::Complete);
        assert_eq!(be.timeouts, [INTERVAL, Duration::ZERO]);
    }

    #[test]
    fn frontier_idle_wakeup_advances_epoch() {
        let mut be = FakeBackend {
            // Tick 1 (idle): quiet at epoch 1, poll(INTERVAL) wakes on ev(1) while a sibling
            // traps ev(2) and sleeps -> epoch 2 != 1, so we do not complete with ev(2) undrained.
            // Tick 2: quiet at epoch 2, poll(ZERO) collects ev(2) -> epoch 2 => Complete.
            quiets: RefCell::new([Ok(Some(1)), Ok(Some(2)), Ok(Some(2)), Ok(Some(2))].into()),
            polls: [Poll::Events(vec![ev(1)]), Poll::Events(vec![ev(2)])].into(),
            timeouts: vec![],
        };
        let mut held = vec![];
        let f = wait_frontier(&mut be, &mut held, Instant::now() + Duration::from_secs(1), true).unwrap();
        assert_eq!(f, Frontier::Complete);
        assert_eq!(held.len(), 2);
        assert_eq!(be.timeouts, [INTERVAL, Duration::ZERO]);
    }

    #[test]
    fn frontier_exited_and_partial() {
        let mut be = FakeBackend { quiets: RefCell::new([Ok(None), Ok(Some(0))].into()), polls: [Poll::Closed].into(), timeouts: vec![] };
        assert_eq!(wait_frontier(&mut be, &mut vec![], Instant::now() + Duration::from_secs(1), false).unwrap(), Frontier::Exited);

        let mut be = FakeBackend { quiets: RefCell::new([Ok(None), Err(anyhow::anyhow!("escaped"))].into()), polls: [Poll::Closed].into(), timeouts: vec![] };
        assert!(wait_frontier(&mut be, &mut vec![], Instant::now() + Duration::from_secs(1), false).is_err());

        let mut be = FakeBackend { quiets: RefCell::new([Ok(None), Ok(None)].into()), polls: [Poll::Idle].into(), timeouts: vec![] };
        assert_eq!(wait_frontier(&mut be, &mut vec![], Instant::now(), false).unwrap(), Frontier::Partial);
        assert_eq!(be.timeouts, [INTERVAL]);

        let mut be = FakeBackend { quiets: RefCell::new([Ok(None), Err(anyhow::anyhow!("escaped"))].into()), polls: [Poll::Idle].into(), timeouts: vec![] };
        assert!(wait_frontier(&mut be, &mut vec![], Instant::now(), false).is_err());
    }
}
