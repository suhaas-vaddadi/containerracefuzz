//! Is no SUT thread running? One read of the gate's busy count (`GateMap::quiet`).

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
/// quiet, drain, quiet again (the drain lets out-of-scope syscalls run on).
pub fn wait_frontier<B: Backend>(be: &mut B, held: &mut Vec<Event>, deadline: Instant, mut idle: bool) -> Result<Frontier> {
    loop {
        let quiet = be.quiet()?;
        match be.poll(if quiet && !idle { Duration::ZERO } else { INTERVAL })? {
            Poll::Events(evs) => held.extend(evs),
            Poll::Closed => return Ok(Frontier::Exited),
            Poll::Idle => {}
        }
        if quiet && be.quiet()? {
            return Ok(Frontier::Complete);
        }
        if Instant::now() >= deadline {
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
        quiets: RefCell<VecDeque<bool>>,
        polls: VecDeque<Poll>,
        timeouts: Vec<Duration>,
    }

    impl Backend for FakeBackend {
        fn root_pid(&self) -> u32 { 1 }
        fn gated(&self) -> bool { false }
        fn quiet(&self) -> Result<bool> { Ok(self.quiets.borrow_mut().pop_front().unwrap_or(true)) }
        fn poll(&mut self, timeout: Duration) -> Result<Poll> {
            self.timeouts.push(timeout);
            Ok(self.polls.pop_front().unwrap_or(Poll::Idle))
        }
        fn release(&mut self, _: &Event) -> Result<()> { Ok(()) }
        fn ungate_tree(&mut self) -> Result<()> { Ok(()) }
        fn rekey(&self, _: &mut Event) {}
        fn sleepers(&self, _: &[Event]) -> u32 { 0 }
        fn mutate(&mut self, _: &Event, _: &Path, _: Option<(&Alice, &Canary)>, _: u64, _: Duration) -> Result<Option<ExitStatus>> { Ok(None) }
        fn probe(&mut self, _: &Event, _: &Alice, _: &Canary, _: Duration) -> Result<Option<Vec<Finding>>> { Ok(None) }
    }

    fn ev(id: u64) -> Event {
        Event { id, tid: 1, tgid: 1, process: "0".into(), callsite: 0, frames: 1, nr: 56, path: None, dirfd: None, in_root: false, keys: Keys::default(), args: [0; 6] }
    }

    #[test]
    fn frontier_requires_quiet_before_and_after_drain() {
        let mut be = FakeBackend {
            // Tick 1: quiet=true, drain wakes an out-of-scope task -> quiet=false.
            // Tick 2: quiet=true, drain yields ev(1) -> quiet=true => Complete.
            quiets: RefCell::new([true, false, true, true].into()),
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
    fn frontier_exited_and_partial() {
        let mut be = FakeBackend { quiets: RefCell::new([false].into()), polls: [Poll::Closed].into(), timeouts: vec![] };
        assert_eq!(wait_frontier(&mut be, &mut vec![], Instant::now() + Duration::from_secs(1), false).unwrap(), Frontier::Exited);

        let mut be = FakeBackend { quiets: RefCell::new([false].into()), polls: [Poll::Idle].into(), timeouts: vec![] };
        assert_eq!(wait_frontier(&mut be, &mut vec![], Instant::now(), false).unwrap(), Frontier::Partial);
        assert_eq!(be.timeouts, [INTERVAL]);
    }
}
