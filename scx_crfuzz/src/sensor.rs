//! Is no SUT thread running? One read of the gate's busy count (`GateMap::quiet`).

use crate::backend::{Event, GateBackend, Poll};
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
pub fn wait_frontier(be: &mut GateBackend, held: &mut Vec<Event>, deadline: Instant, mut idle: bool) -> Result<Frontier> {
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
