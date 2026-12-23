//! Fixed-schedule replay policy and divergence handling.

use crate::name::EventId;

/// Release `id`; `mutate`: the mutator fired there in discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub id: EventId,
    pub mutate: bool,
}

/// A replay left the schedule. `expected` None: held past the last step;
/// `held` empty: the SUT exited first.
#[derive(Debug)]
pub struct Divergence {
    pub step: usize,
    pub expected: Option<EventId>,
    pub held: Vec<EventId>,
}

impl std::fmt::Display for Divergence {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "diverged at step {}: expected {:?}, held {:?}", self.step, self.expected, self.held)
    }
}

impl std::error::Error for Divergence {}

pub fn tolerated(only: Option<usize>, d: &Divergence) -> bool {
    only.is_some_and(|k| d.step > k)
}

/// Replay's replacement for POS: release the recorded steps in order.
pub struct Fixed<'a> {
    pub steps: &'a [Step],
    pub next: usize,
    /// How many held events do not match step `next`: a retry reads only what arrived since.
    pub checked: usize,
    /// Discovery hit the deadline: past the last step, release nothing.
    pub deadline: bool,
}

impl<'a> Fixed<'a> {
    /// `(index in held, step)` of the next step's event, or of one differing
    /// only in occurrence (identical goroutines arrive in any order). Err: the
    /// step no held event matches, None past the last. Until a step is released,
    /// `held` may only grow at its end.
    pub fn pick(&mut self, held: &[EventId]) -> Result<Option<(usize, usize)>, Option<&'a EventId>> {
        if held.is_empty() {
            return Ok(None);
        }
        let Some(Step { id: e, .. }) = self.steps.get(self.next) else {
            return if self.deadline { Ok(None) } else { Err(None) };
        };
        let from = std::mem::replace(&mut self.checked, held.len());
        let twins = held.iter().enumerate().skip(from).filter(|(_, h)| (h.callsite, h.nr, &h.process, &h.path) == (e.callsite, e.nr, &e.process, &e.path));
        let (i, _) = twins.min_by_key(|(_, h)| h.n != e.n).ok_or(Some(e))?;
        (self.next, self.checked) = (self.next + 1, 0);
        Ok(Some((i, self.next - 1)))
    }

    /// The SUT exited: every step must have been released.
    pub fn finish(&self) -> Result<(), Divergence> {
        match self.steps.get(self.next) {
            Some(s) => Err(Divergence { step: self.next, expected: Some(s.id.clone()), held: vec![] }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice::from_ref;

    #[test]
    fn fixed_matches_symmetric_events_by_position() {
        let e = |callsite, n| EventId { process: "0".into(), callsite, nr: 56, path: Some("/f".into()), n };
        let steps: Vec<Step> = [e(1, 1), e(1, 0), e(2, 0)].into_iter().map(|id| Step { id, mutate: false }).collect();
        let mut f = Fixed { steps: &steps, next: 0, checked: 0, deadline: false };
        // Identical goroutines arrive in another order: the first to arrive
        // stands in for the recorded n=1, the second for n=0.
        let (a0, b1, other) = (e(1, 0), e(1, 1), e(2, 0));
        assert_eq!(f.pick(&[other.clone(), a0.clone(), e(1, 2)]).unwrap(), Some((1, 0)));
        assert_eq!(f.pick(&[other, b1.clone()]).unwrap(), Some((1, 1)));
        // An exact match wins over a symmetric one; another callsite never matches.
        let mut f = Fixed { steps: &steps, next: 0, checked: 0, deadline: false };
        assert_eq!(f.pick(&[a0.clone(), b1]).unwrap(), Some((1, 0)));
        let mut f = Fixed { steps: &steps[2..], next: 0, checked: 0, deadline: false };
        assert_eq!(f.pick(from_ref(&a0)), Err(Some(&steps[2].id)));
        // A retry finds a later arrival, and the step after it looks at every event again.
        let mut f = Fixed { steps: &[steps[2].clone(), steps[1].clone()], next: 0, checked: 0, deadline: false };
        assert_eq!(f.pick(from_ref(&a0)), Err(Some(&steps[2].id)));
        assert_eq!(f.pick(&[a0.clone(), e(2, 0), e(2, 1)]).unwrap(), Some((1, 0)));
        assert_eq!(f.pick(&[a0, e(2, 1)]).unwrap(), Some((0, 1)));
    }

    #[test]
    fn tolerated_only_past_the_enabled_hold() {
        let d = |step| Divergence { step, expected: None, held: vec![] };
        assert!(!tolerated(None, &d(3)));
        assert!(!tolerated(Some(3), &d(2)));
        assert!(!tolerated(Some(3), &d(3)));
        assert!(tolerated(Some(3), &d(4)));
    }

    #[test]
    fn fixed_past_the_end() {
        let held = [EventId { process: "0".into(), callsite: 0, nr: 56, path: None, n: 0 }];
        assert_eq!(Fixed { steps: &[], next: 0, checked: 0, deadline: true }.pick(&held), Ok(None));
        assert_eq!(Fixed { steps: &[], next: 0, checked: 0, deadline: false }.pick(&held), Err(None));
    }
}
