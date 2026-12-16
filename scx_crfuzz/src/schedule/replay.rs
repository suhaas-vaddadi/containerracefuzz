//! Fixed-schedule replay policy and divergence handling.

use crate::name::EventId;
use crate::pos::Keys;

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
    /// Discovery hit the deadline: past the last step, release nothing.
    pub deadline: bool,
}

impl Fixed<'_> {
    /// `(index in ready, step)` of the next step's event, or of one differing
    /// only in occurrence (identical goroutines arrive in any order).
    pub fn pick(&mut self, ready: &[(&EventId, &Keys)]) -> Result<Option<(usize, usize)>, Divergence> {
        if ready.is_empty() {
            return Ok(None);
        }
        let expected = self.steps.get(self.next).map(|s| &s.id);
        if expected.is_none() && self.deadline {
            return Ok(None);
        }
        let twin = |id: &EventId| expected.is_some_and(|e| (&id.process, id.callsite, id.nr, &id.path) == (&e.process, e.callsite, e.nr, &e.path));
        match ready.iter().position(|(id, _)| Some(*id) == expected).or_else(|| ready.iter().position(|(id, _)| twin(id))) {
            Some(i) => {
                self.next += 1;
                Ok(Some((i, self.next - 1)))
            }
            None => Err(Divergence { step: self.next, expected: expected.cloned(), held: ready.iter().map(|(id, _)| (*id).clone()).collect() }),
        }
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

    #[test]
    fn fixed_matches_symmetric_events_by_position() {
        let e = |callsite, n| EventId { process: "0".into(), callsite, nr: 56, path: Some("/f".into()), n };
        let keys = Keys::default();
        let steps: Vec<Step> = [e(1, 1), e(1, 0), e(2, 0)].into_iter().map(|id| Step { id, mutate: false }).collect();
        let mut f = Fixed { steps: &steps, next: 0, deadline: false };
        // Identical goroutines arrive in another order: the first to arrive
        // stands in for the recorded n=1, the second for n=0.
        let (a0, b1, other) = (e(1, 0), e(1, 1), e(2, 0));
        assert_eq!(f.pick(&[(&other, &keys), (&a0, &keys)]).unwrap(), Some((1, 0)));
        assert_eq!(f.pick(&[(&other, &keys), (&b1, &keys)]).unwrap(), Some((1, 1)));
        // An exact match wins over a symmetric one; another callsite never matches.
        let mut f = Fixed { steps: &steps, next: 0, deadline: false };
        assert_eq!(f.pick(&[(&a0, &keys), (&b1, &keys)]).unwrap(), Some((1, 0)));
        let mut f = Fixed { steps: &steps[2..], next: 0, deadline: false };
        assert!(f.pick(&[(&a0, &keys)]).is_err());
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
        let id = EventId { process: "0".into(), callsite: 0, nr: 56, path: None, n: 0 };
        let keys = Keys::default();
        let ready = [(&id, &keys)];
        assert_eq!(Fixed { steps: &[], next: 0, deadline: true }.pick(&ready).unwrap(), None);
        assert_eq!(Fixed { steps: &[], next: 0, deadline: false }.pick(&ready).unwrap_err().expected, None);
    }
}
