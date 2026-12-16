//! Initial-state snapshots for per-attempt resets (ADR-0046).

/// A copy of a fixture's initial state.
///
/// Each attempt starts from the snapshot, so attempts stay independent: nothing
/// one attempt writes can leak into the next (ADR-0046, ADR-0047).
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::lifecycle::snapshot::StateSnapshot;
///
/// let snapshot = StateSnapshot::capture(&vec![1, 2]);
/// let mut working = snapshot.restore();
/// working.push(3);
/// assert_eq!(snapshot.restore(), vec![1, 2]);
/// ```
#[derive(Clone, Debug)]
pub struct StateSnapshot<S: Clone> {
    initial: S,
}

impl<S: Clone> StateSnapshot<S> {
    /// Captures a copy of `state`.
    #[must_use]
    pub fn capture(state: &S) -> Self {
        Self {
            initial: state.clone(),
        }
    }

    /// Returns a fresh copy of the captured state.
    #[must_use]
    pub fn restore(&self) -> S {
        self.initial.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_when_original_changed_returns_captured_state() {
        let mut original = vec![1, 2, 3];
        let snapshot = StateSnapshot::capture(&original);
        original.push(4);
        assert_eq!(original.len(), 4);
        assert_eq!(snapshot.restore(), vec![1, 2, 3]);
    }

    #[test]
    fn restore_when_restored_copy_changed_keeps_snapshot_intact() {
        let snapshot = StateSnapshot::capture(&String::from("start"));
        let mut copy = snapshot.restore();
        copy.push_str("-changed");
        assert_eq!(copy, "start-changed");
        assert_eq!(snapshot.restore(), "start");
    }
}
