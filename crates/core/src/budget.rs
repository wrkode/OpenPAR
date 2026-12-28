// SPDX-License-Identifier: Apache-2.0
use crate::capability::Refusal;
use crate::Finding;

/// How much a check may do before it gives up. Both numbers count down, so one
/// budget can be shared by several steps.
///
/// Work is counted in steps that depend only on the input: one for each item
/// that is looked at or compared. The same input therefore uses the same work
/// on every host, and whether a budget suffices does not depend on speed. It
/// bounds time only roughly, because steps differ in cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub work: u64,
    /// Reasons to report before the rest is left out.
    pub reasons: u32,
}

impl Budget {
    /// Enough for valid plans at the limits of the command line, as far as the
    /// benchmark covers them. It is a choice and not a proven bound.
    pub const DEFAULT: Self = Self {
        work: 500_000_000,
        reasons: 1_000,
    };
}

impl Budget {
    /// Takes work before it is done. Once this fails, nothing is left for
    /// anybody else who shares the budget.
    #[must_use]
    pub fn take(&mut self, steps: u64) -> bool {
        let left = self.work.checked_sub(steps);
        self.work = left.unwrap_or(0);
        left.is_some()
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Reasons that can say that a check did not finish.
pub(crate) trait Unfinished {
    const EXHAUSTED: Self;
    const TRUNCATED: Self;
}
impl Unfinished for Finding {
    const EXHAUSTED: Self = Self::BudgetExhausted;
    const TRUNCATED: Self = Self::ReasonsTruncated;
}
impl Unfinished for Refusal<'_> {
    const EXHAUSTED: Self = Self::BudgetExhausted;
    const TRUNCATED: Self = Self::ReasonsTruncated;
}

/// Passes reasons on and counts. Once it has stopped, nothing more is reported
/// and the check cannot succeed any more.
pub(crate) struct Meter<'a, 's, T = Finding> {
    budget: &'a mut Budget,
    sink: &'a mut (dyn FnMut(T) + 's),
    clean: bool,
    stopped: bool,
}

impl<'a, 's, T: Unfinished> Meter<'a, 's, T> {
    pub fn new(budget: &'a mut Budget, sink: &'a mut (dyn FnMut(T) + 's)) -> Self {
        Self {
            budget,
            sink,
            clean: true,
            stopped: false,
        }
    }
    /// Whether the check ran to its end and found nothing.
    pub fn passed(&self) -> bool {
        self.clean && !self.stopped
    }
    pub fn stopped(&self) -> bool {
        self.stopped
    }
    pub fn report(&mut self, reason: T) {
        self.clean = false;
        if self.stopped {
            return;
        }
        match self.budget.reasons.checked_sub(1) {
            Some(left) => {
                self.budget.reasons = left;
                (self.sink)(reason);
            }
            None => {
                self.stopped = true;
                (self.sink)(T::TRUNCATED);
            }
        }
    }
    /// Takes work before it is done. Refuses once there is not enough left, and
    /// then the caller has to return without a result.
    #[must_use]
    pub fn work(&mut self, steps: usize) -> bool {
        if self.stopped {
            return false;
        }
        if !self.budget.take(u64::try_from(steps).unwrap_or(u64::MAX)) {
            self.stopped = true;
            (self.sink)(T::EXHAUSTED);
        }
        !self.stopped
    }
}
