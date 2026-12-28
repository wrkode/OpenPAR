// SPDX-License-Identifier: Apache-2.0
//! External observations and their freshness (execution contracts, section 9).
//!
//! An observation names the execution epoch it was taken in and a sequence
//! number. It is accepted only for the current epoch and only if newer than
//! the last one accepted; anything else is stale, repeated or contradictory,
//! and never counts as evidence.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Observer {
    /// Epoch of the last accepted observation.
    pub epoch: u64,
    /// Its sequence number, if any was accepted in that epoch.
    pub last: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Seen {
    Accepted,
    /// Taken in an earlier epoch.
    Stale,
    /// Not newer than the last accepted in this epoch.
    Repeated,
    /// Names an epoch that has not begun: contradictory.
    Future,
}

impl Observer {
    /// Judges an observation of `epoch` and `sequence` while the partition is
    /// at `current`. Only an accepted observation changes the observer.
    pub fn observe(&mut self, current: u64, epoch: u64, sequence: u64) -> Seen {
        if epoch < current {
            return Seen::Stale;
        }
        if epoch > current {
            return Seen::Future;
        }
        if self.epoch == current && self.last.is_some_and(|last| sequence <= last) {
            return Seen::Repeated;
        }
        self.epoch = current;
        self.last = Some(sequence);
        Seen::Accepted
    }
}
