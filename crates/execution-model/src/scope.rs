// SPDX-License-Identifier: Apache-2.0
//! Failure classification (execution contracts, section 7;
//! docs/architecture/native-runtime.md).
//!
//! Every failure has an **intended** scope, what the design means it to be,
//! and an **established** scope, what the evidence supports. A failure is
//! partition-local only when it is attributable to the guest **and** its
//! containment is established; unknown containment is never promoted.

/// What caused a failure, as the monitor would know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// The guest's processor shut down (a triple fault).
    TripleFault,
    /// An access outside the guest layout, or without the permission.
    OutsideLayout,
    /// A forbidden instruction or register access.
    Forbidden,
    /// Guest entry refused because of the guest's own state.
    GuestStateEntry,
    /// Guest entry refused because of state only the monitor builds.
    MonitorStateEntry,
    /// An exit the monitor cannot classify.
    Unclassified,
    /// A start or restart that could not complete.
    Incomplete,
    /// An exit reported for a partition that is not running.
    NotRunning,
}

/// Every cause, for tests and proofs.
pub const CAUSES: [Cause; 8] = [
    Cause::TripleFault,
    Cause::OutsideLayout,
    Cause::Forbidden,
    Cause::GuestStateEntry,
    Cause::MonitorStateEntry,
    Cause::Unclassified,
    Cause::Incomplete,
    Cause::NotRunning,
];

/// Failure classes, from most local to least.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    PartitionLocal,
    MonitorIntegrity,
    UnknownContainment,
}

/// The scope the design intends for a cause.
pub const fn intended(cause: Cause) -> Class {
    match cause {
        Cause::TripleFault
        | Cause::OutsideLayout
        | Cause::Forbidden
        | Cause::GuestStateEntry
        | Cause::Incomplete => Class::PartitionLocal,
        Cause::MonitorStateEntry | Cause::NotRunning => Class::MonitorIntegrity,
        Cause::Unclassified => Class::UnknownContainment,
    }
}

/// The scope the evidence establishes: never more local than intended, and
/// partition-local only with established containment.
pub const fn established(cause: Cause, containment_established: bool) -> Class {
    match intended(cause) {
        Class::PartitionLocal if containment_established => Class::PartitionLocal,
        Class::PartitionLocal => Class::UnknownContainment,
        other => other,
    }
}
