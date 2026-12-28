// SPDX-License-Identifier: Apache-2.0
//! Trigger, authority and execution mechanism (docs/specifications/execution-contracts.md, sections 1 to 3).
//!
//! [`decide`] maps a trigger and the authority presented with it, given the
//! health of the partition's physical resources, to a mechanism or a refusal.
//! No authority stands in for another; mechanism A never takes a resource that
//! is pending revalidation or quarantined; B never releases a quarantined one.

/// What caused the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    /// The first start, from the validated plan under the experimental
    /// execution authorization (execution contracts, section 1).
    Boot,
    OperatorRestart,
    GuestReboot,
    GuestCrash,
    Reassignment,
    Reclamation,
}

/// What permits it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Authority {
    /// The validated plan under the experimental execution authorization, for
    /// the first start only (never a hardware admission).
    Plan,
    Restart,
    GuestSelf,
    Recovery,
    Reconfiguration,
    Reclamation,
}

pub const TRIGGERS: [Trigger; 6] = [
    Trigger::Boot,
    Trigger::OperatorRestart,
    Trigger::GuestReboot,
    Trigger::GuestCrash,
    Trigger::Reassignment,
    Trigger::Reclamation,
];

pub const AUTHORITIES: [Authority; 6] = [
    Authority::Plan,
    Authority::Restart,
    Authority::GuestSelf,
    Authority::Recovery,
    Authority::Reconfiguration,
    Authority::Reclamation,
];

/// How resources are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mechanism {
    /// Guest (re)start; physical ownership unchanged.
    A,
    /// Partition recovery with revalidation.
    B,
    /// Reconfiguration with ownership transfer and readmission.
    C,
    /// Physical processor reclamation eligibility.
    D,
}

/// The state of one physical resource of the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Health {
    /// In an established healthy state.
    Established,
    /// Kept by its holder; readiness must be shown again before use.
    PendingRevalidation,
    /// Withdrawn from service; only C, with readmission, returns it.
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// The authority does not permit this trigger.
    Authority,
    /// A needs every resource established.
    NotEstablished,
    /// A quarantined resource: neither A nor B; C with readmission.
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    Mechanism(Mechanism),
    Refused(Refusal),
}

fn all_established(health: &[Health]) -> bool {
    health.iter().all(|h| *h == Health::Established)
}

fn any_quarantined(health: &[Health]) -> bool {
    health.contains(&Health::Quarantined)
}

/// The mapping of docs/specifications/execution-contracts.md, section 2.
pub fn decide(trigger: Trigger, authority: Authority, health: &[Health]) -> Decision {
    let permitted = matches!(
        (trigger, authority),
        (Trigger::Boot, Authority::Plan)
            | (Trigger::OperatorRestart, Authority::Restart)
            | (Trigger::GuestReboot, Authority::GuestSelf)
            | (Trigger::GuestCrash, Authority::Recovery)
            | (Trigger::Reassignment, Authority::Reconfiguration)
            | (Trigger::Reclamation, Authority::Reclamation)
    );
    if !permitted {
        return Decision::Refused(Refusal::Authority);
    }
    match trigger {
        Trigger::Reassignment => Decision::Mechanism(Mechanism::C),
        Trigger::Reclamation => Decision::Mechanism(Mechanism::D),
        Trigger::GuestCrash if all_established(health) => Decision::Mechanism(Mechanism::A),
        Trigger::GuestCrash if any_quarantined(health) => Decision::Refused(Refusal::Quarantined),
        Trigger::GuestCrash => Decision::Mechanism(Mechanism::B),
        _ if all_established(health) => Decision::Mechanism(Mechanism::A),
        _ if any_quarantined(health) => Decision::Refused(Refusal::Quarantined),
        _ => Decision::Refused(Refusal::NotEstablished),
    }
}
