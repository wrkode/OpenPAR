// SPDX-License-Identifier: Apache-2.0
//! Failure scope from the plan's dependency domains (docs/specifications/partition-operations.md, failure scope).
//!
//! The scope of a failure is every partition that holds a resource sharing a
//! domain of any kind with the affected resource. It is derived from the
//! validated plan's inventory and is never smaller than the evidence supports:
//! a domain that is unknown, a resource without a recorded domain, a resource
//! of the monitor, or one that nobody holds makes the scope the platform.
use crate::authorization::Part;
use openpar_core::{
    CoreId, Domain, DomainKind, Holder, Membership, PciAddress, Resource, ValidatedPlan,
};

/// Partitions as a set of bits, by [`Part`]. Sixteen at most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Parts(pub u16);

impl Parts {
    pub const fn one(p: Part) -> Self {
        Self(1 << (p.0 & 15))
    }
    pub const fn has(self, p: Part) -> bool {
        p.0 < 16 && self.0 & (1 << p.0) != 0
    }
    pub const fn with(self, p: Part) -> Self {
        Self(self.0 | Self::one(p).0)
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// What a failure may have affected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Scope {
    /// These partitions, and nothing else. One bit: partition scope. Several:
    /// a shared domain.
    Parts(Parts),
    /// The monitor or a platform-wide guarantee, or a scope that cannot be
    /// established.
    Platform,
}

/// Where a failure was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Affected {
    Core(CoreId),
    Device(PciAddress),
    /// A host-physical address.
    Address(u64),
}

/// The partition index of a holder: its position among the plan's partitions.
pub fn part_of(plan: &ValidatedPlan, holder: Holder) -> Option<Part> {
    let at = plan.partitions().position(|c| c.holder() == holder)?;
    u8::try_from(at).ok().filter(|&n| n < 16).map(Part)
}

fn holder_of(plan: &ValidatedPlan, resource: Resource) -> Option<Holder> {
    let held = |c: &&openpar_core::Claim| match resource {
        Resource::Core(id) => c.cores().binary_search(&id).is_ok(),
        Resource::Device(a) => c.devices().binary_search(&a).is_ok(),
        Resource::Node(_) => false,
    };
    plan.claims().iter().find(held).map(|c| c.holder())
}

/// How far a failure's effects are known to reach. Only `Partitions` is local; the other three all lead to
/// platform containment, and nothing turns them into a local scope:
/// unknown containment is never promoted to partition-local containment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Containment {
    /// Attributable to these partitions; their domains are known and separate
    /// from everything else. Never empty when produced by [`classify`].
    Partitions(Parts),
    /// The monitor's own resources or state are affected.
    MonitorIntegrity,
    /// A platform-wide guarantee is lost.
    Platform,
    /// The reach cannot be established from the evidence.
    Unknown,
}

impl Containment {
    /// The scope that the lifecycle acts on.
    pub const fn scope(self) -> Scope {
        match self {
            Self::Partitions(p) if !p.is_empty() => Scope::Parts(p),
            _ => Scope::Platform,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Partitions(_) => "partitions",
            Self::MonitorIntegrity => "monitor-integrity",
            Self::Platform => "platform",
            Self::Unknown => "unknown",
        }
    }
}

/// The scope the lifecycle acts on: [`classify`], with everything that is not
/// attributable to partitions taken as the platform's.
pub fn of(plan: &ValidatedPlan, affected: Affected) -> Scope {
    classify(plan, affected).scope()
}

/// Bounded by the number of memberships of the inventory, per domain kind.
pub fn classify(plan: &ValidatedPlan, affected: Affected) -> Containment {
    use Containment::{MonitorIntegrity, Unknown};
    let resource = match affected {
        Affected::Core(id) => Resource::Core(id),
        Affected::Device(a) => Resource::Device(a),
        Affected::Address(address) => {
            let owns = |c: &&openpar_core::Claim| {
                c.memory()
                    .iter()
                    .any(|e| e.start <= address && address < e.end)
            };
            return match plan.claims().iter().find(owns).map(|c| c.holder()) {
                Some(h @ Holder::Partition(_)) => part_of(plan, h)
                    .map(|p| Containment::Partitions(Parts::one(p)))
                    .unwrap_or(Unknown),
                Some(Holder::Monitor) => MonitorIntegrity,
                _ => Unknown,
            };
        }
    };
    let own = match holder_of(plan, resource) {
        Some(own @ Holder::Partition(_)) => own,
        Some(Holder::Monitor) => return MonitorIntegrity,
        _ => return Unknown,
    };
    let Some(first) = part_of(plan, own) else {
        return Unknown;
    };
    let mut parts = Parts::one(first);
    let inventory = plan.inventory();
    for kind in DomainKind::ALL {
        let applies = matches!(resource, Resource::Device(_))
            || matches!(kind, DomainKind::Power | DomainKind::Failure);
        if !applies {
            continue;
        }
        let Some(Membership { domain, .. }) = inventory.membership(kind, resource) else {
            return Unknown;
        };
        if matches!(
            domain,
            Domain::Unknown | Domain::Unisolated | Domain::Label(_)
        ) {
            return Unknown;
        }
        for m in inventory.members(kind, *domain) {
            match holder_of(plan, m.resource) {
                Some(h @ Holder::Partition(_)) => match part_of(plan, h) {
                    Some(p) => parts = parts.with(p),
                    None => return Unknown,
                },
                // A node is no holder's alone.
                None if matches!(m.resource, Resource::Node(_)) => {}
                Some(Holder::Monitor) => return MonitorIntegrity,
                // A held resource, or one that nobody holds.
                _ => return Unknown,
            }
        }
    }
    Containment::Partitions(parts)
}
