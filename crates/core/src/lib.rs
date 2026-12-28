// SPDX-License-Identifier: Apache-2.0
//! Hardware-independent resource ownership checks and runtime capability
//! admission.
//!
//! The crate allocates nothing and performs no I/O. Callers lend it buffers.
//! [`Inventory`], [`ValidatedPlan`] and [`capability::Admitted`] can only be
//! obtained by passing the checks that their names describe. None of them says
//! anything about live hardware.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// The sources of this crate, which hold every rule of admission. Their hash is
/// part of the identity of the admission policy, so a changed rule cannot keep
/// the name of the old one. A test compares this list with the directory.
pub const RULES: &[(&str, &str)] = &[
    ("budget.rs", include_str!("budget.rs")),
    ("cache.rs", include_str!("cache.rs")),
    ("canonical.rs", include_str!("canonical.rs")),
    ("capability.rs", include_str!("capability.rs")),
    ("domain.rs", include_str!("domain.rs")),
    ("extent.rs", include_str!("extent.rs")),
    ("finding.rs", include_str!("finding.rs")),
    ("inventory.rs", include_str!("inventory.rs")),
    ("layers.rs", include_str!("layers.rs")),
    ("lib.rs", include_str!("lib.rs")),
    ("plan.rs", include_str!("plan.rs")),
    ("provenance.rs", include_str!("provenance.rs")),
];

mod budget;
mod cache;
mod canonical;
pub mod capability;
mod domain;
mod extent;
mod finding;
mod inventory;
pub mod layers;
mod plan;
mod provenance;

// Admission for hardware needs an authenticated record, and only these tests
// may make one. They live outside `src` because they are not rules.
// Bounded proofs for Kani. Never part of a program.
#[cfg(kani)]
#[path = "../verify/budget.rs"]
mod verify_budget;
#[cfg(kani)]
#[path = "../verify/extent.rs"]
mod verify_extent;
#[cfg(kani)]
#[path = "../verify/ownership.rs"]
mod verify_ownership;

#[cfg(any(test, kani))]
extern crate self as openpar_core;
#[cfg(test)]
#[path = "../unit/admission.rs"]
mod admission;
#[cfg(test)]
#[path = "../unit/domains.rs"]
mod domains;
#[cfg(test)]
#[path = "../unit/origins.rs"]
mod origins;

pub use budget::Budget;
pub use cache::{CacheKind, CacheUse};
pub use canonical::is_label;
pub use domain::{
    Basis, Device, Domain, DomainKind, Known, Membership, Parent, PciAddress, Resource, Role,
};
pub use extent::{Extent, Memory, Reserved, ReservedKind};
pub use finding::{Category, Details, Finding, Owner, Pool, Sink, Thing};
pub use inventory::{
    Completeness, Core, CoreId, CoreKind, Cpu, CpuId, Feature, Grounds, Inventory, NodeId,
    RawInventory, Smt, SocketId,
};
pub use plan::{
    check_ownership, Account, Claim, Holder, Locality, MonitorCpu, Plan, ValidatedPlan, Wants,
};
pub use provenance::{
    Applicability, Authentication, Freshness, Integrity, Level, Origin, Provenance,
};
