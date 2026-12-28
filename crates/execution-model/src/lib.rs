// SPDX-License-Identifier: Apache-2.0
//! Host-only models of OpenPAR's partition execution contracts.
//!
//! **This is not a runtime.** Nothing here enables virtualization, builds a
//! page table, enters a guest or runs with any privilege. It models the
//! contracts of `docs/specifications/execution-contracts.md`
//! so that they can be tested, mutated and proved before any privileged code
//! is written. This crate is **never** a dependency of the boot stage or the
//! monitor (`tools/check.sh` checks the monitor's dependency graph).
//!
//! | Module | Models (specification section) |
//! |---|---|
//! | [`layout`] | the guest-visible memory layout derived from a validated plan (5) |
//! | [`image`] | guest image requirements and placement (4) |
//! | [`scope`] | failure classification, intended versus established (7) |
//! | [`restart`] | trigger, authority and mechanism (1, 2, 3) |
//! | [`execution`] | the partition record and its lifecycle: start, restart, interruption, exhaustion, exits (3, 7, 8), allocation-free |
//! | [`observation`] | stale, duplicate and contradictory observations (9) |
//! | [`reference`] | [`execution`] again, written for reading, with allocation: the specification the tests compare against |
//!
//! The models never validate resources. They accept only what
//! `openpar_core::ValidatedPlan` and `openpar_native_model::mapping` derive;
//! `openpar-core` alone decides whether a plan is acceptable.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod execution;
pub mod image;
pub mod layout;
pub mod observation;
pub mod reference;
pub mod restart;
pub mod scope;

// Bounded proofs for Kani. Never part of a program.
#[cfg(kani)]
#[path = "../verify/contracts.rs"]
mod verify_contracts;
#[cfg(kani)]
#[path = "../verify/execution.rs"]
mod verify_execution;
