// SPDX-License-Identifier: Apache-2.0
//! Models of the OpenPAR native runtime ([architecture]), and the handover,
//! bootstrap and bring-up logic that the experimental boot stage and monitor
//! link.
//!
//! **This is not a runtime.** Nothing here runs a guest, touches a processor
//! control structure, or programs a page table or an IOMMU, and there is no
//! `unsafe` code. [`bootstrap`], [`bundle`], [`handover`], [`handover_v2`],
//! [`handover_v3`] and [`bringup`], with [`scope`]'s classification and the
//! identity types of [`authorization`], run in the boot stage or the monitor.
//! The rest runs only on the host. Every type of a model is an abstraction that a future monitor would have to
//! realize, and every property proved or tested here is a property of the
//! model. It becomes a hardware guarantee only when a runtime is shown to
//! refine the model, which nothing has attempted yet.
//!
//! The modules, and which part of the future system each describes:
//!
//! | Module | Models | Would run in |
//! |---|---|---|
//! | [`mapping`] | validated plan to guest-physical mappings, permissions | monitor (built once at bootstrap) |
//! | [`exit`] | decoding and handling of abstract exit events | monitor (every exit) |
//! | [`scope`] | failure scope from the plan's dependency domains | monitor (on faults) |
//! | [`authorization`] | operation requests, single use, revalidation inputs | monitor (management endpoint) |
//! | [`lifecycle`] | partition lifecycle, recovery and failure propagation, allocation-free | monitor (partition control) |
//! | [`reference`] | the same lifecycle, written for reading, with allocation | nowhere: the specification |
//! | [`system`] | the parts composed over one validated plan | nowhere: the test harness |
//! | [`progress`] | asynchronous completion, deadlines, scheduled progress, containment and platform authority | monitor (partition control) |
//! | [`progress_reference`] | the same, written for reading | nowhere: the specification |
//! | [`bootstrap`] | the experimental bootstrap manifest (never an admission) and the inert monitor placeholder | boot stage (reads, decides whether to enter) |
//! | [`bundle`] | the binary encoding of a device-free synthetic inventory and plan, and their validation by `openpar-core` | boot stage (reads, validates) |
//! | [`handover`] | the handover block, the failure-scope table, resource transfers | boot stage (prepare, encode) and monitor (decode, check) |
//! | [`handover_v2`] | version 2 of the block: identities, placement, start-up page, final memory map | boot stage and monitor |
//! | [`handover_v3`] | version 3 of the block: the processor table | boot stage and monitor |
//! | [`bringup`] | which processors start, accounting of their confirmations, the verdict | monitor |
//! | [`demo`] | the independent restart demonstration and its measurements | nowhere: the observer |
//! | [`invariant`] | the named invariants, as checkable functions | nowhere: tests and proofs |
//!
//! The model never validates resources. It accepts only an
//! [`openpar_core::ValidatedPlan`], which `openpar-core` alone can produce, and
//! derives from it. The checks in [`invariant`] examine what the model derived
//! (mappings, lifecycle states), never whether a plan is acceptable.
//!
//! [architecture]: ../../docs/architecture/native-runtime.md
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod authorization;
pub mod bootstrap;
pub mod bringup;
pub mod bundle;
pub mod demo;
pub mod exit;
pub mod handover;
pub mod handover_v2;
pub mod handover_v3;
pub mod invariant;
pub mod lifecycle;
pub mod mapping;
pub mod progress;
pub mod progress_reference;
pub mod reference;
pub mod scope;
pub mod system;

// Bounded proofs for Kani. Never part of a program.
#[cfg(kani)]
#[path = "../verify/bringup.rs"]
mod verify_bringup;
#[cfg(kani)]
#[path = "../verify/exit.rs"]
mod verify_exit;
#[cfg(kani)]
#[path = "../verify/handover_v2.rs"]
mod verify_handover_v2;
#[cfg(kani)]
#[path = "../verify/lifecycle.rs"]
mod verify_lifecycle;
#[cfg(kani)]
#[path = "../verify/mapping.rs"]
mod verify_mapping;
#[cfg(kani)]
#[path = "../verify/progress.rs"]
mod verify_progress;
