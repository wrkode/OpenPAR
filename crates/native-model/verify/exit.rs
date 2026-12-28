// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the exit invariants over every possible raw exit: all
//! 2^32 reasons with every detail, address, port, register and access.
use crate::exit::*;
use crate::invariant::exit_stays_local;
use crate::mapping::{Access, Mapping, Table, HOLE};
use openpar_core::{Extent, Holder};

/// E1, E2, E3: one outcome for every exit, never the platform's for an exit a
/// guest can cause, and failure for an unknown one.
#[kani::proof]
#[kani::unwind(6)]
fn every_exit_has_one_local_outcome() {
    let maps = [
        Mapping {
            guest: 0,
            host: Extent::new(0x10_0000, 0x20_0000),
            access: Access::RAM,
        },
        Mapping {
            guest: HOLE.end,
            host: Extent::new(0x40_0000, 0x80_0000),
            access: Access::RAM,
        },
    ];
    let table = Table {
        holder: Holder::Partition(1),
        maps: &maps,
        devices: &[],
    };
    let raw: RawExit = kani::any();
    let exit = decode(raw);
    let outcome = handle(exit, &table);
    assert!(exit_stays_local(exit, outcome));
    if let Exit::Unknown { reason } = exit {
        assert!(outcome == Outcome::Fail(Cause::Unhandled { reason }));
    }
    if raw.reason & 0xffff == reason::TRIPLE_FAULT && raw.reason & !0xffff == 0 {
        assert!(outcome == Outcome::Fail(Cause::TripleFault));
    }
}

/// E4.
#[kani::proof]
#[kani::unwind(12)]
fn no_shared_register_passes_through() {
    let index: u32 = kani::any();
    let p = msr_policy(index);
    if p == MsrPolicy::PassThrough {
        assert!(MSRS.iter().any(|m| m.0 == index && m.1 == MsrScope::Core));
    }
    if !MSRS.iter().any(|m| m.0 == index) {
        assert!(p == MsrPolicy::Deny);
    }
}
