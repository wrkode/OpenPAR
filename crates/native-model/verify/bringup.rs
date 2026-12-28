// SPDX-License-Identifier: Apache-2.0
//! Bounded proof of the bring-up accounting: for a block of three processors
//! (the bootstrap processor, one the monitor or a partition owns, one
//! unassigned) and any log of up to three confirmations, the accounting is
//! consistent and the verdict is exactly "nothing failed".
use crate::authorization::{BootId, Part, PlanId};
use crate::bringup::*;
use crate::handover::HolderEntry;
use crate::handover_v2 as v2;
use crate::handover_v3::{Block, Processor, State};
use alloc::vec;
use openpar_core::Extent;

fn block() -> Block {
    let p = v2::placement(0x200_0000, 0x200_0000).unwrap();
    let base = v2::Block {
        version: v2::VERSION,
        plan: PlanId(1),
        boot: BootId(1),
        manifest: [1; 32],
        image: [1; 32],
        placement: p,
        startup: 0x8000,
        bsp: 0,
        lapic_base: 0xfee0_0000,
        x2apic: false,
        holders: vec![
            HolderEntry {
                part: None,
                cores: 1,
                extents: 1,
                devices: 0,
            },
            HolderEntry {
                part: Some(Part(0)),
                cores: 1,
                extents: 1,
                devices: 0,
            },
        ],
        cores: vec![0, 1],
        memory: vec![
            Extent::new(0x200_0000, 0x300_0000),
            Extent::new(0x400_0000, 0x500_0000),
        ],
        devices: vec![],
        scope: vec![],
        map: vec![],
    };
    let on = |apic, core| Processor {
        apic,
        core,
        socket: 0,
        state: State::Enabled,
    };
    Block {
        base,
        bsp_apic: 0,
        processors: vec![on(0, 0), on(1, 1), on(2, 2)],
    }
}

fn any_confirmation() -> Confirmation {
    let (target, reported): (u32, u32) = (kani::any(), kani::any());
    kani::assume(target < 4 && reported < 4);
    Confirmation {
        target,
        reported,
        after: kani::any(),
        own_stack: kani::any(),
        complete: kani::any(),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn accounting_is_consistent_for_any_log() {
    let b = block();
    let n: usize = kani::any();
    kani::assume(n <= 3);
    let all = [any_confirmation(), any_confirmation(), any_confirmation()];
    let log = &all[..n];
    let limits = Limits {
        prompt: 100,
        deadline: 1000,
    };
    let mut out = [Outcome::NotStarted; 3];
    let (a, v) = account(&b, log, limits, &mut out);
    assert!(a.expected == 3 && a.started == 1 && a.unassigned == 1);
    assert!(a.monitor == 1 && a.partition == 1 && a.unavailable == 0);
    assert!(a.observed == 1 + a.started - a.missing);
    assert!(a.missing <= a.started);
    let clean =
        a.missing + a.duplicate + a.late + a.contradictory + a.interference + a.incomplete == 0;
    assert!((v == Verdict::Initialized) == clean);
    assert!(out[0] == Outcome::Bootstrap && out[2] == Outcome::NotStarted);
    // The unassigned processor never counts as observed: any complete
    // record naming it is contradictory (an incomplete record is not judged,
    // it only counts as incomplete).
    if log
        .iter()
        .any(|c| c.complete && (c.target == 2 || c.reported == 2))
    {
        assert!(a.contradictory > 0 && v != Verdict::Initialized);
    }
    // Initialized means processor 1 confirmed itself in time.
    if v == Verdict::Initialized {
        assert!(log
            .iter()
            .any(|c| c.target == 1 && c.reported == 1 && c.after <= 1000));
        assert!(matches!(out[1], Outcome::Confirmed | Outcome::Delayed));
    }
}

/// The lookup the start-up trampoline performs (`slot`): for any table of
/// four distinct identities and any identity, the entry found is that
/// identity's, an identity outside the table finds none, and two distinct
/// identities never find the same entry. A processor's resources depend on
/// nothing but its identity.
#[kani::proof]
#[kani::unwind(6)]
fn each_identity_finds_only_its_own_entry() {
    let table: [u32; 4] = kani::any();
    for i in 0..4 {
        for j in i + 1..4 {
            kani::assume(table[i] != table[j]);
        }
    }
    let (a, b): (u32, u32) = (kani::any(), kani::any());
    match slot(&table, a) {
        Some(i) => assert!(table[i] == a),
        None => assert!(!table.contains(&a)),
    }
    if a != b {
        if let (Some(i), Some(j)) = (slot(&table, a), slot(&table, b)) {
            assert!(i != j);
        }
    }
}
