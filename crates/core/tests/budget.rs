// SPDX-License-Identifier: Apache-2.0
//! A check that stops early must say so, must never succeed, and must stop at
//! the same place every time.
#[path = "../examples/common/mod.rs"]
mod common;
use common::*;
use openpar_core::capability::*;
use openpar_core::*;

const PLENTY: Budget = Budget::DEFAULT;

/// Validates the example with a budget. Returns whether it passed, the reasons
/// and the work that was used.
fn run(work: u64, reasons: u32, broken: bool) -> (bool, Vec<&'static str>, u64) {
    let mut machine = MACHINE;
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    let mut example = EXAMPLE;
    let [a, b, c] = example.claims();
    let mut same = vec![CoreId(0), CoreId(1), CoreId(2), CoreId(3)];
    let mut memory = vec![Extent::new(0x10_0000, 0x4000_0000)];
    let extra = Claim::new(
        Holder::Partition(9),
        &mut same,
        &mut memory,
        &mut [],
        Wants::default(),
    );
    let mut claims = if broken {
        vec![a, b, c, extra]
    } else {
        vec![a, b, c]
    };
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let mut budget = Budget { work, reasons };
    let mut found = vec![];
    let valid = plan.validate_within(
        &inventory,
        &mut budget,
        &mut vec![None; inventory.origins_needed()],
        &mut |f| found.push(f.code()),
    );
    (valid.is_some(), found, work - budget.work)
}

#[test]
fn too_little_work_never_passes() {
    let (passed, found, needed) = run(PLENTY.work, 9, false);
    assert!(passed && found.is_empty() && needed > 10, "{needed}");
    assert!(run(needed, 9, false).0, "exactly enough");
    for work in 0..needed {
        let (passed, found, _) = run(work, 9, false);
        assert!(!passed);
        assert_eq!(found, ["E_BUDGET_EXHAUSTED"], "{work}");
        assert_eq!(run(work, 9, false).1, found);
    }
}
#[test]
fn reasons_are_cut_off_in_order_and_visibly() {
    let (_, all, _) = run(PLENTY.work, 1_000, true);
    assert!(all.len() > 4, "{all:?}");
    for limit in 0..all.len() {
        let (passed, found, _) = run(PLENTY.work, limit as u32, true);
        assert!(!passed);
        assert_eq!(found[..limit], all[..limit]);
        assert_eq!(found[limit..], ["E_REASONS_TRUNCATED"]);
    }
    assert_eq!(run(PLENTY.work, all.len() as u32, true).1, all);
    // Whatever runs out first, what was said before stays the same.
    let (_, _, needed) = run(PLENTY.work, 1_000, true);
    for work in 0..needed {
        let (passed, found, _) = run(work, 1_000, true);
        let (last, before) = found.split_last().unwrap();
        assert!(!passed && *last == "E_BUDGET_EXHAUSTED");
        assert_eq!(before, &all[..before.len()]);
    }
}

#[test]
fn admission_never_passes_with_too_little_work() {
    let mut machine = MACHINE;
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    let mut example = EXAMPLE;
    let mut claims = example.claims();
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let plan = plan
        .validate(
            &inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| panic!("{f}"),
        )
        .unwrap();
    let scope = Scope {
        runtime: "r",
        revision: "1",
        configuration: "c",
        platform: inventory.platform(),
    };
    let passed = [Observation {
        evidence: Evidence::Simulated,
        outcome: Outcome::Passed,
        provenance: Provenance::MODEL,
    }];
    let run = |support: Support, work, reasons| {
        let assertions = Capability::ALL.map(|capability| Assertion {
            capability,
            support,
            observations: &passed,
        });
        let requirements = [1, 2].map(|id| Requirement {
            capability: Capability::GuestReboot,
            subject: Subject::Holder(Holder::Partition(id)),
        });
        let case = Case {
            plan,
            requirements: &requirements,
            target: scope,
            profile: Profile {
                scope,
                limits: Limits::default(),
                assertions: &assertions,
            },
            met: &[],
            described: Provenance::DECLARED,
            stage: Stage::Simulation,
        };
        let mut budget = Budget { work, reasons };
        let mut found = vec![];
        let admitted = admit_within(case, &mut budget, &mut |r| found.push(r.code())).is_some();
        (admitted, found, work - budget.work)
    };
    let (admitted, _, needed) = run(Support::Supported, PLENTY.work, 9);
    assert!(admitted && needed > 10);
    assert!(run(Support::Supported, needed, 9).0);
    for work in 0..needed {
        let (admitted, found, _) = run(Support::Supported, work, 9);
        assert!(!admitted);
        assert_eq!(found, ["E_BUDGET_EXHAUSTED"], "{work}");
    }
    let (_, all, _) = run(Support::Conditional(&["a", "b"]), PLENTY.work, 1_000);
    for limit in 0..all.len() {
        let (admitted, found, _) =
            run(Support::Conditional(&["a", "b"]), PLENTY.work, limit as u32);
        assert!(!admitted);
        assert_eq!(found[..limit], all[..limit]);
        assert_eq!(found[limit..], ["E_REASONS_TRUNCATED"]);
    }
}
#[test]
fn a_failed_step_uses_up_the_budget() {
    let mut budget = Budget {
        work: 5,
        reasons: 1,
    };
    assert!(budget.take(2) && !budget.take(4));
    // Whoever shares it must not go on with what was left.
    assert!(!budget.take(1));
}
