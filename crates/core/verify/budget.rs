// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs for `budget.rs`, checked by Kani. Compiled only under
//! `cfg(kani)`, never into a program.
use crate::budget::Meter;
use crate::{Budget, Finding};

/// Taking work never adds any, never wraps, and takes exactly what it says or
/// leaves nothing.
#[kani::proof]
fn take_is_monotonic() {
    let mut b = Budget {
        work: kani::any(),
        reasons: kani::any(),
    };
    let (before, steps) = (b, kani::any::<u64>());
    let ok = b.take(steps);
    assert!(b.work <= before.work);
    assert_eq!(b.reasons, before.reasons);
    if ok {
        assert_eq!(b.work, before.work - steps);
    } else {
        assert!(steps > before.work);
        assert_eq!(b.work, 0);
    }
}

/// After the first failure, every later take of a positive amount fails too.
#[kani::proof]
#[kani::unwind(5)]
fn a_failure_is_final() {
    let mut b = Budget {
        work: kani::any(),
        reasons: 0,
    };
    let first: u64 = kani::any();
    if !b.take(first) {
        for _ in 0..3 {
            let next: u64 = kani::any();
            kani::assume(next > 0);
            assert!(!b.take(next));
        }
    }
}

/// A meter that stopped, because work or reasons ran out, never passes again,
/// whatever follows. Running out of work is said at most once, and only when
/// work was refused. Three steps of symbolic work and reports.
#[kani::proof]
#[kani::unwind(5)]
fn an_exhausted_meter_never_passes() {
    let mut budget = Budget {
        work: kani::any(),
        reasons: kani::any(),
    };
    let (mut exhausted, mut truncated) = (0u32, 0u32);
    let mut sink = |f: Finding| match f {
        Finding::BudgetExhausted => exhausted += 1,
        Finding::ReasonsTruncated => truncated += 1,
        _ => {}
    };
    let mut meter = Meter::new(&mut budget, &mut sink);
    let mut refused = false;
    for _ in 0..3 {
        if kani::any() {
            refused |= !meter.work(kani::any::<u8>().into());
        } else {
            meter.report(Finding::FeatureDuplicate);
        }
        if refused {
            assert!(!meter.passed() && meter.stopped());
        }
    }
    let stopped = meter.stopped();
    drop(meter);
    assert!(exhausted + truncated <= 1);
    assert_eq!(exhausted + truncated == 1, stopped);
    if exhausted == 1 {
        assert!(refused);
    }
}

/// The same work on the same budget gives the same result, whatever the
/// steps are split into, as long as no part is refused.
#[kani::proof]
fn work_adds_up() {
    let (work, a, b) = (kani::any::<u64>(), kani::any::<u32>(), kani::any::<u32>());
    let mut split = Budget { work, reasons: 0 };
    let mut whole = split;
    let parts = split.take(a.into()) && split.take(b.into());
    let once = whole.take(u64::from(a) + u64::from(b));
    assert_eq!(parts, once);
    if once {
        assert_eq!(split.work, whole.work);
    }
}

#[path = "../examples/common/mod.rs"]
mod common;

/// Validation of the example plan on the example machine, with every possible
/// amount of work and of reasons: whenever the budget runs out, no validated
/// plan comes back, and the last reason says why. The machine has four cores
/// and the plan three holders. Larger inputs were not checked.
#[kani::proof]
#[kani::unwind(9)]
fn exhausted_validation_never_succeeds() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let mut example = common::EXAMPLE;
    let mut claims = example.claims();
    let plan = crate::Plan::new(crate::MonitorCpu::Dedicated, &mut claims);
    let mut budget = Budget {
        work: kani::any(),
        reasons: kani::any(),
    };
    let mut last = None;
    let mut sink = |f: Finding| last = Some(f);
    let validated = plan
        .validate_within(&inventory, &mut budget, &mut [], &mut sink)
        .is_some();
    if last == Some(Finding::BudgetExhausted) || last == Some(Finding::ReasonsTruncated) {
        assert!(!validated);
    }
    if validated {
        assert!(last.is_none());
    }
}
