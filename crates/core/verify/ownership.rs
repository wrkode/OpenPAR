// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs for ownership across two holders, checked by Kani. Compiled
//! only under `cfg(kani)`, never into a program.
//!
//! The machine is the example: four cores on one node, 2 GiB of memory, the
//! first 2 MiB reserved by firmware, granule 4 KiB. Two partitions claim two
//! cores and one core, and one extent each, chosen freely, including cores that
//! do not exist or repeat, and extents that are empty, reversed, unaligned,
//! outside or reserved. No devices.
//!
//! The number of cores is fixed per claim. A symbolic length would make Kani
//! unroll every path of the standard library's sort, which the claims use.
use crate::{
    check_ownership, Budget, Claim, CoreId, Extent, Finding, Holder, MonitorCpu, Plan, Wants,
};

#[path = "../examples/common/mod.rs"]
mod common;

const GRANULE: u64 = 4096;
const END: u64 = 0x8000_0000;
const RESERVED: u64 = 0x20_0000;

struct Side {
    cores: [CoreId; 2],
    count: usize,
    memory: [Extent; 1],
}

fn any_side(count: usize) -> Side {
    // Two cores past the last one, so that unknown cores are tried as well.
    let core = || CoreId(kani::any_where(|n: &u32| *n < 6));
    Side {
        cores: [core(), core()],
        count,
        memory: [Extent::new(kani::any(), kani::any())],
    }
}

/// What a claim of one partition may hold, by the definition.
fn fine_alone(s: &Side) -> bool {
    let cores = &s.cores[..s.count];
    let known = cores.iter().all(|c| c.0 < 4);
    let distinct = s.count < 2 || cores[0] != cores[1];
    let e = s.memory[0];
    let valid = e.start < e.end && (e.start | e.end) & (GRANULE - 1) == 0;
    let inside = e.end <= END && e.start >= RESERVED;
    s.count > 0 && known && distinct && valid && inside
}

/// What two claims may not share, by the definition.
fn fine_together(a: &Side, b: &Side) -> bool {
    let shared = a.cores[..a.count]
        .iter()
        .any(|c| b.cores[..b.count].contains(c));
    let (x, y) = (a.memory[0], b.memory[0]);
    !shared && (x.end <= y.start || y.end <= x.start)
}

fn claim<'a>(holder: u32, s: &'a mut Side) -> Claim<'a> {
    let Side {
        cores,
        count,
        memory,
    } = s;
    Claim::new(
        Holder::Partition(holder),
        &mut cores[..*count],
        memory,
        &mut [],
        Wants::default(),
    )
}

/// The ownership check passes exactly when the definition allows the two
/// claims. Every resource that one partition holds exists, is not reserved
/// and is not held by the other. A partition without cores is left to the
/// structure check, so the reference asks for cores only there.
#[kani::proof]
#[kani::unwind(6)]
fn two_holders_match_the_definition() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let (mut a, mut b) = (any_side(2), any_side(1));
    let want = fine_alone(&a) && fine_alone(&b) && fine_together(&a, &b);
    let claims = [claim(1, &mut a), claim(2, &mut b)];
    let mut reports = 0;
    let passed = check_ownership(
        &inventory,
        &claims,
        &mut Budget::default(),
        &mut [],
        &mut |_| reports += 1,
    );
    assert_eq!(passed, want);
    assert_eq!(passed, reports == 0);
}

/// A plan that validates gives every core to exactly one owner: a holder, or
/// nobody, and then it is listed as unassigned. Every byte that a holder
/// claims lies in usable memory, and no byte belongs to two of the holders and
/// the firmware. That unclaimed bytes are listed as unassigned is the
/// property `free_keeps_exactly_the_unblocked_bytes` of `extent.rs`.
#[kani::proof]
#[kani::unwind(6)]
fn ownership_is_preserved() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let (mut a, mut b) = (any_side(2), any_side(1));
    let mut monitor = [Extent::new(RESERVED, 2 * RESERVED)];
    let mut claims = [
        Claim::new(
            Holder::Monitor,
            &mut [],
            &mut monitor,
            &mut [],
            Wants::default(),
        ),
        claim(1, &mut a),
        claim(2, &mut b),
    ];
    let plan = Plan::new(MonitorCpu::Resident, &mut claims);
    let Some(valid) = plan.validate(&inventory, &mut [], &mut |_| {}) else {
        return;
    };
    let core = CoreId(kani::any_where(|n: &u32| *n < 4));
    let holders = valid.claims().iter().filter(|c| c.cores().contains(&core));
    let free = valid.unassigned_cores().filter(|c| *c == core);
    assert_eq!(holders.count() + free.count(), 1);

    let byte: u64 = kani::any();
    let holds = |e: &Extent| e.start <= byte && byte < e.end;
    let claimed = valid
        .claims()
        .iter()
        .map(|c| c.memory().iter().filter(|e| holds(e)).count())
        .sum::<usize>();
    let reserved = inventory
        .reserved()
        .iter()
        .filter(|r| holds(&r.extent))
        .count();
    assert!(claimed + reserved <= 1);
    if claimed == 1 {
        assert!(byte < END);
    }
}

/// The same plans as `ownership_is_preserved`, and its first conclusion
/// only: every core has exactly one owner. Together with
/// `ownership_bytes_are_exclusive` it states the same property; see
/// docs/verification/overview.md, "Kani: the ownership proof in two halves".
#[kani::proof]
#[kani::unwind(6)]
fn ownership_cores_are_exclusive() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let (mut a, mut b) = (any_side(2), any_side(1));
    let mut monitor = [Extent::new(RESERVED, 2 * RESERVED)];
    let mut claims = [
        Claim::new(
            Holder::Monitor,
            &mut [],
            &mut monitor,
            &mut [],
            Wants::default(),
        ),
        claim(1, &mut a),
        claim(2, &mut b),
    ];
    let plan = Plan::new(MonitorCpu::Resident, &mut claims);
    let Some(valid) = plan.validate(&inventory, &mut [], &mut |_| {}) else {
        return;
    };
    let core = CoreId(kani::any_where(|n: &u32| *n < 4));
    let holders = valid.claims().iter().filter(|c| c.cores().contains(&core));
    let free = valid.unassigned_cores().filter(|c| *c == core);
    assert_eq!(holders.count() + free.count(), 1);
}

/// The same plans as `ownership_is_preserved`, and its second conclusion
/// only: no byte belongs to two of the holders and the firmware, and every
/// claimed byte lies below the end of memory.
#[kani::proof]
#[kani::unwind(6)]
fn ownership_bytes_are_exclusive() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let (mut a, mut b) = (any_side(2), any_side(1));
    let mut monitor = [Extent::new(RESERVED, 2 * RESERVED)];
    let mut claims = [
        Claim::new(
            Holder::Monitor,
            &mut [],
            &mut monitor,
            &mut [],
            Wants::default(),
        ),
        claim(1, &mut a),
        claim(2, &mut b),
    ];
    let plan = Plan::new(MonitorCpu::Resident, &mut claims);
    let Some(valid) = plan.validate(&inventory, &mut [], &mut |_| {}) else {
        return;
    };
    let byte: u64 = kani::any();
    let holds = |e: &Extent| e.start <= byte && byte < e.end;
    let claimed = valid
        .claims()
        .iter()
        .map(|c| c.memory().iter().filter(|e| holds(e)).count())
        .sum::<usize>();
    let reserved = inventory
        .reserved()
        .iter()
        .filter(|r| holds(&r.extent))
        .count();
    assert!(claimed + reserved <= 1);
    if claimed == 1 {
        assert!(byte < END);
    }
}

/// With any budget, for work and for reasons: a check that ran out never
/// passes, says so last, and a check that passed agrees with the definition.
/// This covers the paths through the checks of single claims and of pairs.
#[kani::proof]
#[kani::unwind(6)]
fn exhausted_ownership_never_passes() {
    let mut machine = common::MACHINE;
    let inventory = machine.raw().normalize(&mut |_| panic!()).unwrap();
    let (mut a, mut b) = (any_side(2), any_side(1));
    let want = fine_alone(&a) && fine_alone(&b) && fine_together(&a, &b);
    let claims = [claim(1, &mut a), claim(2, &mut b)];
    let mut budget = Budget {
        work: kani::any::<u8>().into(),
        reasons: kani::any::<u8>().into(),
    };
    let mut last = None;
    let passed = check_ownership(&inventory, &claims, &mut budget, &mut [], &mut |f| {
        last = Some(f)
    });
    let stopped = matches!(
        last,
        Some(Finding::BudgetExhausted | Finding::ReasonsTruncated)
    );
    if stopped {
        assert!(!passed);
    }
    if passed {
        assert!(want && last.is_none());
    }
    // A refusal for a real reason survives any budget that lets the check
    // say anything at all: it is never turned into a pass.
    if !want {
        assert!(!passed);
    }
}
