// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the progress invariants, for three partitions and any
//! well-formed state, one harness per property and class of input.
use crate::progress::*;
use crate::scope::{Containment, Parts};

type M = Machine<P>;
/// Partitions in these proofs.
const P: usize = 3;

fn any_well_formed() -> M {
    let m = M::any();
    kani::assume(well_formed(&m));
    m
}

fn report() -> Input {
    Input::Done {
        part: kani::any(),
        id: kani::any(),
        step: kani::any(),
        ok: kani::any(),
    }
}
fn order() -> Input {
    let input: Input = kani::any();
    kani::assume(matches!(input, Input::Request(_) | Input::Order(_)));
    input
}
fn other() -> Input {
    let input: Input = kani::any();
    kani::assume(!matches!(
        input,
        Input::Done { .. } | Input::Request(_) | Input::Order(_) | Input::Clock
    ));
    input
}

/// S1, S11: well-formedness is inductive and work is bounded.
fn preserved(input: Input) {
    let mut m = any_well_formed();
    let (_, work) = m.apply(input, &mut |_| ());
    assert!(well_formed(&m));
    assert!(work <= work_bound(usize::from(m.n)));
}

/// S2, S4, S5: an input about one partition changes no other; a refused,
/// repeated or ignored input, such as a report that is not the awaited one,
/// changes nothing.
fn local(input: Input) {
    let mut m = any_well_formed();
    let before = m.clone();
    let (response, _) = m.apply(input, &mut |_| ());
    if let Some(p) = concerns(&input) {
        for k in 0..P {
            if k != usize::from(p.0) && k < usize::from(m.n) {
                assert!(m.parts[k] == before.parts[k]);
            }
        }
    }
    if matches!(
        response,
        Response::Refused(_) | Response::Repeated | Response::Ignored
    ) {
        assert!(m == before);
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_a_report() {
    preserved(report());
}
#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_a_clock_tick() {
    preserved(Input::Clock);
}
#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_a_request_or_order() {
    // S1, S11 as `preserved`, and S20: without freshness, a partition-wide or
    // platform-wide containment order is accepted only under the emergency
    // authorization policy (docs/specifications/authorities.md, section 7, C7).
    let mut m = any_well_formed();
    let (fresh, emergency) = (m.fresh, m.emergency);
    let input = order();
    let (response, work) = m.apply(input, &mut |_| ());
    assert!(well_formed(&m));
    assert!(work <= work_bound(usize::from(m.n)));
    if let Input::Order(o) = input {
        if matches!(
            o.kind,
            OrderKind::ContainPartition { .. } | OrderKind::ContainPlatform
        ) && !fresh
            && response == Response::Accepted
        {
            assert!(emergency);
        }
    }
    assert!(m.emergency == emergency);
}
#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_any_other_input() {
    preserved(other());
}
#[kani::proof]
#[kani::unwind(9)]
fn reports_change_only_their_partition() {
    local(report());
}
#[kani::proof]
#[kani::unwind(9)]
fn requests_and_orders_change_only_their_partition() {
    local(order());
}
#[kani::proof]
#[kani::unwind(9)]
fn other_inputs_change_only_their_partition() {
    local(other());
}

/// S3: a clock tick acts on each partition from its own record.
#[kani::proof]
#[kani::unwind(9)]
fn a_clock_tick_acts_on_each_partition_alone() {
    let mut a = any_well_formed();
    let mut b = any_well_formed();
    let q: usize = kani::any();
    kani::assume(q < usize::from(a.n));
    kani::assume(a.n == b.n && a.now == b.now && a.parts[q] == b.parts[q]);
    a.apply(Input::Clock, &mut |_| ());
    b.apply(Input::Clock, &mut |_| ());
    assert!(a.parts[q] == b.parts[q]);
}

/// S6: what is not attributable to partitions reaches all of them and
/// withdraws the platform's guarantees.
#[kani::proof]
#[kani::unwind(9)]
fn unknown_containment_is_never_local() {
    let mut m = any_well_formed();
    let containment: Containment = kani::any();
    let local = matches!(containment, Containment::Partitions(Parts(b)) if b != 0 && b >> m.n == 0);
    m.apply(
        Input::Fault {
            containment,
            uncertain: kani::any(),
        },
        &mut |_| (),
    );
    if !local {
        assert!(!m.platform);
        for k in 0..usize::from(m.n) {
            assert!(!m.parts[k].running && m.parts[k].op.is_none());
        }
    }
}
