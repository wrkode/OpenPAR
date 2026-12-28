// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the lifecycle invariants, for three partitions and any
//! state that is well-formed: every phase, operation, step, version, nonce,
//! memory and progress value at once. Proving a property for one input from
//! any well-formed state, together with the preservation of well-formedness,
//! covers every reachable state: L1 is inductive.
use crate::authorization::Request;
use crate::invariant::*;
use crate::lifecycle::*;

type E = Engine<3>;

fn any_well_formed() -> E {
    let e = E::any();
    kani::assume(well_formed(&e));
    e
}

// Inputs by class. Each property is proved once per class, which keeps every
// proof within the memory of a hosted runner; together the three classes are
// every input.
fn request() -> Input {
    Input::Request(kani::any())
}
fn exit() -> Input {
    Input::Exit {
        part: kani::any(),
        outcome: kani::any(),
    }
}
fn other() -> Input {
    let input: Input = kani::any();
    kani::assume(!matches!(input, Input::Request(_) | Input::Exit { .. }));
    input
}

/// L1 and L10.
fn preserved(input: Input) {
    let mut e = any_well_formed();
    let (_, work) = e.apply(input, &mut |_| ());
    assert!(well_formed(&e));
    assert!(work <= work_bound(usize::from(e.n)));
}

/// L2 and L5.
fn local(input: Input) {
    let mut e = any_well_formed();
    let before = e.clone();
    let (response, _) = e.apply(input, &mut |_| ());
    if let Some(p) = concerns(&input) {
        assert!(others_unchanged(&before, &e, p));
    }
    if matches!(
        response,
        Response::Refused(_) | Response::Repeated | Response::Ignored
    ) {
        assert!(e == before);
    }
}

/// L4, by induction: the last accepted number of a partition never goes back,
/// and a request is accepted only with a larger one. So an accepted
/// authorization is never accepted again, after any number of inputs.
fn numbers_grow(input: Input) {
    let mut e = any_well_formed();
    let before = e.clone();
    let (response, _) = e.apply(input, &mut |_| ());
    for k in 0..3 {
        if let Some(was) = before.parts[k].last {
            let is = e.parts[k].last;
            assert!(is.is_some_and(|l| l.nonce >= was.nonce));
        }
    }
    if let (
        Input::Request(Request {
            authorization: a, ..
        }),
        Response::Accepted,
    ) = (input, response)
    {
        let k = usize::from(a.part.0);
        assert!(before.parts[k].last.is_none_or(|l| a.nonce > l.nonce));
        assert!(e.parts[k].last == Some(a));
    }
}

/// L7.
fn quarantine_kept_by(input: Input) {
    let mut e = any_well_formed();
    let before = e.clone();
    e.apply(input, &mut |_| ());
    for k in 0..usize::from(e.n) {
        assert!(quarantine_kept(&before.parts[k], &e.parts[k]));
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_a_request() {
    preserved(request());
}

#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_an_exit() {
    preserved(exit());
}

#[kani::proof]
#[kani::unwind(9)]
fn well_formed_after_any_other_input() {
    preserved(other());
}

#[kani::proof]
#[kani::unwind(9)]
fn requests_change_only_their_partition() {
    local(request());
}

#[kani::proof]
#[kani::unwind(9)]
fn exits_change_only_their_partition() {
    local(exit());
}

#[kani::proof]
#[kani::unwind(9)]
fn other_inputs_change_only_their_partition() {
    local(other());
}

#[kani::proof]
#[kani::unwind(9)]
fn accepted_numbers_grow_on_requests() {
    numbers_grow(request());
}

#[kani::proof]
#[kani::unwind(9)]
fn accepted_numbers_grow_on_exits() {
    numbers_grow(exit());
}

#[kani::proof]
#[kani::unwind(9)]
fn accepted_numbers_grow_on_other_inputs() {
    numbers_grow(other());
}

#[kani::proof]
#[kani::unwind(9)]
fn quarantine_survives_requests() {
    quarantine_kept_by(request());
}

#[kani::proof]
#[kani::unwind(9)]
fn quarantine_survives_exits() {
    quarantine_kept_by(exit());
}

#[kani::proof]
#[kani::unwind(9)]
fn quarantine_survives_other_inputs() {
    quarantine_kept_by(other());
}

/// L3: what a tick does to a partition depends on its own record and the
/// platform flag, and on nothing another partition holds.
#[kani::proof]
#[kani::unwind(9)]
fn a_tick_advances_each_partition_from_its_own_record() {
    let mut a = any_well_formed();
    let mut b = any_well_formed();
    let q: usize = kani::any();
    kani::assume(q < usize::from(a.n));
    kani::assume(a.n == b.n && a.platform == b.platform && a.parts[q] == b.parts[q]);
    a.apply(Input::Tick, &mut |_| ());
    b.apply(Input::Tick, &mut |_| ());
    assert!(a.parts[q] == b.parts[q]);
}

/// L14: the source of a request changes nothing.
#[kani::proof]
#[kani::unwind(9)]
fn the_source_of_a_request_changes_nothing() {
    let mut a = any_well_formed();
    let mut b = a.clone();
    let r: Request = kani::any();
    let other: Request = Request {
        source: kani::any(),
        ..r
    };
    let ra = a.apply(Input::Request(r), &mut |_| ()).0;
    let rb = b.apply(Input::Request(other), &mut |_| ()).0;
    assert!(ra == rb && a == b);
}

/// L11: the endpoint touches no partition.
#[kani::proof]
#[kani::unwind(9)]
fn the_endpoint_touches_no_partition() {
    let mut c = any_well_formed();
    let before = c.clone();
    c.apply(Input::Endpoint(kani::any()), &mut |_| ());
    assert!(c.parts == before.parts);
}
