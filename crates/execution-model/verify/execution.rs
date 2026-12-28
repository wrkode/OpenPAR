// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the partition record (`execution::step`): for every
//! consistent record and every event, the invariants of
//! docs/specifications/execution-contracts.md hold after the step.
use crate::execution::*;
use crate::restart::{Health, AUTHORITIES, TRIGGERS};
use crate::scope::{Class, CAUSES};

fn pick<T: Copy, const N: usize>(all: [T; N]) -> T {
    let i: usize = kani::any();
    kani::assume(i < N);
    all[i]
}

fn any_health() -> Health {
    pick([
        Health::Established,
        Health::PendingRevalidation,
        Health::Quarantined,
    ])
}

fn any_event() -> Event {
    match pick([0u8, 1, 2, 3, 4]) {
        0 => Event::Request(pick(TRIGGERS), pick(AUTHORITIES)),
        1 => Event::StepDone,
        2 => Event::Interrupted { known: kani::any() },
        3 => Event::Exit {
            cause: pick(CAUSES),
            containment: kani::any(),
        },
        _ => Event::GuestShutdown,
    }
}

/// Any record that satisfies the invariants the proofs show are kept.
fn any_record() -> Record {
    let processors: u32 = kani::any();
    let total: u32 = kani::any();
    kani::assume(processors >= 1 && processors <= 4 && total <= 8);
    let mut r = Record::new(kani::any(), processors, total);
    r.state = pick([
        State::Defined,
        State::Starting,
        State::Running,
        State::Stopped,
        State::Failed,
        State::Contained,
    ]);
    r.epoch = kani::any();
    r.health = [any_health(), any_health(), any_health(), any_health()];
    r.owner = kani::any();
    r.image_compatible = kani::any();
    r.cores_confirmed = kani::any();
    r.scrubbed = kani::any();
    r.step = if r.state == State::Starting {
        Some(pick([Step::Scrub, Step::ResetVirtual, Step::Enter]))
    } else {
        None
    };
    if matches!(r.state, State::Starting | State::Running) {
        kani::assume(r.health == [Health::Established; RESOURCES]);
        kani::assume(total >= processors);
        r.structures_free = total - processors;
        kani::assume(r.state == State::Starting || r.scrubbed);
        kani::assume(
            r.step != Some(Step::ResetVirtual) && r.step != Some(Step::Enter) || r.scrubbed,
        );
    } else if r.state == State::Contained {
        r.structures_free = kani::any();
        kani::assume(r.structures_free <= total);
    } else {
        r.structures_free = total;
    }
    r
}

fn rank(h: Health) -> u8 {
    match h {
        Health::Established => 0,
        Health::PendingRevalidation => 1,
        Health::Quarantined => 2,
    }
}

#[kani::proof]
fn ownership_is_kept_and_health_never_improves() {
    let r = any_record();
    let (n, _) = step(&r, any_event());
    assert!(n.owner == r.owner && n.partition == r.partition);
    for k in 0..RESOURCES {
        assert!(rank(n.health[k]) >= rank(r.health[k]));
    }
}

#[kani::proof]
fn a_guest_runs_only_on_established_resources_after_scrubbing() {
    let r = any_record();
    let (n, _) = step(&r, any_event());
    if matches!(n.state, State::Starting | State::Running) {
        assert!(n.health == [Health::Established; RESOURCES]);
    }
    kani::cover!(
        n.state == State::Running && r.state == State::Starting,
        "a guest is entered"
    );
    kani::cover!(
        n.state == State::Starting && r.state == State::Running,
        "a running guest restarts"
    );
    assert!(n.step.is_some() == (n.state == State::Starting));
    if n.state == State::Running {
        assert!(n.scrubbed);
    }
    // The step after the scrub keeps it: together with the assertions of the
    // other harnesses, every record a step produces satisfies `any_record`'s
    // assumptions again, so these single-step proofs extend to every sequence
    // from `Record::new` (within the bounds). Without this, a scrub step that
    // never set `scrubbed` verified.
    if matches!(n.step, Some(Step::ResetVirtual) | Some(Step::Enter)) {
        assert!(n.scrubbed);
    }
    assert!(n.processors == r.processors && n.structures_total == r.structures_total);
}

#[kani::proof]
fn refusals_change_nothing_and_containment_is_final() {
    let r = any_record();
    let (n, o) = step(&r, any_event());
    if let Outcome::Refused(_) = o {
        assert!(n == r);
    }
    kani::cover!(
        o == Outcome::Refused(Refusal::Structures),
        "exhaustion refused"
    );
    kani::cover!(
        o == Outcome::Refused(Refusal::Phase(crate::restart::Mechanism::B)),
        "B decided, not executed"
    );
    if r.state == State::Contained {
        assert!(n == r && o == Outcome::Refused(Refusal::Contained));
    }
}

#[kani::proof]
fn structures_are_conserved_and_epochs_grow_by_one_on_a_start() {
    let r = any_record();
    let e = any_event();
    let (n, o) = step(&r, e);
    assert!(n.structures_free <= n.structures_total);
    if n.state != State::Contained {
        assert!(n.structures_free + n.held() == n.structures_total);
    }
    assert!(
        n.epoch == r.epoch
            || (n.epoch == r.epoch + 1 && n.state == State::Starting && o == Outcome::Accepted)
    );
}

#[kani::proof]
fn a_failure_is_local_only_where_containment_is_established() {
    let r = any_record();
    let e = any_event();
    let (n, o) = step(&r, e);
    if let Outcome::Failed(class) = o {
        assert!(n.state != State::Running && n.state != State::Starting);
        kani::cover!(class == Class::PartitionLocal, "a partition-local failure");
        kani::cover!(class == Class::UnknownContainment, "an escalated failure");
        assert!((class == Class::PartitionLocal) == (n.state != State::Contained));
        if let Event::Exit {
            containment: false, ..
        }
        | Event::Interrupted { known: false } = e
        {
            assert!(class != Class::PartitionLocal);
        }
    }
}
