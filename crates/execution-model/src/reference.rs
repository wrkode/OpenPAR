// SPDX-License-Identifier: Apache-2.0
//! The lifecycle of [`crate::execution`], written again for reading: each
//! event is a list of guards, checked in order, then an effect. Nothing runs
//! this but the tests, which require it and [`crate::execution::step`] to
//! agree on every record and event they try.
use alloc::vec::Vec;

use crate::execution::{Event, Outcome, Record, Refusal, State, Step};
use crate::restart::{Authority, Health, Mechanism, Refusal as Decided, Trigger};
use crate::scope::{Cause, Class};

/// One step of the specification.
pub fn step(record: &Record, event: Event) -> (Record, Outcome) {
    match evaluate(record, event) {
        Ok((after, outcome)) => (after, outcome),
        Err(why) => (*record, Outcome::Refused(why)),
    }
}

fn evaluate(r: &Record, event: Event) -> Result<(Record, Outcome), Refusal> {
    // A contained partition takes nothing.
    guard(r.state != State::Contained, Refusal::Contained)?;
    match event {
        Event::Request(trigger, authority) => request(r, trigger, authority),
        Event::StepDone => {
            let current = r.step.ok_or(Refusal::NoOperation)?;
            let mut after = *r;
            match current {
                Step::Scrub => {
                    after.scrubbed = true;
                    after.step = Some(Step::ResetVirtual);
                }
                Step::ResetVirtual => after.step = Some(Step::Enter),
                Step::Enter => {
                    after.step = None;
                    after.state = State::Running;
                }
            }
            Ok((after, Outcome::Accepted))
        }
        Event::Interrupted { known } => {
            guard(r.step.is_some(), Refusal::NoOperation)?;
            Ok(failure(r, Cause::Incomplete, known, State::Stopped))
        }
        Event::Exit { cause, containment } => {
            let cause = if r.state == State::Running {
                cause
            } else {
                Cause::NotRunning
            };
            Ok(failure(r, cause, containment, State::Failed))
        }
        Event::GuestShutdown => {
            guard(r.state == State::Running, Refusal::State)?;
            let mut after = *r;
            after.structures_free = r.structures_free.saturating_add(r.processors);
            after.state = State::Stopped;
            Ok((after, Outcome::Accepted))
        }
    }
}

fn guard(ok: bool, otherwise: Refusal) -> Result<(), Refusal> {
    if ok {
        Ok(())
    } else {
        Err(otherwise)
    }
}

/// The states in which each trigger may be requested.
fn states_for(trigger: Trigger) -> Vec<State> {
    use State::*;
    match trigger {
        Trigger::Boot => alloc::vec![Defined],
        Trigger::OperatorRestart => alloc::vec![Running, Stopped, Failed],
        Trigger::GuestReboot => alloc::vec![Running],
        Trigger::GuestCrash => alloc::vec![Failed],
        Trigger::Reassignment | Trigger::Reclamation => {
            alloc::vec![Defined, Starting, Running, Stopped, Failed]
        }
    }
}

/// The table of docs/specifications/execution-contracts.md, section 2.
fn authority_for(trigger: Trigger) -> Authority {
    match trigger {
        Trigger::Boot => Authority::Plan,
        Trigger::OperatorRestart => Authority::Restart,
        Trigger::GuestReboot => Authority::GuestSelf,
        Trigger::GuestCrash => Authority::Recovery,
        Trigger::Reassignment => Authority::Reconfiguration,
        Trigger::Reclamation => Authority::Reclamation,
    }
}

fn request(
    r: &Record,
    trigger: Trigger,
    authority: Authority,
) -> Result<(Record, Outcome), Refusal> {
    guard(r.step.is_none(), Refusal::Busy)?;
    guard(states_for(trigger).contains(&r.state), Refusal::State)?;
    guard(
        authority_for(trigger) == authority,
        Refusal::Decided(Decided::Authority),
    )?;
    let health: Vec<Health> = r.health.to_vec();
    let healthy = health.iter().filter(|h| **h == Health::Established).count() == health.len();
    let quarantined = health.contains(&Health::Quarantined);
    let mechanism = match trigger {
        Trigger::Reassignment => Mechanism::C,
        Trigger::Reclamation => Mechanism::D,
        _ if healthy => Mechanism::A,
        _ if quarantined => return Err(Refusal::Decided(Decided::Quarantined)),
        Trigger::GuestCrash => Mechanism::B,
        _ => return Err(Refusal::Decided(Decided::NotEstablished)),
    };
    guard(mechanism == Mechanism::A, Refusal::Phase(mechanism))?;
    guard(r.image_compatible, Refusal::Image)?;
    guard(r.cores_confirmed, Refusal::Cores)?;
    guard(r.epoch < u64::MAX, Refusal::Epochs)?;
    let held = if matches!(r.state, State::Starting | State::Running) {
        r.processors
    } else {
        0
    };
    let available = u64::from(r.structures_free) + u64::from(held);
    guard(available >= u64::from(r.processors), Refusal::Structures)?;
    let mut after = *r;
    after.structures_free = u32::try_from(available - u64::from(r.processors)).unwrap_or(u32::MAX);
    after.epoch = r.epoch + 1;
    after.state = State::Starting;
    after.step = Some(Step::Scrub);
    after.scrubbed = false;
    Ok((after, Outcome::Accepted))
}

/// Partition-local only for a guest-attributable cause with established
/// containment.
fn failure(r: &Record, cause: Cause, containment: bool, local: State) -> (Record, Outcome) {
    let guest_attributable = matches!(
        cause,
        Cause::TripleFault
            | Cause::OutsideLayout
            | Cause::Forbidden
            | Cause::GuestStateEntry
            | Cause::Incomplete
    );
    let class = if guest_attributable && containment {
        Class::PartitionLocal
    } else if guest_attributable || cause == Cause::Unclassified {
        Class::UnknownContainment
    } else {
        Class::MonitorIntegrity
    };
    let mut after = *r;
    after.step = None;
    let held = if matches!(r.state, State::Starting | State::Running) {
        r.processors
    } else {
        0
    };
    if class == Class::PartitionLocal {
        after.structures_free = r.structures_free.saturating_add(held);
        after.state = local;
    } else {
        after.health = r.health.map(|h| {
            if h == Health::Established {
                Health::PendingRevalidation
            } else {
                h
            }
        });
        after.state = State::Contained;
    }
    (after, Outcome::Failed(class))
}
