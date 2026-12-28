// SPDX-License-Identifier: Apache-2.0
//! The lifecycle, written to be read: the reference model.
//!
//! One pure function, [`next`], from a whole state and one input to the next
//! state, the response and the events. It allocates, copies the state on every
//! input and keeps an operation's remaining steps as a list, so that each rule
//! reads as it is stated in docs/specifications/partition-models.md. [`crate::lifecycle`] is
//! the allocation-free version; [`Reference::record`] turns this state into
//! that model's records so the two can be compared after every input.
//!
//! It shares with [`crate::lifecycle`] the vocabulary (inputs, responses,
//! events, operation kinds) and also the step lists, phases, the helper `mix`
//! and the constants it imports below. It was written by the same author from
//! the same reading of the specifications. Agreement with it shows that two formulations
//! of one reading agree; it is not an independent check of the rules.
use crate::authorization::{Authorization, BootId, Part, PlanId, Refusal};
use crate::exit::{Cause, GuestRequest, Outcome};
use crate::lifecycle::{
    mix, Event, InFlight, Input, Kind, Partition, Phase, Response, Step, ALL, IMAGE,
};
use crate::scope::Scope;
use alloc::vec::Vec;

/// What a partition is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Running,
    Failed,
    Quarantined,
    /// An operation, with the steps done and the steps still to do.
    Busy {
        kind: Kind,
        done: Vec<Step>,
        todo: Vec<Step>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefPart {
    pub status: Status,
    pub version: u32,
    pub epoch: u32,
    pub uncertain: u8,
    pub memory: u64,
    pub progress: u64,
    pub last: Option<Authorization>,
    pub live: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub parts: Vec<RefPart>,
    pub plan: PlanId,
    pub boot: BootId,
    pub now: u64,
    pub endpoint: bool,
    pub platform: bool,
}

impl RefPart {
    /// The guest runs while the partition is running, and during an operation
    /// that began with it running until its processors are stopped.
    pub fn guest_runs(&self) -> bool {
        match &self.status {
            Status::Running => true,
            Status::Busy { kind, done, .. } => {
                kind.from() == Phase::Running && !done.contains(&Step::Quiesce)
            }
            _ => false,
        }
    }
    fn phase(&self) -> Phase {
        match &self.status {
            Status::Stopped => Phase::Stopped,
            Status::Running => Phase::Running,
            Status::Failed => Phase::Failed,
            Status::Quarantined => Phase::Quarantined,
            Status::Busy { kind, .. } => kind.from(),
        }
    }
}

impl Reference {
    /// Every partition stopped, after bootstrap.
    pub fn new(n: usize, plan: PlanId, boot: BootId) -> Self {
        let idle = RefPart {
            status: Status::Stopped,
            version: 0,
            epoch: 0,
            uncertain: 0,
            memory: 0,
            progress: 0,
            last: None,
            live: true,
        };
        Self {
            parts: alloc::vec![idle; n],
            plan,
            boot,
            now: 0,
            endpoint: true,
            platform: true,
        }
    }

    /// The same partition as [`crate::lifecycle`] would record it.
    pub fn record(&self, i: usize) -> Partition {
        let p = &self.parts[i];
        Partition {
            phase: p.phase(),
            op: match &p.status {
                Status::Busy { kind, done, .. } => Some(InFlight {
                    kind: *kind,
                    step: done.len() as u8,
                }),
                _ => None,
            },
            running: p.guest_runs(),
            version: p.version,
            epoch: p.epoch,
            uncertain: p.uncertain,
            memory: p.memory,
            progress: p.progress,
            last: p.last,
            live: p.live,
        }
    }
}

fn busy(kind: Kind) -> Status {
    Status::Busy {
        kind,
        done: Vec::new(),
        todo: kind.steps().to_vec(),
    }
}

/// The partition fails. A running operation is reported as interrupted. A
/// quarantined partition stays quarantined.
fn failed(p: &mut RefPart, i: usize, uncertain: u8, events: &mut Vec<Event>) {
    let part = Part(i as u8);
    if let Status::Busy { kind, .. } = p.status {
        events.push(Event::Interrupted { part, kind });
    }
    p.uncertain |= uncertain & ALL;
    if p.status == Status::Quarantined {
        events.push(Event::Quarantined { part });
    } else {
        p.status = Status::Failed;
        events.push(Event::Failed { part });
    }
    p.version = p.version.wrapping_add(1);
}

/// The next state, the response and the events, for one input.
pub fn next(state: &Reference, input: &Input) -> (Reference, Response, Vec<Event>) {
    let mut s = state.clone();
    let mut events = Vec::new();
    let response = match *input {
        Input::Tick => {
            s.now = s.now.wrapping_add(1);
            for i in 0..s.parts.len() {
                let platform = s.platform;
                let p = &mut s.parts[i];
                if p.guest_runs() {
                    p.progress = p.progress.wrapping_add(1);
                }
                perform(p, i, platform, &mut events);
            }
            Response::Done
        }
        Input::Request(r) => {
            let a = r.authorization;
            let i = usize::from(a.part.0);
            if !s.endpoint {
                Response::Refused(Refusal::NoEndpoint)
            } else if i >= s.parts.len() {
                Response::Refused(Refusal::UnknownPartition)
            } else {
                let refusal = admissible(&s, &a);
                let p = &mut s.parts[i];
                match refusal {
                    Ok(()) => {
                        p.last = Some(a);
                        p.status = busy(Kind::of(a.operation));
                        p.version = p.version.wrapping_add(1);
                        Response::Accepted
                    }
                    Err(response) => response,
                }
            }
        }
        Input::Exit { part, outcome } => {
            let i = usize::from(part.0);
            match s.parts.get(i) {
                Some(p) if p.guest_runs() => match outcome {
                    Outcome::Resume | Outcome::Emulate(_) | Outcome::Inject(_) => Response::Done,
                    Outcome::Request(request) => {
                        let p = &mut s.parts[i];
                        if matches!(p.status, Status::Busy { .. }) {
                            Response::Refused(Refusal::Busy)
                        } else {
                            p.status = busy(match request {
                                GuestRequest::Reboot => Kind::Reboot,
                                GuestRequest::Shutdown => Kind::Shutdown,
                            });
                            p.version = p.version.wrapping_add(1);
                            Response::Accepted
                        }
                    }
                    Outcome::Fail(cause) => {
                        if matches!(cause, Cause::EntryFailed { .. } | Cause::TablesStale { .. }) {
                            events.push(Event::Defect { part });
                        }
                        failed(&mut s.parts[i], i, 0, &mut events);
                        Response::Done
                    }
                    Outcome::Platform(_) => {
                        escalate(&mut s, 0, &mut events);
                        Response::Done
                    }
                },
                _ => Response::Ignored,
            }
        }
        Input::Fail(part) => {
            let i = usize::from(part.0);
            match s.parts.get_mut(i) {
                Some(p) => match p.status.clone() {
                    Status::Busy { kind, todo, .. } => {
                        let step = todo[0];
                        if step == Step::Revalidate {
                            p.status = p.phase_status();
                            p.version = p.version.wrapping_add(1);
                            events.push(Event::Refused { part, kind });
                        } else {
                            events.push(Event::StepFailed { part, kind, step });
                            p.uncertain |= step.touches();
                            p.version = p.version.wrapping_add(1);
                            if kind == Kind::Recover {
                                p.status = Status::Quarantined;
                                events.push(Event::Quarantined { part });
                            } else {
                                p.status = Status::Failed;
                                events.push(Event::Failed { part });
                            }
                        }
                        Response::Done
                    }
                    _ => Response::Ignored,
                },
                None => Response::Ignored,
            }
        }
        Input::Write { part, value } => match s.parts.get_mut(usize::from(part.0)) {
            Some(p) if p.guest_runs() => {
                p.memory = mix(p.memory, value);
                Response::Done
            }
            _ => Response::Ignored,
        },
        Input::Live { part, matches } => match s.parts.get_mut(usize::from(part.0)) {
            Some(p) => {
                p.live = matches;
                Response::Done
            }
            None => Response::Ignored,
        },
        Input::Fault { scope, uncertain } => {
            let names = |k: u8| parts_has(scope, k);
            let exists = (0..16u8).all(|k| !names(k) || usize::from(k) < s.parts.len());
            let any = (0..16u8).any(names);
            match scope {
                Scope::Parts(_) if !exists || !any => escalate(&mut s, uncertain, &mut events),
                Scope::Platform => escalate(&mut s, uncertain, &mut events),
                Scope::Parts(parts) => {
                    for i in 0..s.parts.len() {
                        if parts.has(Part(i as u8)) {
                            failed(&mut s.parts[i], i, uncertain, &mut events);
                        }
                    }
                }
            }
            Response::Done
        }
        Input::Endpoint(up) => {
            s.endpoint = up;
            Response::Done
        }
    };
    (s, response, events)
}

impl RefPart {
    /// The status an operation returns to when it is refused at execution.
    fn phase_status(&self) -> Status {
        match self.phase() {
            Phase::Stopped => Status::Stopped,
            Phase::Running => Status::Running,
            Phase::Failed => Status::Failed,
            Phase::Quarantined => Status::Quarantined,
        }
    }
}

/// Every partition fails, and the platform's guarantees are gone.
fn escalate(s: &mut Reference, uncertain: u8, events: &mut Vec<Event>) {
    s.platform = false;
    events.push(Event::Escalated);
    for i in 0..s.parts.len() {
        failed(&mut s.parts[i], i, uncertain, events);
    }
}

/// The checks of a management request, in their order.
fn admissible(s: &Reference, a: &Authorization) -> Result<(), Response> {
    let refuse = |r| Err(Response::Refused(r));
    let p = &s.parts[usize::from(a.part.0)];
    if (a.plan, a.boot) != (s.plan, s.boot) {
        return refuse(Refusal::WrongBinding);
    }
    if s.now > a.until {
        return refuse(Refusal::Expired);
    }
    match p.last {
        Some(last) if last == *a => return Err(Response::Repeated),
        Some(last) if a.nonce <= last.nonce => return refuse(Refusal::Replayed),
        _ => {}
    }
    if p.status == Status::Quarantined {
        return refuse(Refusal::Quarantined);
    }
    if a.version != p.version {
        return refuse(Refusal::Stale);
    }
    if matches!(p.status, Status::Busy { .. }) {
        return refuse(Refusal::Busy);
    }
    if p.phase() != Kind::of(a.operation).from() {
        return refuse(Refusal::WrongPhase);
    }
    Ok(())
}

/// One step of the operation in progress, if any.
fn perform(p: &mut RefPart, i: usize, platform: bool, events: &mut Vec<Event>) {
    let part = Part(i as u8);
    let Status::Busy { kind, done, todo } = &mut p.status else {
        return;
    };
    let kind = *kind;
    let step = todo.remove(0);
    match step {
        Step::Revalidate => {
            let certain = p.uncertain == 0 || kind == Kind::Recover;
            if !(platform && p.live && certain) {
                p.status = match kind.from() {
                    Phase::Stopped => Status::Stopped,
                    Phase::Running => Status::Running,
                    _ => Status::Failed,
                };
                p.version = p.version.wrapping_add(1);
                events.push(Event::Refused { part, kind });
                return;
            }
        }
        Step::Scrub => p.memory = 0,
        Step::Observe => p.uncertain = 0,
        Step::Load => p.memory = IMAGE,
        Step::Launch => p.epoch = p.epoch.wrapping_add(1),
        Step::Quiesce | Step::ResetDevices => {}
    }
    done.push(step);
    if todo.is_empty() {
        p.status = match kind.to() {
            Phase::Stopped => Status::Stopped,
            _ => Status::Running,
        };
        p.version = p.version.wrapping_add(1);
        events.push(Event::Completed { part, kind });
    }
}

fn parts_has(scope: Scope, k: u8) -> bool {
    match scope {
        Scope::Parts(p) => p.has(Part(k)),
        Scope::Platform => false,
    }
}
