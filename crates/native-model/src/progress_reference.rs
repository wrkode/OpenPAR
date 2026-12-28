// SPDX-License-Identifier: Apache-2.0
//! The asynchronous lifecycle of [`crate::progress`], written to be read: one
//! pure function from a whole state and an input to the next state, the
//! response and the reports. Each partition is described by what it is doing,
//! with the steps it has finished and the step it waits for spelled out.
//!
//! The rules, in the order they are applied:
//!
//! 1. Time is a counter. A step waits at most [`STEP_BUDGET`] ticks for its
//!    report; after that it has failed, and what it touched is uncertain.
//! 2. A report counts only if it names the operation instance and the step
//!    being waited for. Anything else is reported and changes nothing.
//! 3. A guest advances only when the environment runs it, and only while it
//!    runs.
//! 4. A failure attributable to partitions affects them alone; any other class
//!    stops every partition and withdraws the platform's guarantees.
//! 5. Containment stops; platform recovery restores the guarantees; neither
//!    starts anything. Containment of an instance acts only on that instance.
//! 6. Every scope's numbers come from the one configured sequencer and only
//!    grow; a revocation the monitor accepted raises the floor below which
//!    numbers are refused.
//! 7. Without a trusted clock, nothing that needs freshness is accepted, and
//!    operations in progress end. Containment of one instance needs no
//!    freshness; containment of a whole partition or of the platform needs it,
//!    unless an emergency authorization policy is configured.
//! 8. Identifiers that would be reused are refused instead.
use crate::authorization::{Authorization, BootId, Part, PlanId, Refusal, Request, Sequencer};
use crate::exit::{self, Cause, GuestRequest, Outcome};
use crate::lifecycle::{mix, Kind, Phase, Step, ALL, IMAGE};
use crate::progress::{
    launches, unconfirmed, Event, Input, Order, OrderKind, Pending, Record, Response, CLOCK_LIMIT,
    STEP_BUDGET,
};
use crate::scope::Containment;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Doing {
    Nothing,
    /// An operation instance, the steps finished, the step awaited and when
    /// the wait ends.
    Waiting {
        kind: Kind,
        id: u32,
        finished: Vec<Step>,
        awaiting: Step,
        until: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    pub phase: Phase,
    pub doing: Doing,
    pub version: u32,
    pub epoch: u32,
    pub uncertain: u8,
    pub memory: u64,
    pub progress: u64,
    pub last: Option<Authorization>,
    /// Numbers at or below this are spent or revoked in the operation scope.
    pub floor: u64,
    pub contain_last: Option<u64>,
    pub live: bool,
    pub next_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub parts: Vec<Partition>,
    pub plan: PlanId,
    pub boot: BootId,
    pub now: u64,
    pub endpoint: bool,
    pub platform: bool,
    pub sequencer: Sequencer,
    pub fresh: bool,
    pub failure_epoch: u32,
    pub evidence: Option<u64>,
    pub platform_contain_last: Option<u64>,
    pub recover_last: Option<u64>,
    /// An emergency authorization policy is configured (docs/specifications/authorities.md, section 7).
    pub emergency: bool,
}

impl Partition {
    /// The guest runs while running and idle, during an operation that began
    /// with it running until its processors are confirmed stopped, and once
    /// they are confirmed started.
    pub fn guest_runs(&self) -> bool {
        match &self.doing {
            Doing::Nothing => self.phase == Phase::Running,
            Doing::Waiting { kind, finished, .. } => {
                finished.contains(&Step::Launch)
                    || kind.from() == Phase::Running && !finished.contains(&Step::Quiesce)
            }
        }
    }
}

impl State {
    pub fn new(n: usize, plan: PlanId, boot: BootId) -> Self {
        let idle = Partition {
            phase: Phase::Stopped,
            doing: Doing::Nothing,
            version: 0,
            epoch: 0,
            uncertain: 0,
            memory: 0,
            progress: 0,
            last: None,
            floor: 0,
            contain_last: None,
            live: true,
            next_id: 0,
        };
        Self {
            parts: alloc::vec![idle; n],
            plan,
            boot,
            now: 0,
            endpoint: true,
            platform: true,
            sequencer: Sequencer(1),
            fresh: true,
            failure_epoch: 0,
            evidence: None,
            platform_contain_last: None,
            recover_last: None,
            emergency: false,
        }
    }

    /// The same partition as [`crate::progress`] records it.
    pub fn record(&self, i: usize) -> Record {
        let p = &self.parts[i];
        Record {
            phase: p.phase,
            op: match &p.doing {
                Doing::Nothing => None,
                Doing::Waiting {
                    kind,
                    id,
                    finished,
                    until,
                    ..
                } => Some(Pending {
                    kind: *kind,
                    step: finished.len() as u8,
                    id: *id,
                    deadline: *until,
                }),
            },
            running: p.guest_runs(),
            version: p.version,
            epoch: p.epoch,
            uncertain: p.uncertain,
            memory: p.memory,
            progress: p.progress,
            last: p.last,
            floor: p.floor,
            contain_last: p.contain_last,
            live: p.live,
            next_id: p.next_id,
        }
    }
}

fn start(p: &mut Partition, kind: Kind, now: u64) {
    p.doing = Doing::Waiting {
        kind,
        id: p.next_id,
        finished: alloc::vec![Step::Revalidate],
        awaiting: kind.steps()[1],
        until: now.wrapping_add(STEP_BUDGET),
    };
    p.next_id = p.next_id.wrapping_add(1);
    p.version = p.version.wrapping_add(1);
}

/// The awaited step did not complete.
fn abandon(p: &mut Partition, i: usize, kind: Kind, uncertain: u8, ev: &mut Vec<Event>) {
    p.doing = Doing::Nothing;
    p.uncertain |= uncertain;
    p.version = p.version.wrapping_add(1);
    let part = Part(i as u8);
    if kind == Kind::Recover {
        p.phase = Phase::Quarantined;
        ev.push(Event::Quarantined { part });
    } else {
        p.phase = Phase::Failed;
        ev.push(Event::Failed { part });
    }
}

fn failed(p: &mut Partition, i: usize, uncertain: u8, ev: &mut Vec<Event>) {
    let part = Part(i as u8);
    if let Doing::Waiting { kind, .. } = p.doing {
        ev.push(Event::Interrupted { part, kind });
    }
    p.doing = Doing::Nothing;
    p.uncertain |= uncertain & ALL;
    if p.phase == Phase::Quarantined {
        ev.push(Event::Quarantined { part });
    } else {
        p.phase = Phase::Failed;
        ev.push(Event::Failed { part });
    }
    p.version = p.version.wrapping_add(1);
}

fn escalate(s: &mut State, class: Containment, uncertain: u8, ev: &mut Vec<Event>) {
    s.platform = false;
    s.evidence = None;
    s.failure_epoch = s.failure_epoch.saturating_add(1);
    ev.push(Event::Escalated { class });
    for i in 0..s.parts.len() {
        failed(&mut s.parts[i], i, uncertain, ev);
    }
}

fn order_refusal(
    s: &State,
    o: &Order,
    last: Option<u64>,
    needs_freshness: bool,
) -> Option<Refusal> {
    if !s.endpoint {
        Some(Refusal::NoEndpoint)
    } else if (o.plan, o.boot) != (s.plan, s.boot) {
        Some(Refusal::WrongBinding)
    } else if o.sequencer != s.sequencer {
        Some(Refusal::WrongSequencer)
    } else if needs_freshness && !s.fresh {
        Some(Refusal::NoFreshness)
    } else if s.fresh && s.now > o.until {
        Some(Refusal::Expired)
    } else if matches!(last, Some(l) if o.nonce <= l) {
        Some(Refusal::Replayed)
    } else {
        None
    }
}

/// Freshness is lost; every operation in progress ends unconfirmed.
fn lose_freshness(s: &mut State, ev: &mut Vec<Event>) {
    s.fresh = false;
    ev.push(Event::ClockLost);
    for (i, p) in s.parts.iter_mut().enumerate() {
        if let Doing::Waiting { kind, awaiting, .. } = p.doing {
            ev.push(Event::TimedOut {
                part: Part(i as u8),
                kind,
                step: awaiting,
            });
            abandon(p, i, kind, unconfirmed(awaiting), ev);
        }
    }
}

fn request_refusal(s: &State, a: &Authorization) -> Option<Response> {
    let p = &s.parts[usize::from(a.part.0)];
    let kind = Kind::of(a.operation);
    let refuse = |r| Some(Response::Refused(r));
    if (a.plan, a.boot) != (s.plan, s.boot) {
        return refuse(Refusal::WrongBinding);
    }
    if a.sequencer != s.sequencer {
        return refuse(Refusal::WrongSequencer);
    }
    if !s.fresh {
        return refuse(Refusal::NoFreshness);
    }
    if s.now > a.until {
        return refuse(Refusal::Expired);
    }
    if p.last == Some(*a) {
        return Some(Response::Repeated);
    }
    let spent = p.last.map_or(0, |l| l.nonce);
    if a.nonce <= spent {
        return refuse(Refusal::Replayed);
    }
    if a.nonce <= p.floor {
        return refuse(Refusal::Revoked);
    }
    if p.phase == Phase::Quarantined {
        refuse(Refusal::Quarantined)
    } else if a.version != p.version {
        refuse(Refusal::Stale)
    } else if p.doing != Doing::Nothing {
        refuse(Refusal::Busy)
    } else if p.phase != kind.from() {
        refuse(Refusal::WrongPhase)
    } else if p.next_id == u32::MAX || (launches(kind) && p.epoch == u32::MAX) {
        refuse(Refusal::Exhausted)
    } else if !(s.platform && p.live && (p.uncertain == 0 || kind == Kind::Recover)) {
        refuse(Refusal::Revalidation)
    } else {
        None
    }
}

pub fn next(state: &State, input: &Input) -> (State, Response, Vec<Event>) {
    let mut s = state.clone();
    let mut ev = Vec::new();
    let n = s.parts.len();
    let response = match *input {
        Input::Clock if !s.fresh => Response::Ignored,
        Input::Clock if s.now >= CLOCK_LIMIT => {
            lose_freshness(&mut s, &mut ev);
            Response::Done
        }
        Input::Clock => {
            s.now += 1;
            for i in 0..n {
                let p = &mut s.parts[i];
                if let Doing::Waiting {
                    kind,
                    awaiting,
                    until,
                    ..
                } = p.doing
                {
                    if s.now > until {
                        ev.push(Event::TimedOut {
                            part: Part(i as u8),
                            kind,
                            step: awaiting,
                        });
                        abandon(p, i, kind, unconfirmed(awaiting), &mut ev);
                    }
                }
            }
            Response::Done
        }
        Input::ClockFault => {
            if s.fresh {
                lose_freshness(&mut s, &mut ev);
                Response::Done
            } else {
                Response::Ignored
            }
        }
        Input::Run(part) => match s.parts.get_mut(usize::from(part.0)) {
            Some(p) if p.guest_runs() => {
                p.progress = p.progress.wrapping_add(1);
                Response::Done
            }
            _ => Response::Ignored,
        },
        Input::Write { part, value } => match s.parts.get_mut(usize::from(part.0)) {
            Some(p) if p.guest_runs() => {
                p.memory = mix(p.memory, value);
                Response::Done
            }
            _ => Response::Ignored,
        },
        Input::Request(Request {
            authorization: a, ..
        }) => {
            if !s.endpoint {
                Response::Refused(Refusal::NoEndpoint)
            } else if usize::from(a.part.0) >= n {
                Response::Refused(Refusal::UnknownPartition)
            } else if let Some(r) = request_refusal(&s, &a) {
                r
            } else {
                let now = s.now;
                let p = &mut s.parts[usize::from(a.part.0)];
                p.last = Some(a);
                p.floor = a.nonce;
                start(p, Kind::of(a.operation), now);
                Response::Accepted
            }
        }
        Input::Order(o) => order(&mut s, &o, &mut ev),
        Input::Done { part, id, step, ok } => match s.parts.get_mut(usize::from(part.0)) {
            None => Response::Ignored,
            Some(p) => match p.doing.clone() {
                Doing::Waiting {
                    kind,
                    id: current,
                    mut finished,
                    awaiting,
                    ..
                } if current == id => {
                    let expected = finished.len() as u8;
                    if step < expected {
                        ev.push(Event::Duplicate { part });
                        Response::Ignored
                    } else if step > expected {
                        ev.push(Event::Early { part });
                        Response::Ignored
                    } else if !ok {
                        ev.push(Event::StepFailed {
                            part,
                            kind,
                            step: awaiting,
                        });
                        abandon(p, usize::from(part.0), kind, awaiting.touches(), &mut ev);
                        Response::Done
                    } else {
                        match awaiting {
                            Step::Scrub => p.memory = 0,
                            Step::Observe => p.uncertain = 0,
                            Step::Load => p.memory = IMAGE,
                            Step::Launch => p.epoch = p.epoch.wrapping_add(1),
                            _ => {}
                        }
                        finished.push(awaiting);
                        match kind.steps().get(finished.len()) {
                            Some(&following) => {
                                p.doing = Doing::Waiting {
                                    kind,
                                    id,
                                    finished,
                                    awaiting: following,
                                    until: s.now.wrapping_add(STEP_BUDGET),
                                };
                            }
                            None => {
                                p.doing = Doing::Nothing;
                                p.phase = kind.to();
                                p.version = p.version.wrapping_add(1);
                                ev.push(Event::Completed { part, kind });
                            }
                        }
                        Response::Done
                    }
                }
                _ => {
                    ev.push(Event::Stale { part });
                    Response::Ignored
                }
            },
        },
        Input::Exit { part, outcome } => {
            let i = usize::from(part.0);
            match s.parts.get(i) {
                Some(p) if p.guest_runs() => match outcome {
                    Outcome::Resume | Outcome::Emulate(_) | Outcome::Inject(_) => Response::Done,
                    Outcome::Request(request) => {
                        let (platform, now, fresh) = (s.platform, s.now, s.fresh);
                        let p = &mut s.parts[i];
                        let kind = match request {
                            GuestRequest::Reboot => Kind::Reboot,
                            GuestRequest::Shutdown => Kind::Shutdown,
                        };
                        if p.doing != Doing::Nothing {
                            Response::Refused(Refusal::Busy)
                        } else if !fresh {
                            Response::Refused(Refusal::NoFreshness)
                        } else if p.next_id == u32::MAX || (launches(kind) && p.epoch == u32::MAX) {
                            Response::Refused(Refusal::Exhausted)
                        } else if !(platform && p.live && p.uncertain == 0) {
                            Response::Refused(Refusal::Revalidation)
                        } else {
                            start(p, kind, now);
                            Response::Accepted
                        }
                    }
                    Outcome::Fail(cause) => {
                        if matches!(cause, Cause::EntryFailed { .. } | Cause::TablesStale { .. }) {
                            ev.push(Event::Defect { part });
                        }
                        failed(&mut s.parts[i], i, 0, &mut ev);
                        Response::Done
                    }
                    Outcome::Platform(_) => {
                        let class =
                            exit::containment(outcome, part).unwrap_or(Containment::Unknown);
                        escalate(&mut s, class, 0, &mut ev);
                        Response::Done
                    }
                },
                _ => Response::Ignored,
            }
        }
        Input::Fault {
            containment,
            uncertain,
        } => {
            match containment {
                Containment::Partitions(parts) => {
                    let named: Vec<usize> = (0..16).filter(|&k| parts.has(Part(k as u8))).collect();
                    if named.is_empty() || named.iter().any(|&k| k >= n) {
                        escalate(&mut s, Containment::Unknown, uncertain, &mut ev);
                    } else {
                        for k in named {
                            failed(&mut s.parts[k], k, uncertain, &mut ev);
                        }
                    }
                }
                class => escalate(&mut s, class, uncertain, &mut ev),
            }
            Response::Done
        }
        Input::Live { part, matches } => match s.parts.get_mut(usize::from(part.0)) {
            Some(p) => {
                p.live = matches;
                Response::Done
            }
            None => Response::Ignored,
        },
        Input::PlatformObserved { evidence, holds } => {
            s.evidence = if holds { Some(evidence) } else { None };
            Response::Done
        }
        Input::Endpoint(up) => {
            s.endpoint = up;
            Response::Done
        }
    };
    (s, response, ev)
}

/// An order of the containment, platform-recovery or revocation authority.
fn order(s: &mut State, o: &Order, ev: &mut Vec<Event>) -> Response {
    let n = s.parts.len();
    let target = match o.kind {
        OrderKind::ContainInstance { part, .. }
        | OrderKind::ContainPartition { part }
        | OrderKind::Revoke { part } => Some(usize::from(part.0)),
        _ => None,
    };
    if matches!(target, Some(i) if i >= n) {
        return Response::Refused(Refusal::UnknownPartition);
    }
    let contain = |s: &mut State, i: usize, nonce: u64, ev: &mut Vec<Event>| {
        s.parts[i].contain_last = Some(nonce);
        ev.push(Event::Contained {
            part: Part(i as u8),
        });
        failed(&mut s.parts[i], i, 0, ev);
        Response::Accepted
    };
    match o.kind {
        OrderKind::ContainInstance { epoch, .. } => {
            let i = target.unwrap_or(0);
            if let Some(r) = order_refusal(s, o, s.parts[i].contain_last, false) {
                Response::Refused(r)
            } else if s.parts[i].epoch != epoch {
                Response::Refused(Refusal::WrongInstance)
            } else {
                contain(s, i, o.nonce, ev)
            }
        }
        OrderKind::ContainPartition { .. } => {
            let i = target.unwrap_or(0);
            match order_refusal(s, o, s.parts[i].contain_last, !s.emergency) {
                Some(r) => Response::Refused(r),
                None => contain(s, i, o.nonce, ev),
            }
        }
        OrderKind::ContainPlatform => {
            match order_refusal(s, o, s.platform_contain_last, !s.emergency) {
                Some(r) => Response::Refused(r),
                None => {
                    s.platform_contain_last = Some(o.nonce);
                    for (i, p) in s.parts.iter_mut().enumerate() {
                        ev.push(Event::Contained {
                            part: Part(i as u8),
                        });
                        failed(p, i, 0, ev);
                    }
                    Response::Accepted
                }
            }
        }
        OrderKind::Revoke { part } => {
            let i = usize::from(part.0);
            match order_refusal(s, o, Some(s.parts[i].floor), false) {
                Some(r) => Response::Refused(r),
                None => {
                    s.parts[i].floor = o.nonce;
                    ev.push(Event::Revoked {
                        part,
                        floor: o.nonce,
                    });
                    Response::Accepted
                }
            }
        }
        OrderKind::RecoverPlatform {
            failure_epoch,
            evidence,
        } => {
            let busy = s
                .parts
                .iter()
                .any(|p| p.guest_runs() || p.doing != Doing::Nothing);
            if let Some(r) = order_refusal(s, o, s.recover_last, true) {
                Response::Refused(r)
            } else if s.platform {
                Response::Refused(Refusal::WrongPhase)
            } else if s.failure_epoch == u32::MAX {
                Response::Refused(Refusal::Exhausted)
            } else if failure_epoch != s.failure_epoch {
                Response::Refused(Refusal::WrongEvidence)
            } else if busy {
                Response::Refused(Refusal::Busy)
            } else if s.evidence.is_none() {
                Response::Refused(Refusal::Revalidation)
            } else if s.evidence != Some(evidence) {
                Response::Refused(Refusal::WrongEvidence)
            } else {
                s.recover_last = Some(o.nonce);
                s.platform = true;
                ev.push(Event::PlatformRecovered);
                Response::Accepted
            }
        }
    }
}
