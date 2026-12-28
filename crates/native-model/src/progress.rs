// SPDX-License-Identifier: Apache-2.0
//! Partition lifecycle with asynchronous completion, separate logical
//! time and scheduled progress. The optimized model; the readable one is
//! [`crate::progress_reference`].
//!
//! The simpler [`crate::lifecycle`] lets every step of an operation succeed on the next
//! tick and advances every running guest on every tick. Both hide assumptions.
//! Here:
//!
//! - **Steps are commands to an environment** (processors, devices, memory
//!   engines) that answer with a completion report, [`Input::Done`], or never.
//!   A report may come late, twice, out of order, for an operation that has
//!   already ended, or not at all. Only a report naming the operation instance
//!   and the step awaited is acted on; every other report changes nothing.
//! - **Logical time is the monitor's own counter**, advanced by
//!   [`Input::Clock`]. Each awaited step has a deadline in that time. When it
//!   passes, the step has failed, whatever the environment does later: no
//!   operation waits forever, and this needs no assumption about the
//!   environment.
//! - **A guest makes progress only when the environment runs it**,
//!   [`Input::Run`]. Nothing advances a partition unconditionally. What the
//!   model shows about a peer is that no input concerning another partition
//!   changes whether the peer may run, or anything else in its record; whether
//!   it does run depends on the environment's fairness, which is assumed, not
//!   verified.
//! - **Failures are classified** ([`Containment`]): only those attributable to
//!   partitions stay local; monitor integrity, platform and unknown reach the
//!   platform, and unknown is never taken as local.
//! - **Separate authorities** (docs/specifications/authorities.md): operations on one
//!   partition (an [`Authorization`]); containment of one *instance*, bound to
//!   its execution epoch (the default); containment of whichever instance
//!   occupies a *partition*; *platform-wide* containment; *platform recovery*,
//!   bound to the failure epoch and to the post-failure evidence; and
//!   *revocation*. Containment only stops; recovery only restores the platform
//!   guarantees. Every scope has its own numbers used once, issued by one
//!   configured sequencing authority; another sequencer is refused.
//! - **Revocation is effective only when acknowledged**: issuing a newer
//!   authorization elsewhere says nothing about the monitor; a revocation the
//!   monitor has accepted raises the scope's floor, and only then are older
//!   numbers refused.
//! - **Freshness**: the logical clock can stall, go back, run out or lose
//!   continuity. When that is detected (or at its limit) freshness is lost:
//!   operations in progress fail, nothing that needs freshness is accepted
//!   until a new boot. Containment of one instance, bound to its epoch, is
//!   still accepted; partition-wide and platform-wide containment are refused
//!   (`no-freshness`) unless the configuration carries an *emergency
//!   authorization policy* (docs/specifications/authorities.md, section 7, C7). The monitor's own
//!   containment, on a fault, needs no order and is never refused.
//! - **Identifiers are bounded budgets**: operation instance numbers,
//!   execution epochs and platform failure epochs; each, when used up, refuses
//!   what would reuse it.
//! - **Budgets are per partition**: one operation at a time each, a deadline
//!   per step, a bounded space of operation instance numbers (used up, the
//!   partition refuses new operations rather than reuse a number a late report
//!   may still carry), and no pool shared between partitions (a shared pool lets one
//!   partition's operations refuse another's; see the tests).
//!
//! Timing is not modelled: a clock tick has no duration.
use crate::authorization::{Authorization, BootId, Part, PlanId, Refusal, Request, Sequencer};
use crate::exit::{self, Cause, GuestRequest, Outcome};
use crate::lifecycle::{mix, runs_during, InFlight, Kind, Phase, Step, ALL, CORES, IMAGE, MEMORY};
use crate::scope::{Containment, Parts};

/// Clock ticks a step may take before it counts as failed.
pub const STEP_BUDGET: u64 = 4;

/// What the environment's report, or its absence, leaves uncertain, for a
/// step that did not complete. A processor that did not confirm it stopped,
/// or started, may still execute the guest, which may still write its memory.
pub const fn unconfirmed(step: Step) -> u8 {
    match step {
        Step::Quiesce | Step::Launch => CORES | MEMORY,
        other => other.touches(),
    }
}

/// The logical clock's last usable value: it never wraps.
pub const CLOCK_LIMIT: u64 = u64::MAX - 2 * STEP_BUDGET;

/// What an order does, and with which authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum OrderKind {
    /// Stop the instance with this execution epoch, if it still occupies the
    /// partition. The default kind of containment.
    ContainInstance { part: Part, epoch: u32 },
    /// Stop whichever instance occupies the partition. Explicit authority.
    ContainPartition { part: Part },
    /// Stop every partition.
    ContainPlatform,
    /// Restore the platform guarantees withdrawn by the failure with this
    /// epoch, on the strength of this post-failure observation.
    RecoverPlatform { failure_epoch: u32, evidence: u64 },
    /// Raise the partition's operation floor to the order's number: every
    /// authorization numbered at or below it is refused from then on.
    Revoke { part: Part },
}

/// An order of the containment, platform or revocation authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Order {
    pub kind: OrderKind,
    pub plan: PlanId,
    pub boot: BootId,
    pub sequencer: Sequencer,
    pub nonce: u64,
    pub until: u64,
}

/// A step awaiting its completion report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Pending {
    pub kind: Kind,
    /// Index of the awaited step in `kind.steps()`. Revalidation, index 0, is
    /// done when the operation is accepted, so this is at least 1.
    pub step: u8,
    /// The operation instance. Reports name it.
    pub id: u32,
    /// The last clock value at which the report is still accepted.
    pub deadline: u64,
}

impl Pending {
    pub fn awaited(self) -> Option<Step> {
        self.kind.steps().get(usize::from(self.step)).copied()
    }
    fn as_in_flight(self) -> InFlight {
        InFlight {
            kind: self.kind,
            step: self.step,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Record {
    pub phase: Phase,
    pub op: Option<Pending>,
    pub running: bool,
    pub version: u32,
    pub epoch: u32,
    pub uncertain: u8,
    pub memory: u64,
    /// Units of guest execution: counts [`Input::Run`] while running.
    pub progress: u64,
    pub last: Option<Authorization>,
    /// The highest number used or revoked in the partition's operation scope.
    pub floor: u64,
    /// The last number accepted in the partition's containment scope.
    pub contain_last: Option<u64>,
    pub live: bool,
    /// The next operation instance number.
    pub next_id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Input {
    /// Logical time advances by one.
    Clock,
    /// The environment runs this partition's guest for one unit.
    Run(Part),
    Write {
        part: Part,
        value: u64,
    },
    Request(Request),
    /// An order: containment, platform recovery or revocation.
    Order(Order),
    /// The clock is found stalled, gone back or discontinuous, by a check
    /// independent of it.
    ClockFault,
    /// A completion report from the environment.
    Done {
        part: Part,
        id: u32,
        step: u8,
        ok: bool,
    },
    Exit {
        part: Part,
        outcome: Outcome,
    },
    Fault {
        containment: Containment,
        uncertain: u8,
    },
    Live {
        part: Part,
        matches: bool,
    },
    /// A new observation of the platform-wide guarantees, with its identity.
    PlatformObserved {
        evidence: u64,
        holds: bool,
    },
    Endpoint(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    Accepted,
    Refused(Refusal),
    Repeated,
    Ignored,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Completed {
        part: Part,
        kind: Kind,
    },
    StepFailed {
        part: Part,
        kind: Kind,
        step: Step,
    },
    TimedOut {
        part: Part,
        kind: Kind,
        step: Step,
    },
    Interrupted {
        part: Part,
        kind: Kind,
    },
    Failed {
        part: Part,
    },
    Quarantined {
        part: Part,
    },
    Defect {
        part: Part,
    },
    /// A report for another operation instance: late, or for one that ended.
    Stale {
        part: Part,
    },
    /// A second report for a step already completed.
    Duplicate {
        part: Part,
    },
    /// A report for a step not yet awaited.
    Early {
        part: Part,
    },
    Contained {
        part: Part,
    },
    Escalated {
        class: Containment,
    },
    PlatformRecovered,
    /// A revocation took effect: numbers at or below `floor` are refused.
    Revoked {
        part: Part,
        floor: u64,
    },
    /// Freshness lost; operations in progress end.
    ClockLost,
}

pub type Sink<'s> = dyn FnMut(Event) + 's;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine<const N: usize> {
    pub(crate) parts: [Record; N],
    pub(crate) n: u8,
    pub(crate) plan: PlanId,
    pub(crate) boot: BootId,
    pub(crate) now: u64,
    pub(crate) endpoint: bool,
    pub(crate) platform: bool,
    /// The configured sequencing authority.
    pub(crate) sequencer: Sequencer,
    /// Whether the logical clock is trusted.
    pub(crate) fresh: bool,
    /// Counts escalations; `u32::MAX` means used up.
    pub(crate) failure_epoch: u32,
    /// The current post-failure observation that holds, if any.
    pub(crate) evidence: Option<u64>,
    pub(crate) platform_contain_last: Option<u64>,
    pub(crate) recover_last: Option<u64>,
    /// The emergency authorization policy of docs/specifications/authorities.md, section 7: whether
    /// partition-wide and platform-wide containment orders are accepted
    /// without freshness. Configuration, fixed for a boot; off by default.
    pub(crate) emergency: bool,
}

pub const fn work_bound(n: usize) -> usize {
    2 * n + 2
}

impl<const N: usize> Machine<N> {
    pub fn new(n: usize, plan: PlanId, boot: BootId) -> Option<Self> {
        if n == 0 || n > N || n > 16 {
            return None;
        }
        let idle = Record {
            live: true,
            ..Record::default()
        };
        Some(Self {
            parts: [idle; N],
            n: n as u8,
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
        })
    }
    /// The same machine configured with an emergency authorization policy
    /// (docs/specifications/authorities.md, section 7), or explicitly without one.
    pub fn with_emergency_policy(mut self, permit: bool) -> Self {
        self.emergency = permit;
        self
    }
    pub fn emergency_policy(&self) -> bool {
        self.emergency
    }
    pub fn parts(&self) -> &[Record] {
        &self.parts[..usize::from(self.n)]
    }
    pub fn part(&self, p: Part) -> Option<&Record> {
        self.parts().get(usize::from(p.0))
    }
    pub fn now(&self) -> u64 {
        self.now
    }
    pub fn plan(&self) -> PlanId {
        self.plan
    }
    pub fn boot(&self) -> BootId {
        self.boot
    }
    pub fn platform(&self) -> bool {
        self.platform
    }
    pub fn endpoint(&self) -> bool {
        self.endpoint
    }
    pub fn evidence(&self) -> Option<u64> {
        self.evidence
    }
    pub fn fresh(&self) -> bool {
        self.fresh
    }
    pub fn failure_epoch(&self) -> u32 {
        self.failure_epoch
    }
    pub fn sequencer(&self) -> Sequencer {
        self.sequencer
    }
    #[doc(hidden)]
    pub fn set_for_tests(&mut self, now: u64, failure_epoch: u32) {
        self.now = now;
        self.failure_epoch = failure_epoch;
    }
    #[doc(hidden)]
    pub fn replace_for_tests(&mut self, p: Part, record: Record) {
        if let Some(r) = self.get(p) {
            *r = record;
        }
    }

    fn get(&mut self, p: Part) -> Option<&mut Record> {
        let n = usize::from(self.n);
        self.parts[..n].get_mut(usize::from(p.0))
    }

    pub fn apply(&mut self, input: Input, sink: &mut Sink) -> (Response, usize) {
        let mut work = 1;
        let response = match input {
            Input::Clock => {
                if !self.fresh {
                    Response::Ignored
                } else if self.now >= CLOCK_LIMIT {
                    self.lose_freshness(&mut work, sink);
                    Response::Done
                } else {
                    self.now += 1;
                    let now = self.now;
                    for i in 0..self.n {
                        work += 1;
                        expire(&mut self.parts[usize::from(i)], Part(i), now, sink);
                    }
                    Response::Done
                }
            }
            Input::ClockFault => {
                if self.fresh {
                    self.lose_freshness(&mut work, sink);
                    Response::Done
                } else {
                    Response::Ignored
                }
            }
            Input::Run(part) => match self.get(part) {
                Some(p) if p.running => {
                    p.progress = p.progress.wrapping_add(1);
                    Response::Done
                }
                _ => Response::Ignored,
            },
            Input::Write { part, value } => match self.get(part) {
                Some(p) if p.running => {
                    p.memory = mix(p.memory, value);
                    Response::Done
                }
                _ => Response::Ignored,
            },
            Input::Request(r) => self.request(r),
            Input::Order(order) => self.order(order, &mut work, sink),
            Input::Done { part, id, step, ok } => self.done(part, id, step, ok, sink),
            Input::Exit { part, outcome } => self.exit(part, outcome, &mut work, sink),
            Input::Fault {
                containment,
                uncertain,
            } => {
                self.fault(containment, uncertain, &mut work, sink);
                Response::Done
            }
            Input::Live { part, matches } => match self.get(part) {
                Some(p) => {
                    p.live = matches;
                    Response::Done
                }
                None => Response::Ignored,
            },
            Input::PlatformObserved { evidence, holds } => {
                self.evidence = holds.then_some(evidence);
                Response::Done
            }
            Input::Endpoint(up) => {
                self.endpoint = up;
                Response::Done
            }
        };
        (response, work)
    }

    /// Revalidation, at acceptance: nothing has changed yet, and nothing will
    /// change before the first command is issued.
    fn revalidates(&self, p: &Record, kind: Kind) -> bool {
        self.platform && p.live && (p.uncertain == 0 || kind == Kind::Recover)
    }

    fn request(&mut self, r: Request) -> Response {
        use Refusal::*;
        let a = r.authorization;
        if !self.endpoint {
            return Response::Refused(NoEndpoint);
        }
        let (plan, boot, now) = (self.plan, self.boot, self.now);
        let Some(p) = self.part(a.part).copied() else {
            return Response::Refused(UnknownPartition);
        };
        if a.plan != plan || a.boot != boot {
            return Response::Refused(WrongBinding);
        }
        if a.sequencer != self.sequencer {
            return Response::Refused(WrongSequencer);
        }
        if !self.fresh {
            return Response::Refused(NoFreshness);
        }
        if now > a.until {
            return Response::Refused(Expired);
        }
        if p.last == Some(a) {
            return Response::Repeated;
        }
        if a.nonce <= p.floor {
            let used = p.last.map_or(0, |l| l.nonce);
            return Response::Refused(if a.nonce > used { Revoked } else { Replayed });
        }
        if p.phase == Phase::Quarantined {
            return Response::Refused(Quarantined);
        }
        if a.version != p.version {
            return Response::Refused(Stale);
        }
        if p.op.is_some() {
            return Response::Refused(Busy);
        }
        let kind = Kind::of(a.operation);
        if p.phase != kind.from() {
            return Response::Refused(WrongPhase);
        }
        if p.next_id == u32::MAX || launches(kind) && p.epoch == u32::MAX {
            return Response::Refused(Exhausted);
        }
        if !self.revalidates(&p, kind) {
            return Response::Refused(Revalidation);
        }
        if let Some(p) = self.get(a.part) {
            p.last = Some(a);
            p.floor = a.nonce;
            begin(p, kind, now);
        }
        Response::Accepted
    }

    fn done(&mut self, part: Part, id: u32, step: u8, ok: bool, sink: &mut Sink) -> Response {
        let now = self.now;
        let Some(p) = self.get(part) else {
            return Response::Ignored;
        };
        let Some(op) = p.op.filter(|op| op.id == id) else {
            sink(Event::Stale { part });
            return Response::Ignored;
        };
        if step != op.step {
            sink(if step < op.step {
                Event::Duplicate { part }
            } else {
                Event::Early { part }
            });
            return Response::Ignored;
        }
        let Some(awaited) = op.awaited() else {
            return Response::Ignored;
        };
        if !ok {
            sink(Event::StepFailed {
                part,
                kind: op.kind,
                step: awaited,
            });
            give_up(p, part, op.kind, awaited.touches(), sink);
            return Response::Done;
        }
        match awaited {
            Step::Quiesce => p.running = false,
            Step::Scrub => p.memory = 0,
            Step::Observe => p.uncertain = 0,
            Step::Load => p.memory = IMAGE,
            Step::Launch => {
                p.running = true;
                p.epoch = p.epoch.wrapping_add(1);
            }
            Step::Revalidate | Step::ResetDevices => {}
        }
        let next = Pending {
            step: op.step + 1,
            deadline: now.wrapping_add(STEP_BUDGET),
            ..op
        };
        if next.awaited().is_some() {
            p.op = Some(next);
        } else {
            p.op = None;
            p.phase = op.kind.to();
            p.version = p.version.wrapping_add(1);
            sink(Event::Completed {
                part,
                kind: op.kind,
            });
        }
        Response::Done
    }

    fn exit(
        &mut self,
        part: Part,
        outcome: Outcome,
        work: &mut usize,
        sink: &mut Sink,
    ) -> Response {
        let (platform, now, fresh) = (self.platform, self.now, self.fresh);
        let Some(p) = self.get(part) else {
            return Response::Ignored;
        };
        if !p.running {
            return Response::Ignored;
        }
        match outcome {
            Outcome::Resume | Outcome::Emulate(_) | Outcome::Inject(_) => Response::Done,
            Outcome::Request(request) => {
                if p.op.is_some() {
                    return Response::Refused(Refusal::Busy);
                }
                let kind = match request {
                    GuestRequest::Reboot => Kind::Reboot,
                    GuestRequest::Shutdown => Kind::Shutdown,
                };
                if !fresh {
                    return Response::Refused(Refusal::NoFreshness);
                }
                if p.next_id == u32::MAX || launches(kind) && p.epoch == u32::MAX {
                    return Response::Refused(Refusal::Exhausted);
                }
                if !(platform && p.live && p.uncertain == 0) {
                    return Response::Refused(Refusal::Revalidation);
                }
                begin(p, kind, now);
                Response::Accepted
            }
            Outcome::Fail(cause) => {
                if matches!(cause, Cause::EntryFailed { .. } | Cause::TablesStale { .. }) {
                    sink(Event::Defect { part });
                }
                fail(p, part, 0, sink);
                Response::Done
            }
            Outcome::Platform(_) => {
                let class = exit::containment(outcome, part).unwrap_or(Containment::Unknown);
                self.escalate(class, 0, work, sink);
                Response::Done
            }
        }
    }

    fn fault(
        &mut self,
        containment: Containment,
        uncertain: u8,
        work: &mut usize,
        sink: &mut Sink,
    ) {
        let known = if self.n >= 16 {
            u16::MAX
        } else {
            (1u16 << self.n) - 1
        };
        match containment {
            Containment::Partitions(Parts(bits)) if bits != 0 && bits & !known == 0 => {
                for i in 0..self.n {
                    if Parts(bits).has(Part(i)) {
                        *work += 1;
                        fail(&mut self.parts[usize::from(i)], Part(i), uncertain, sink);
                    }
                }
            }
            // A scope that names nothing, or a partition that does not exist,
            // was not established.
            Containment::Partitions(_) => {
                self.escalate(Containment::Unknown, uncertain, work, sink)
            }
            class => self.escalate(class, uncertain, work, sink),
        }
    }

    fn escalate(&mut self, class: Containment, uncertain: u8, work: &mut usize, sink: &mut Sink) {
        self.platform = false;
        // Whatever was observed of the platform before is no evidence now: it
        // must be observed again before recovery (docs/specifications/partition-operations.md, rule 9). A new
        // failure epoch invalidates every recovery order issued for an earlier
        // one.
        self.evidence = None;
        self.failure_epoch = self.failure_epoch.saturating_add(1);
        sink(Event::Escalated { class });
        for i in 0..self.n {
            *work += 1;
            fail(&mut self.parts[usize::from(i)], Part(i), uncertain, sink);
        }
    }

    /// Freshness is lost: no operation in progress can trust its deadline any
    /// more, so each ends as if its step had not been confirmed. Running
    /// guests are not touched.
    fn lose_freshness(&mut self, work: &mut usize, sink: &mut Sink) {
        self.fresh = false;
        sink(Event::ClockLost);
        for i in 0..self.n {
            *work += 1;
            let p = &mut self.parts[usize::from(i)];
            if let Some(op) = p.op {
                if let Some(step) = op.awaited() {
                    sink(Event::TimedOut {
                        part: Part(i),
                        kind: op.kind,
                        step,
                    });
                    give_up(p, Part(i), op.kind, unconfirmed(step), sink);
                }
            }
        }
    }

    /// The checks every order shares, in their order. Containment of one
    /// instance does not need freshness; broad containment needs it unless the
    /// emergency policy permits otherwise (docs/specifications/authorities.md, section 7). When the clock is
    /// not trusted an order's expiry cannot be judged and is not checked.
    fn order_refusal(
        &self,
        o: &Order,
        last: Option<u64>,
        needs_freshness: bool,
    ) -> Option<Refusal> {
        if !self.endpoint {
            return Some(Refusal::NoEndpoint);
        }
        if o.plan != self.plan || o.boot != self.boot {
            return Some(Refusal::WrongBinding);
        }
        if o.sequencer != self.sequencer {
            return Some(Refusal::WrongSequencer);
        }
        if needs_freshness && !self.fresh {
            return Some(Refusal::NoFreshness);
        }
        if self.fresh && self.now > o.until {
            return Some(Refusal::Expired);
        }
        if last.is_some_and(|l| o.nonce <= l) {
            return Some(Refusal::Replayed);
        }
        None
    }

    fn order(&mut self, o: Order, work: &mut usize, sink: &mut Sink) -> Response {
        let n = self.n;
        let exists = |p: Part| p.0 < n;
        match o.kind {
            OrderKind::ContainInstance { part, .. }
            | OrderKind::ContainPartition { part }
            | OrderKind::Revoke { part }
                if !exists(part) =>
            {
                Response::Refused(Refusal::UnknownPartition)
            }
            OrderKind::ContainInstance { part, epoch } => {
                let p = self.parts[usize::from(part.0)];
                if let Some(r) = self.order_refusal(&o, p.contain_last, false) {
                    return Response::Refused(r);
                }
                if p.epoch != epoch {
                    return Response::Refused(Refusal::WrongInstance);
                }
                self.contain_one(part, o.nonce, sink)
            }
            OrderKind::ContainPartition { part } => {
                let last = self.parts[usize::from(part.0)].contain_last;
                if let Some(r) = self.order_refusal(&o, last, !self.emergency) {
                    return Response::Refused(r);
                }
                self.contain_one(part, o.nonce, sink)
            }
            OrderKind::ContainPlatform => {
                let broad = !self.emergency;
                if let Some(r) = self.order_refusal(&o, self.platform_contain_last, broad) {
                    return Response::Refused(r);
                }
                self.platform_contain_last = Some(o.nonce);
                for i in 0..self.n {
                    *work += 1;
                    sink(Event::Contained { part: Part(i) });
                    fail(&mut self.parts[usize::from(i)], Part(i), 0, sink);
                }
                Response::Accepted
            }
            OrderKind::Revoke { part } => {
                let floor = self.parts[usize::from(part.0)].floor;
                if let Some(r) = self.order_refusal(&o, Some(floor), false) {
                    return Response::Refused(r);
                }
                self.parts[usize::from(part.0)].floor = o.nonce;
                sink(Event::Revoked {
                    part,
                    floor: o.nonce,
                });
                Response::Accepted
            }
            OrderKind::RecoverPlatform {
                failure_epoch,
                evidence,
            } => {
                if let Some(r) = self.order_refusal(&o, self.recover_last, true) {
                    return Response::Refused(r);
                }
                if self.platform {
                    return Response::Refused(Refusal::WrongPhase);
                }
                if self.failure_epoch == u32::MAX {
                    return Response::Refused(Refusal::Exhausted);
                }
                if failure_epoch != self.failure_epoch {
                    return Response::Refused(Refusal::WrongEvidence);
                }
                *work += usize::from(self.n);
                if self.parts().iter().any(|p| p.running || p.op.is_some()) {
                    return Response::Refused(Refusal::Busy);
                }
                match self.evidence {
                    None => return Response::Refused(Refusal::Revalidation),
                    Some(e) if e != evidence => return Response::Refused(Refusal::WrongEvidence),
                    Some(_) => {}
                }
                self.recover_last = Some(o.nonce);
                self.platform = true;
                sink(Event::PlatformRecovered);
                Response::Accepted
            }
        }
    }

    /// Stops one partition now. Needs no version: it only takes service away.
    fn contain_one(&mut self, part: Part, nonce: u64, sink: &mut Sink) -> Response {
        let p = &mut self.parts[usize::from(part.0)];
        p.contain_last = Some(nonce);
        sink(Event::Contained { part });
        fail(p, part, 0, sink);
        Response::Accepted
    }
}

/// Whether an operation launches a guest, and so needs a new execution epoch.
pub const fn launches(kind: Kind) -> bool {
    !matches!(kind, Kind::Stop | Kind::Shutdown)
}

fn begin(p: &mut Record, kind: Kind, now: u64) {
    p.op = Some(Pending {
        kind,
        step: 1,
        id: p.next_id,
        deadline: now.wrapping_add(STEP_BUDGET),
    });
    p.next_id = p.next_id.wrapping_add(1);
    p.version = p.version.wrapping_add(1);
}

/// The awaited step did not complete: its resources become uncertain; the
/// partition fails, or during recovery is quarantined.
fn give_up(p: &mut Record, part: Part, kind: Kind, uncertain: u8, sink: &mut Sink) {
    p.op = None;
    p.running = false;
    p.uncertain |= uncertain;
    p.version = p.version.wrapping_add(1);
    if kind == Kind::Recover {
        p.phase = Phase::Quarantined;
        sink(Event::Quarantined { part });
    } else {
        p.phase = Phase::Failed;
        sink(Event::Failed { part });
    }
}

fn expire(p: &mut Record, part: Part, now: u64, sink: &mut Sink) {
    let Some(op) = p.op else {
        return;
    };
    if now <= op.deadline {
        return;
    }
    let Some(step) = op.awaited() else {
        return;
    };
    sink(Event::TimedOut {
        part,
        kind: op.kind,
        step,
    });
    give_up(p, part, op.kind, unconfirmed(step), sink);
}

fn fail(p: &mut Record, part: Part, uncertain: u8, sink: &mut Sink) {
    if let Some(op) = p.op {
        sink(Event::Interrupted {
            part,
            kind: op.kind,
        });
    }
    p.op = None;
    p.running = false;
    p.uncertain |= uncertain & ALL;
    if p.phase == Phase::Quarantined {
        sink(Event::Quarantined { part });
    } else {
        p.phase = Phase::Failed;
        sink(Event::Failed { part });
    }
    p.version = p.version.wrapping_add(1);
}

/// S1: a record is consistent with itself and with the clock.
pub fn record_well_formed(p: &Record, now: u64) -> bool {
    let op_fits = match p.op {
        None => true,
        Some(op) => {
            op.step >= 1
                && usize::from(op.step) < op.kind.steps().len()
                && p.phase == op.kind.from()
                && p.running == runs_during(op.as_in_flight())
                && op.deadline >= now
                && op.deadline - now <= STEP_BUDGET
                && op.id < p.next_id
                && (p.uncertain == 0
                    || op.kind == Kind::Recover
                        && !op.kind.steps()[..usize::from(op.step)].contains(&Step::Observe))
        }
    };
    let idle_fits = p.op.is_some()
        || match p.phase {
            Phase::Running => p.running,
            _ => !p.running,
        };
    let certain = !matches!(p.phase, Phase::Stopped | Phase::Running) || p.uncertain == 0;
    let quarantine = p.phase != Phase::Quarantined || p.op.is_none();
    let floor = p.last.is_none_or(|l| l.nonce <= p.floor);
    op_fits && idle_fits && certain && quarantine && floor && p.uncertain & !ALL == 0
}

/// S1 for the machine; with S13: while the platform guarantees are withdrawn,
/// no guest runs and no operation is in progress.
pub fn well_formed<const N: usize>(m: &Machine<N>) -> bool {
    let n = usize::from(m.n);
    (1..=N.min(16)).contains(&n)
        && m.now <= CLOCK_LIMIT
        && (m.fresh || m.parts[..n].iter().all(|p| p.op.is_none()))
        && m.parts[..n].iter().all(|p| record_well_formed(p, m.now))
        && (m.platform || m.parts[..n].iter().all(|p| !p.running && p.op.is_none()))
}

/// The partition an input concerns alone, if any.
pub fn concerns(input: &Input) -> Option<Part> {
    match *input {
        Input::Run(part)
        | Input::Write { part, .. }
        | Input::Done { part, .. }
        | Input::Live { part, .. } => Some(part),
        Input::Request(r) => Some(r.authorization.part),
        Input::Exit { part, outcome } => (!matches!(outcome, Outcome::Platform(_))).then_some(part),
        Input::Order(o) => match o.kind {
            OrderKind::ContainInstance { part, .. }
            | OrderKind::ContainPartition { part }
            | OrderKind::Revoke { part } => Some(part),
            OrderKind::ContainPlatform | OrderKind::RecoverPlatform { .. } => None,
        },
        Input::Clock
        | Input::ClockFault
        | Input::Fault { .. }
        | Input::PlatformObserved { .. }
        | Input::Endpoint(_) => None,
    }
}

#[cfg(kani)]
impl<const N: usize> Machine<N> {
    pub(crate) fn any() -> Self {
        Self {
            parts: core::array::from_fn(|_| kani::any()),
            n: kani::any(),
            plan: kani::any(),
            boot: kani::any(),
            now: kani::any(),
            endpoint: kani::any(),
            platform: kani::any(),
            sequencer: kani::any(),
            fresh: kani::any(),
            failure_epoch: kani::any(),
            evidence: kani::any(),
            platform_contain_last: kani::any(),
            recover_last: kani::any(),
            emergency: kani::any(),
        }
    }
}
