// SPDX-License-Identifier: Apache-2.0
//! Partition lifecycle, recovery and failure propagation: the optimized model.
//!
//! Allocation-free, fixed capacity, mutation in place, bounded work per input:
//! the shape partition control would have in a monitor. [`crate::reference`]
//! states the same behaviour for reading; tests and proofs hold this model to
//! it.
//!
//! Each partition is a record of its own. Every input names the partition it
//! concerns, or is a tick or a fault with a computed scope. An input that
//! concerns one partition reads and writes that partition's record and the
//! platform-wide flags it is allowed to read, and nothing else. No position is
//! special: partition 0 has no role that partition 1 lacks.
//!
//! An operation is a sequence of steps, one per tick, so that inputs can arrive
//! between steps: concurrent requests, failures and interruptions all meet an
//! operation part way. The first step is always revalidation, which runs at
//! execution time, immediately before the first step that changes anything.
use crate::authorization::{Authorization, BootId, Operation, Part, PlanId, Refusal, Request};
use crate::exit::{Cause, GuestRequest, Outcome};
use crate::scope::Scope;

/// Contents of a partition's memory after its image is loaded.
pub const IMAGE: u64 = 0x1a4e_0000_0000_0001;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Phase {
    #[default]
    Stopped,
    Running,
    /// Stopped by a failure. Its uncertain resources are withdrawn from use.
    Failed,
    /// Withdrawn until a reconfiguration, which is a new plan. Final here.
    Quarantined,
}

impl Phase {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Failed => "failed",
            Self::Quarantined => "quarantined",
        }
    }
}

/// What an operation does. Reboot and shutdown come from the guest itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Kind {
    Start,
    Stop,
    Restart,
    Recover,
    Reboot,
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// Checks, now, that the operation may still run (docs/specifications/partition-operations.md, rule 4).
    Revalidate,
    /// Stops the guest's processors.
    Quiesce,
    ResetDevices,
    /// Clears the partition's memory.
    Scrub,
    /// Observes the partition's resources again (docs/specifications/partition-operations.md, rule 9).
    Observe,
    /// Copies the image into the partition's memory.
    Load,
    /// Starts the guest's processors.
    Launch,
}

use Step::*;
const START: [Step; 3] = [Revalidate, Load, Launch];
const STOP: [Step; 3] = [Revalidate, Quiesce, ResetDevices];
const RESTART: [Step; 6] = [Revalidate, Quiesce, ResetDevices, Scrub, Load, Launch];
const RECOVER: [Step; 7] = [
    Revalidate,
    Quiesce,
    ResetDevices,
    Scrub,
    Observe,
    Load,
    Launch,
];

/// Resources whose state may be unknown, as bits.
pub const CORES: u8 = 1;
pub const MEMORY: u8 = 2;
pub const DEVICES: u8 = 4;
pub const ALL: u8 = 7;

impl Kind {
    pub const ALL: [Self; 6] = [
        Self::Start,
        Self::Stop,
        Self::Restart,
        Self::Recover,
        Self::Reboot,
        Self::Shutdown,
    ];
    pub const fn of(operation: Operation) -> Self {
        match operation {
            Operation::Start => Self::Start,
            Operation::Stop => Self::Stop,
            Operation::Restart => Self::Restart,
            Operation::Recover => Self::Recover,
        }
    }
    pub const fn steps(self) -> &'static [Step] {
        match self {
            Self::Start => &START,
            Self::Stop | Self::Shutdown => &STOP,
            Self::Restart | Self::Reboot => &RESTART,
            Self::Recover => &RECOVER,
        }
    }
    /// The phase an operation starts from.
    pub const fn from(self) -> Phase {
        match self {
            Self::Start => Phase::Stopped,
            Self::Recover => Phase::Failed,
            Self::Stop | Self::Restart | Self::Reboot | Self::Shutdown => Phase::Running,
        }
    }
    /// The phase it ends in when every step succeeds.
    pub const fn to(self) -> Phase {
        match self {
            Self::Stop | Self::Shutdown => Phase::Stopped,
            _ => Phase::Running,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Recover => "recover",
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
        }
    }
}

impl Step {
    /// Resources whose state is unknown if this step fails part way.
    pub const fn touches(self) -> u8 {
        match self {
            Revalidate => 0,
            Quiesce | Launch => CORES,
            ResetDevices => DEVICES,
            Scrub | Load => MEMORY,
            Observe => ALL,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Revalidate => "revalidate",
            Quiesce => "quiesce",
            ResetDevices => "reset-devices",
            Scrub => "scrub",
            Observe => "observe",
            Load => "load",
            Launch => "launch",
        }
    }
}

/// An operation in progress: the index of the step that runs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct InFlight {
    pub kind: Kind,
    pub step: u8,
}

impl InFlight {
    pub fn next(self) -> Option<Step> {
        self.kind.steps().get(usize::from(self.step)).copied()
    }
}

/// One partition's record. Nothing in it refers to another partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Partition {
    pub phase: Phase,
    pub op: Option<InFlight>,
    /// Whether guest instructions execute.
    pub running: bool,
    /// Changes with every change of phase or operation. Authorizations name it.
    pub version: u32,
    /// Counts launches: a change means a new guest instance.
    pub epoch: u32,
    /// Resources whose state is unknown, by [`CORES`], [`MEMORY`], [`DEVICES`].
    pub uncertain: u8,
    /// An abstraction of the memory's contents.
    pub memory: u64,
    /// Advances by one on every tick on which the guest runs.
    pub progress: u64,
    /// The last authorization accepted for this partition.
    pub last: Option<Authorization>,
    /// Whether the last observation of the live machine matched the plan for
    /// this partition's resources.
    pub live: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
// An explicit tag: without it the variant may be encoded in a field's spare
// values, and a proof about one kind of input then explores them all.
#[repr(u8)]
pub enum Input {
    Tick,
    Request(Request),
    /// The handled outcome of an exit of this partition's guest.
    Exit {
        part: Part,
        outcome: Outcome,
    },
    /// The step in progress of this partition's operation fails, or does not
    /// end within its bound.
    Fail(Part),
    /// The guest writes its own memory.
    Write {
        part: Part,
        value: u64,
    },
    /// A new observation of the live machine for this partition's resources.
    Live {
        part: Part,
        matches: bool,
    },
    /// A hardware failure, with its scope already determined
    /// ([`crate::scope::of`]), and the resources whose state it made unknown.
    /// A scope that names no partition, or one that does not exist, is taken
    /// as the platform's.
    Fault {
        scope: Scope,
        uncertain: u8,
    },
    /// The management endpoint goes down or comes back.
    Endpoint(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    Accepted,
    Refused(Refusal),
    /// The same authorization, already accepted. Nothing happens again.
    Repeated,
    /// The input does not apply: an exit from a guest that does not run, a
    /// failure of an operation that is not in progress.
    Ignored,
    Done,
}

/// What a monitor would report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Completed {
        part: Part,
        kind: Kind,
    },
    /// Refused at execution by revalidation. Nothing was changed.
    Refused {
        part: Part,
        kind: Kind,
    },
    StepFailed {
        part: Part,
        kind: Kind,
        step: Step,
    },
    /// An operation cut short by a failure of its partition.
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
    /// The monitor saw evidence of its own defect, contained in one partition.
    Defect {
        part: Part,
    },
    /// Platform scope: every partition stopped.
    Escalated,
}

pub type Sink<'s> = dyn FnMut(Event) + 's;

/// The partitions of one admitted plan, at most `N`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Engine<const N: usize> {
    pub(crate) parts: [Partition; N],
    pub(crate) n: u8,
    pub(crate) plan: PlanId,
    pub(crate) boot: BootId,
    /// Ticks since bootstrap.
    pub(crate) now: u64,
    /// Whether the management endpoint is up.
    pub(crate) endpoint: bool,
    /// Whether every platform-wide guarantee still holds.
    pub(crate) platform: bool,
}

/// Steps one input can take, at most, for `n` partitions.
pub const fn work_bound(n: usize) -> usize {
    2 * n + 2
}

impl<const N: usize> Engine<N> {
    /// After an atomic bootstrap of the admitted plan: every partition stopped,
    /// isolation in force. `None` for more partitions than fit, or than sixteen.
    pub fn new(n: usize, plan: PlanId, boot: BootId) -> Option<Self> {
        if n == 0 || n > N || n > 16 {
            return None;
        }
        let idle = Partition {
            live: true,
            ..Partition::default()
        };
        Some(Self {
            parts: [idle; N],
            n: n as u8,
            plan,
            boot,
            now: 0,
            endpoint: true,
            platform: true,
        })
    }
    pub fn parts(&self) -> &[Partition] {
        &self.parts[..usize::from(self.n)]
    }
    pub fn part(&self, p: Part) -> Option<&Partition> {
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
    pub fn endpoint(&self) -> bool {
        self.endpoint
    }
    pub fn platform(&self) -> bool {
        self.platform
    }
    /// Replaces one record, for tests of non-interference that need states
    /// that differ only elsewhere. Not an operation of the model.
    #[doc(hidden)]
    pub fn replace_for_tests(&mut self, p: Part, record: Partition) {
        if let Some(r) = self.get(p) {
            *r = record;
        }
    }

    /// Applies one input. Returns the response and the number of partition
    /// records it touched, which never exceeds [`work_bound`].
    pub fn apply(&mut self, input: Input, sink: &mut Sink) -> (Response, usize) {
        let mut work = 1;
        let response = match input {
            Input::Tick => {
                self.now = self.now.wrapping_add(1);
                for i in 0..self.n {
                    work += 2;
                    self.tick(Part(i), sink);
                }
                Response::Done
            }
            Input::Request(r) => self.request(r),
            Input::Exit { part, outcome } => self.exit(part, outcome, &mut work, sink),
            Input::Fail(part) => self.fail(part, sink),
            Input::Write { part, value } => match self.get(part) {
                Some(p) if p.running => {
                    p.memory = mix(p.memory, value);
                    Response::Done
                }
                _ => Response::Ignored,
            },
            Input::Live { part, matches } => match self.get(part) {
                Some(p) => {
                    p.live = matches;
                    Response::Done
                }
                None => Response::Ignored,
            },
            Input::Fault { scope, uncertain } => {
                self.fault(scope, uncertain, &mut work, sink);
                Response::Done
            }
            Input::Endpoint(up) => {
                self.endpoint = up;
                Response::Done
            }
        };
        (response, work)
    }

    fn get(&mut self, p: Part) -> Option<&mut Partition> {
        let n = usize::from(self.n);
        self.parts[..n].get_mut(usize::from(p.0))
    }

    fn request(&mut self, r: Request) -> Response {
        use Refusal::*;
        let a = r.authorization;
        if !self.endpoint {
            return Response::Refused(NoEndpoint);
        }
        let (plan, boot, now) = (self.plan, self.boot, self.now);
        let Some(p) = self.get(a.part) else {
            return Response::Refused(UnknownPartition);
        };
        if a.plan != plan || a.boot != boot {
            return Response::Refused(WrongBinding);
        }
        if now > a.until {
            return Response::Refused(Expired);
        }
        if let Some(last) = p.last {
            if last == a {
                return Response::Repeated;
            }
            if a.nonce <= last.nonce {
                return Response::Refused(Replayed);
            }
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
        p.last = Some(a);
        begin(p, kind);
        Response::Accepted
    }

    fn exit(
        &mut self,
        part: Part,
        outcome: Outcome,
        work: &mut usize,
        sink: &mut Sink,
    ) -> Response {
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
                begin(
                    p,
                    match request {
                        GuestRequest::Reboot => Kind::Reboot,
                        GuestRequest::Shutdown => Kind::Shutdown,
                    },
                );
                Response::Accepted
            }
            Outcome::Fail(cause) => {
                if matches!(cause, Cause::EntryFailed { .. } | Cause::TablesStale { .. }) {
                    sink(Event::Defect { part });
                }
                fail_partition(p, part, 0, sink);
                Response::Done
            }
            Outcome::Platform(_) => {
                self.fault(Scope::Platform, 0, work, sink);
                Response::Done
            }
        }
    }

    fn fail(&mut self, part: Part, sink: &mut Sink) -> Response {
        let Some(p) = self.get(part) else {
            return Response::Ignored;
        };
        let Some(op) = p.op else {
            return Response::Ignored;
        };
        let Some(step) = op.next() else {
            return Response::Ignored;
        };
        if step == Revalidate {
            refuse(p, part, op.kind, sink);
            return Response::Done;
        }
        sink(Event::StepFailed {
            part,
            kind: op.kind,
            step,
        });
        p.op = None;
        p.running = false;
        p.uncertain |= step.touches();
        p.version = p.version.wrapping_add(1);
        if op.kind == Kind::Recover {
            p.phase = Phase::Quarantined;
            sink(Event::Quarantined { part });
        } else {
            p.phase = Phase::Failed;
            sink(Event::Failed { part });
        }
        Response::Done
    }

    fn fault(&mut self, scope: Scope, uncertain: u8, work: &mut usize, sink: &mut Sink) {
        // A scope that names nothing, or a partition that does not exist, was
        // not established: it is the platform's (docs/specifications/partition-operations.md, undetermined).
        let known = if self.n >= 16 {
            u16::MAX
        } else {
            (1u16 << self.n) - 1
        };
        let scope = match scope {
            Scope::Parts(p) if p.is_empty() || p.0 & !known != 0 => Scope::Platform,
            other => other,
        };
        let parts = match scope {
            Scope::Parts(parts) => parts,
            Scope::Platform => {
                self.platform = false;
                sink(Event::Escalated);
                crate::scope::Parts(u16::MAX)
            }
        };
        for i in 0..self.n {
            if parts.has(Part(i)) {
                *work += 1;
                let p = &mut self.parts[usize::from(i)];
                fail_partition(p, Part(i), uncertain, sink);
            }
        }
    }

    fn tick(&mut self, part: Part, sink: &mut Sink) {
        let platform = self.platform;
        let p = &mut self.parts[usize::from(part.0)];
        if p.running {
            p.progress = p.progress.wrapping_add(1);
        }
        let Some(op) = p.op else {
            return;
        };
        let Some(step) = op.next() else {
            return;
        };
        match step {
            Revalidate => {
                let clear = p.uncertain == 0 || op.kind == Kind::Recover;
                if !(platform && p.live && clear) {
                    refuse(p, part, op.kind, sink);
                    return;
                }
            }
            Quiesce => p.running = false,
            ResetDevices => {}
            Scrub => p.memory = 0,
            Observe => p.uncertain = 0,
            Load => p.memory = IMAGE,
            Launch => {
                p.running = true;
                p.epoch = p.epoch.wrapping_add(1);
            }
        }
        let after = InFlight {
            kind: op.kind,
            step: op.step + 1,
        };
        if after.next().is_some() {
            p.op = Some(after);
        } else {
            p.op = None;
            p.phase = op.kind.to();
            p.version = p.version.wrapping_add(1);
            sink(Event::Completed {
                part,
                kind: op.kind,
            });
        }
    }
}

fn begin(p: &mut Partition, kind: Kind) {
    p.op = Some(InFlight { kind, step: 0 });
    p.version = p.version.wrapping_add(1);
}

fn refuse(p: &mut Partition, part: Part, kind: Kind, sink: &mut Sink) {
    p.op = None;
    p.version = p.version.wrapping_add(1);
    sink(Event::Refused { part, kind });
}

/// The partition fails: its operation, if any, is cut short, its guest stops,
/// and the resources named become uncertain. A quarantined partition stays so.
fn fail_partition(p: &mut Partition, part: Part, uncertain: u8, sink: &mut Sink) {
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
        // Reported again: never silently (docs/specifications/partition-operations.md).
        sink(Event::Quarantined { part });
    } else {
        p.phase = Phase::Failed;
        sink(Event::Failed { part });
    }
    p.version = p.version.wrapping_add(1);
}

/// How a guest's write changes the abstraction of its memory.
pub const fn mix(memory: u64, value: u64) -> u64 {
    memory.rotate_left(7) ^ value.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Whether the guest still runs at this point of an operation: only before the
/// processors are stopped, in an operation that starts from a running guest.
pub fn runs_during(op: InFlight) -> bool {
    op.kind.from() == Phase::Running
        && op
            .kind
            .steps()
            .iter()
            .position(|s| *s == Quiesce)
            .is_some_and(|q| usize::from(op.step) <= q)
}

#[cfg(kani)]
impl<const N: usize> Engine<N> {
    /// Any state, for proofs that assume only well-formedness.
    pub(crate) fn any() -> Self {
        Self {
            parts: core::array::from_fn(|_| kani::any()),
            n: kani::any(),
            plan: kani::any(),
            boot: kani::any(),
            now: kani::any(),
            endpoint: kani::any(),
            platform: kani::any(),
        }
    }
}
