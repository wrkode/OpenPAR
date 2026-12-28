// SPDX-License-Identifier: Apache-2.0
//! The partition record and its lifecycle (sections 3, 7 and 8
//! of docs/specifications/execution-contracts.md), allocation-free: what a monitor's partition control would
//! do, as a pure function of the record and one event.
//!
//! Only mechanism A executes here. B, C and D are decided by
//! [`crate::restart::decide`] and refused here as not implemented. A
//! start or restart takes three steps (scrub memory, reset the virtual
//! processors, enter); an interruption between them never leaves the
//! partition running. A failure whose containment is not established
//! escalates: the partition is contained, its resources become pending
//! revalidation and its control structures are not given back.
use crate::restart::{decide, Authority, Decision, Health, Mechanism, Refusal as Decided, Trigger};
use crate::scope::{established, Cause, Class};

/// Physical resources tracked per partition in the model.
pub const RESOURCES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    Defined,
    Starting,
    Running,
    Stopped,
    Failed,
    /// Escalated. This model has no way out.
    Contained,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Scrub,
    ResetVirtual,
    Enter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Record {
    pub partition: u32,
    pub state: State,
    /// Execution epoch: incremented by every accepted start.
    pub epoch: u64,
    /// The step of the start in progress, if any.
    pub step: Option<Step>,
    pub health: [Health; RESOURCES],
    /// Holder of each resource. No event changes it.
    pub owner: [u32; RESOURCES],
    /// The image placed (specification, section 4).
    pub image_compatible: bool,
    /// Every core of the partition confirmed by bring-up.
    pub cores_confirmed: bool,
    /// The monitor's per-virtual-processor structures, free and in all.
    pub structures_free: u32,
    pub structures_total: u32,
    /// Virtual processors of the partition.
    pub processors: u32,
    /// Memory scrubbed in the start in progress.
    pub scrubbed: bool,
}

impl Record {
    /// A defined partition that owns all its resources, healthy.
    pub const fn new(partition: u32, processors: u32, structures: u32) -> Self {
        Self {
            partition,
            state: State::Defined,
            epoch: 0,
            step: None,
            health: [Health::Established; RESOURCES],
            owner: [partition; RESOURCES],
            image_compatible: true,
            cores_confirmed: true,
            structures_free: structures,
            structures_total: structures,
            processors,
            scrubbed: false,
        }
    }

    /// Control structures this partition holds now.
    pub const fn held(&self) -> u32 {
        match self.state {
            State::Starting | State::Running => self.processors,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    Request(Trigger, Authority),
    StepDone,
    /// The start in progress was interrupted; whether the state of its
    /// resources is known afterwards.
    Interrupted {
        known: bool,
    },
    /// An exit the monitor itself took on a processor of the partition: a
    /// synchronous event of the current epoch, never an observation (those are
    /// judged by `observation`). The record leaves `Running` only once no
    /// processor of the partition executes guest code, so an exit while not
    /// running means the record and the processor disagree
    /// (execution contracts, section 7).
    Exit {
        cause: Cause,
        containment: bool,
    },
    GuestShutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    Contained,
    /// A start is in progress.
    Busy,
    /// The trigger does not apply in this state.
    State,
    Decided(Decided),
    /// The mechanism is not part of the executing contracts.
    Phase(Mechanism),
    Image,
    Cores,
    /// The execution epochs are used up.
    Epochs,
    /// Not enough control structures.
    Structures,
    /// A step or interruption without a start in progress.
    NoOperation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    Accepted,
    Refused(Refusal),
    Failed(Class),
}

/// The record after `event`, and what became of it. A refused event leaves the
/// record unchanged.
pub fn step(r: &Record, event: Event) -> (Record, Outcome) {
    let mut n = *r;
    if r.state == State::Contained {
        return (n, Outcome::Refused(Refusal::Contained));
    }
    let outcome = match event {
        Event::Request(trigger, authority) => request(&mut n, trigger, authority),
        Event::StepDone => match r.step {
            None => Outcome::Refused(Refusal::NoOperation),
            Some(Step::Scrub) => {
                n.scrubbed = true;
                n.step = Some(Step::ResetVirtual);
                Outcome::Accepted
            }
            Some(Step::ResetVirtual) => {
                n.step = Some(Step::Enter);
                Outcome::Accepted
            }
            Some(Step::Enter) => {
                n.step = None;
                n.state = State::Running;
                Outcome::Accepted
            }
        },
        Event::Interrupted { known } => {
            if r.step.is_none() {
                Outcome::Refused(Refusal::NoOperation)
            } else {
                fail(&mut n, Cause::Incomplete, known, State::Stopped)
            }
        }
        Event::Exit { cause, containment } => {
            if r.state == State::Running {
                fail(&mut n, cause, containment, State::Failed)
            } else {
                fail(&mut n, Cause::NotRunning, containment, State::Failed)
            }
        }
        Event::GuestShutdown => {
            if r.state == State::Running {
                n.structures_free = n.structures_free.saturating_add(r.processors);
                n.state = State::Stopped;
                Outcome::Accepted
            } else {
                Outcome::Refused(Refusal::State)
            }
        }
    };
    match outcome {
        Outcome::Refused(_) => (*r, outcome),
        _ => (n, outcome),
    }
}

fn request(n: &mut Record, trigger: Trigger, authority: Authority) -> Outcome {
    if n.step.is_some() {
        return Outcome::Refused(Refusal::Busy);
    }
    let applies = match trigger {
        Trigger::Boot => n.state == State::Defined,
        Trigger::OperatorRestart => {
            matches!(n.state, State::Running | State::Stopped | State::Failed)
        }
        Trigger::GuestReboot => n.state == State::Running,
        Trigger::GuestCrash => n.state == State::Failed,
        Trigger::Reassignment | Trigger::Reclamation => true,
    };
    if !applies {
        return Outcome::Refused(Refusal::State);
    }
    match decide(trigger, authority, &n.health) {
        Decision::Refused(why) => Outcome::Refused(Refusal::Decided(why)),
        Decision::Mechanism(Mechanism::A) => start(n),
        Decision::Mechanism(other) => Outcome::Refused(Refusal::Phase(other)),
    }
}

fn start(n: &mut Record) -> Outcome {
    if !n.image_compatible {
        return Outcome::Refused(Refusal::Image);
    }
    if !n.cores_confirmed {
        return Outcome::Refused(Refusal::Cores);
    }
    let Some(epoch) = n.epoch.checked_add(1) else {
        return Outcome::Refused(Refusal::Epochs);
    };
    // A restart of a running guest gives its structures back and takes them
    // again: what it holds counts as available.
    let available = n.structures_free.saturating_add(n.held());
    if available < n.processors {
        return Outcome::Refused(Refusal::Structures);
    }
    n.structures_free = available - n.processors;
    n.epoch = epoch;
    n.state = State::Starting;
    n.step = Some(Step::Scrub);
    n.scrubbed = false;
    Outcome::Accepted
}

/// A failure of `cause`: partition-local only with established containment
/// (then the partition goes to `local` and gives its structures back);
/// otherwise contained, resources pending revalidation, structures kept.
fn fail(n: &mut Record, cause: Cause, containment: bool, local: State) -> Outcome {
    let class = established(cause, containment);
    n.step = None;
    if class == Class::PartitionLocal {
        n.structures_free = n.structures_free.saturating_add(n.held());
        n.state = local;
    } else {
        for h in n.health.iter_mut() {
            if *h == Health::Established {
                *h = Health::PendingRevalidation;
            }
        }
        n.state = State::Contained;
    }
    Outcome::Failed(class)
}
