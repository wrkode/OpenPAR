// SPDX-License-Identifier: Apache-2.0
//! Processor initialization, its acceptance and failure semantics,
//! defined before privileged code.
//! Safe, host-side and **allocation-free**: every function works on slices
//! and returns plain values; the monitor runs exactly this code.
//!
//! **Semantics.** Every processor of the version 3 block has an identity (its
//! APIC ID) and an intended owner ([`owner`]): the monitor, a partition, or
//! nobody (*unassigned*) through the core it is on, or nobody because it is
//! *unavailable*. The monitor starts exactly the processors it must
//! ([`must_start`]): every enabled processor that the monitor or a partition
//! owns, except the bootstrap processor, which is running already. Each
//! started processor confirms by reporting the APIC ID it reads from its own
//! hardware; the monitor records every confirmation with its delay after the
//! start signal. Unassigned and unavailable processors are never started; a
//! confirmation from one of them is a contradiction.
//!
//! **Classification** ([`account`]) of a confirmation for a started
//! processor: *prompt* (within [`Limits::prompt`]), *delayed* (after it, but
//! within [`Limits::deadline`]: accepted and counted), *late* (after the
//! deadline: not accepted). A second confirmation for the same processor is a
//! *duplicate*. A confirmation whose reported identity is not the one the
//! start signal was sent to, or not a processor that must start, is a
//! *contradictory identity*. A started processor without an accepted
//! confirmation is *missing*.
//!
//! **Acceptance** ([`Verdict::Initialized`]): every processor that must start
//! confirmed exactly once, with its own identity, within the deadline; no
//! duplicate, no late, no contradictory confirmation. Anything else is a
//! terminal failure ([`Verdict::Failed`]) naming the first problem in a fixed
//! order: interference (a
//! processor on a stack that is not its own), contradictory, duplicate,
//! incomplete, missing. A late confirmation is counted
//! but never named: its processor is then either missing (no accepted
//! confirmation) or duplicated (an accepted one came first), and those rank
//! before it.
use crate::handover_v3::{Block, Processor, State};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Monitor,
    Partition(u8),
    Unassigned,
    Unavailable,
}

/// The intended owner of a processor: whoever holds its core.
pub fn owner(b: &Block, p: &Processor) -> Owner {
    if p.state == State::Unavailable {
        return Owner::Unavailable;
    }
    let mut at = 0usize;
    for h in &b.base.holders {
        let cores = &b.base.cores[at..at + h.cores as usize];
        at += h.cores as usize;
        if cores.contains(&p.core) {
            return match h.part {
                None => Owner::Monitor,
                Some(part) => Owner::Partition(part.0),
            };
        }
    }
    Owner::Unassigned
}

/// Whether the monitor must start this processor.
pub fn must_start(b: &Block, p: &Processor) -> bool {
    p.apic != b.bsp_apic && matches!(owner(b, p), Owner::Monitor | Owner::Partition(_))
}

/// Whether the monitor must **hold** this processor after bring-up: send it
/// INIT, and no start-up signal, so that it executes nothing. Every enabled
/// processor other than the bootstrap processor that has not confirmed with
/// its own identity: the unassigned ones (which firmware may have left
/// running its own code, in memory that is free after the exit: found under
/// OVMF) and the missing ones. A processor that confirmed, in time
/// or late, has parked itself in the monitor and is left as it is. Holding
/// is not starting: a held processor waits for a start-up signal that the
/// monitor never sends.
pub fn hold(b: &Block, p: &Processor, log: &[Confirmation]) -> bool {
    p.state == State::Enabled
        && p.apic != b.bsp_apic
        && !log
            .iter()
            .any(|c| c.complete && c.own_stack && c.reported == p.apic && c.target == p.apic)
}

/// A processor's state as the monitor can **derive** it from what it
/// requested and what was reported to it (docs/concepts/evidence.md: derived, never an
/// independent observation). Whether a processor is really parked, or really
/// held, is observable only from outside (the harness, under emulation) and
/// is recorded there, never here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Derived {
    Bootstrap,
    /// Held by nobody's core; initialization never requested.
    Unassigned,
    /// Not enabled by the platform; never requested.
    Unavailable,
    /// Requested, and confirmed with its own identity on its own resources
    /// within the deadline: it reported that it entered the monitor's
    /// parking code next.
    Initialized,
    /// Requested, and no acceptable confirmation: the monitor cannot know
    /// whether it runs, where, or whether its hold took effect. It is
    /// **quarantined**: excluded from every later use, its initialization
    /// resources (its stack and table entry) kept as unavailable.
    ContainmentUnknown,
}

/// What the monitor requested of a processor: initialization (INIT and
/// start-up signals) and holding (INIT alone, after bring-up).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requested {
    pub initialization: bool,
    pub hold: bool,
}

pub fn requested(b: &Block, p: &Processor, log: &[Confirmation]) -> Requested {
    Requested {
        initialization: must_start(b, p),
        hold: hold(b, p, log),
    }
}

pub fn derived(b: &Block, p: &Processor, log: &[Confirmation], limits: Limits) -> Derived {
    if p.state == State::Unavailable {
        return Derived::Unavailable;
    }
    if p.apic == b.bsp_apic {
        return Derived::Bootstrap;
    }
    if !must_start(b, p) {
        return Derived::Unassigned;
    }
    let accepted = log.iter().any(|c| {
        c.complete
            && c.own_stack
            && c.target == p.apic
            && c.reported == p.apic
            && c.after <= limits.deadline
    });
    if accepted {
        Derived::Initialized
    } else {
        Derived::ContainmentUnknown
    }
}

/// One confirmation as the monitor recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmation {
    /// The identity under which the processor found its initialization
    /// resources: the APIC ID the trampoline read from the hardware and
    /// looked up in the resource table ([`slot`]).
    pub target: u32,
    /// The APIC ID the processor reports in its confirmation.
    pub reported: u32,
    /// Milliseconds from the start signal to the confirmation.
    pub after: u64,
    /// The stack pointer the processor confirmed with lies in the stack of
    /// `target`'s table entry: it used only its own resources.
    pub own_stack: bool,
    /// The record was completely written (its completion flag was set last).
    /// An incomplete record is a processor whose state cannot be established.
    pub complete: bool,
}

/// The lookup the start-up trampoline performs: the index of `apic` in the
/// resource table, whose identities are unique (the table is written from
/// the version 3 block's processors, whose APIC IDs `handover_v3::check`
/// requires unique). A processor's resources therefore depend on its own
/// hardware identity alone, never on the order or the time of start-up.
pub fn slot(table: &[u32], apic: u32) -> Option<usize> {
    table.iter().position(|&a| a == apic)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// A confirmation after this many milliseconds is delayed.
    pub prompt: u64,
    /// A confirmation after this many milliseconds is late, not accepted.
    pub deadline: u64,
}

/// What happened to one processor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Outcome {
    /// The bootstrap processor: running from the start.
    Bootstrap,
    /// Started and confirmed in time.
    Confirmed,
    /// Started and confirmed after the prompt limit, within the deadline.
    Delayed,
    /// Started; no accepted confirmation.
    Missing,
    /// Never started, as intended (unassigned or unavailable).
    #[default]
    NotStarted,
}

/// The accounting. Every count comes from the block and the recorded
/// confirmations alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Enabled processors in the block.
    pub expected: u32,
    /// The bootstrap processor and every distinct processor with an
    /// accepted confirmation.
    pub observed: u32,
    pub monitor: u32,
    pub partition: u32,
    pub unassigned: u32,
    pub unavailable: u32,
    /// Processors the monitor had to start.
    pub started: u32,
    pub missing: u32,
    pub duplicate: u32,
    pub delayed: u32,
    pub late: u32,
    pub contradictory: u32,
    /// Records not completely written: processors whose state cannot be
    /// established from them.
    pub incomplete: u32,
    /// Confirmations made on a stack other than the processor's own: one
    /// processor's initialization resources used by another.
    pub interference: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Initialization resources used by another processor than their owner.
    Interference {
        apic: u32,
    },
    Contradictory {
        reported: u32,
    },
    Duplicate {
        apic: u32,
    },
    /// A record that was not completely written, or records lost
    /// because the log was full: some processor's state cannot be
    /// established, so nothing about the bring-up can be accepted. `records`
    /// counts them.
    Incomplete {
        records: u32,
    },
    Missing {
        apic: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Initialized,
    Failed(Failure),
}

/// The accounting and the verdict. `outcomes[i]` receives the outcome of
/// `b.processors[i]` (it must be at least as long). Allocation-free:
/// O(processors × confirmations).
pub fn account(
    b: &Block,
    log: &[Confirmation],
    limits: Limits,
    outcomes: &mut [Outcome],
) -> (Account, Verdict) {
    let mut a = Account::default();
    let mut first: Option<Failure> = None;
    let note = |f: Failure, first: &mut Option<Failure>| {
        let rank = |f: &Failure| match f {
            Failure::Interference { .. } => -1,
            Failure::Contradictory { .. } => 0,
            Failure::Duplicate { .. } => 1,
            Failure::Incomplete { .. } => 2,
            Failure::Missing { .. } => 3,
        };
        if first.is_none_or(|g| rank(&f) < rank(&g)) {
            *first = Some(f);
        }
    };
    let starts = |apic: u32| {
        b.processors
            .iter()
            .any(|p| p.apic == apic && must_start(b, p))
    };
    // Contradictory identities: a confirmation that did not come from the
    // processor it was sent to, or from one that must not run.
    for c in log {
        if !c.complete {
            a.incomplete += 1;
            continue;
        }
        if !c.own_stack {
            a.interference += 1;
            note(Failure::Interference { apic: c.target }, &mut first);
        }
        if c.reported != c.target || !starts(c.target) {
            a.contradictory += 1;
            note(
                Failure::Contradictory {
                    reported: c.reported,
                },
                &mut first,
            );
        }
    }
    if a.incomplete > 0 {
        note(
            Failure::Incomplete {
                records: a.incomplete,
            },
            &mut first,
        );
    }
    for (i, p) in b.processors.iter().enumerate() {
        match owner(b, p) {
            Owner::Monitor => a.monitor += 1,
            Owner::Partition(_) => a.partition += 1,
            Owner::Unassigned => a.unassigned += 1,
            Owner::Unavailable => a.unavailable += 1,
        }
        if p.state == State::Enabled {
            a.expected += 1;
        }
        if p.apic == b.bsp_apic && p.state == State::Enabled {
            a.observed += 1;
            outcomes[i] = Outcome::Bootstrap;
            continue;
        }
        if !must_start(b, p) {
            outcomes[i] = Outcome::NotStarted;
            continue;
        }
        a.started += 1;
        let mine = |c: &&Confirmation| {
            c.complete && c.own_stack && c.target == p.apic && c.reported == p.apic
        };
        let mut accepted: Option<u64> = None;
        let mut seen = 0u32;
        for c in log.iter().filter(mine) {
            seen += 1;
            if c.after > limits.deadline {
                a.late += 1;
            } else if accepted.is_none() {
                accepted = Some(c.after);
            }
        }
        if seen > 1 {
            a.duplicate += seen - 1;
            note(Failure::Duplicate { apic: p.apic }, &mut first);
        }
        outcomes[i] = match accepted {
            None => {
                a.missing += 1;
                note(Failure::Missing { apic: p.apic }, &mut first);
                Outcome::Missing
            }
            Some(after) => {
                a.observed += 1;
                if after > limits.prompt {
                    a.delayed += 1;
                    Outcome::Delayed
                } else {
                    Outcome::Confirmed
                }
            }
        };
    }
    let verdict = match first {
        None => Verdict::Initialized,
        Some(f) => Verdict::Failed(f),
    };
    (a, verdict)
}

/// Memory accounting for the report: every byte of the normalized map counted
/// once, by holder and kind. `None` if the holders' memory does not add up inside
/// the map, which `handover_v2::check` already refuses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    pub total: u64,
    pub monitor: u64,
    pub partitions: u64,
    pub startup: u64,
    /// Loader memory that is neither the monitor's nor the start-up page:
    /// the boot stage's image and heap.
    pub boot_stage: u64,
    /// Free memory nobody holds.
    pub unassigned: u64,
    pub reserved: u64,
}

pub fn memory(b: &Block) -> Option<Memory> {
    use crate::handover_v2::MapKind;
    let base = &b.base;
    let size = |e: &openpar_core::Extent| e.end - e.start;
    let kind = |k: MapKind| -> u64 {
        base.map
            .iter()
            .filter(|(m, _)| *m == k)
            .map(|(_, e)| size(e))
            .sum()
    };
    let own = base.holders.first()?.extents as usize;
    let monitor: u64 = base.memory[..own].iter().map(size).sum();
    let partitions: u64 = base.memory[own..].iter().map(size).sum();
    let startup = crate::handover_v2::PAGE;
    let (usable, loader, reserved) = (
        kind(MapKind::Usable),
        kind(MapKind::Loader),
        kind(MapKind::Reserved),
    );
    let m = Memory {
        total: usable.checked_add(loader)?.checked_add(reserved)?,
        monitor,
        partitions,
        startup,
        boot_stage: loader.checked_sub(monitor)?.checked_sub(startup)?,
        unassigned: usable.checked_sub(partitions)?,
        reserved,
    };
    let sum = [
        m.monitor,
        m.partitions,
        m.startup,
        m.boot_stage,
        m.unassigned,
        m.reserved,
    ]
    .iter()
    .try_fold(0u64, |s, x| s.checked_add(*x))?;
    (sum == m.total).then_some(m)
}

/// Whether the stacks of `starts` processors fit the free heap. The
/// monitor checks this before the first start signal and refuses otherwise:
/// resource exhaustion ends in a refusal, never in a failed allocation half
/// way through.
pub fn resources_fit(starts: u64, stack: u64, heap_free: u64) -> bool {
    starts
        .checked_mul(stack)
        .is_some_and(|need| need <= heap_free)
}

/// The longest a bring-up of `starts` processors can take, in
/// milliseconds, from the first start signal to the verdict: for each
/// processor its INIT delay, its start-up delay and its deadline, then the
/// grace period, and `slack` for the work between waits. Every outcome,
/// success or failure, is reached within it.
pub fn bound_ms(
    starts: u64,
    init_ms: u64,
    sipi_ms: u64,
    limits: Limits,
    grace_ms: u64,
    slack: u64,
) -> u64 {
    starts
        .saturating_mul(init_ms + sipi_ms + limits.deadline + 1)
        .saturating_add(grace_ms)
        .saturating_add(slack)
}

/// The accounting with everything that depends on time or on the
/// boot instance left out, as one canonical text: the plan identity, every
/// processor (APIC ID, core, socket, owner, derived state), and the counts
/// except `delayed` (a timing). Repeated cold boots of the same media and
/// machine must give the same text, and so the same digest.
pub fn normalized(
    b: &Block,
    log: &[Confirmation],
    limits: Limits,
    a: &Account,
) -> alloc::string::String {
    use core::fmt::Write;
    let mut t = alloc::string::String::new();
    let _ = write!(t, "openpar-bringup-normal 1 plan={:016x}", b.base.plan.0);
    for p in &b.processors {
        let owner = match owner(b, p) {
            Owner::Monitor => "m".into(),
            Owner::Partition(k) => alloc::format!("p{k}"),
            Owner::Unassigned => "u".into(),
            Owner::Unavailable => "x".into(),
        };
        let state = match derived(b, p, log, limits) {
            Derived::Bootstrap => "b",
            Derived::Unassigned => "u",
            Derived::Unavailable => "x",
            Derived::Initialized => "i",
            Derived::ContainmentUnknown => "q",
        };
        let _ = write!(t, " {}:{}:{}:{}:{}", p.apic, p.core, p.socket, owner, state);
    }
    let _ = write!(
        t,
        " counts={},{},{},{},{},{},{},{},{},{},{},{},{}",
        a.expected,
        a.observed,
        a.monitor,
        a.partition,
        a.unassigned,
        a.unavailable,
        a.started,
        a.missing,
        a.duplicate,
        a.late,
        a.contradictory,
        a.incomplete,
        a.interference
    );
    t
}

/// Recovery eligibility, **modelled only**: whether a processor
/// could ever be given to anyone again in this boot, and what stands in
/// the way. No reclamation is implemented; every processor
/// that ran or may run monitor code is ineligible until each prerequisite of
/// in-place reinitialization
/// (docs/specifications/processor-initialization.md) is established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eligibility {
    /// Never started, never requested: nothing to recover (unassigned and
    /// held, unavailable, or the bootstrap processor, which runs the monitor).
    NotApplicable,
    /// Started and initialized: its state is known, but reinitializing it in
    /// place needs prerequisites R1 to R6, none established.
    Ineligible { unmet: u8 },
    /// Containment unknown: ineligible, and also needs R7 (an independent
    /// way to establish its state).
    Quarantined { unmet: u8 },
}

/// The prerequisites of in-place reinitialization (R1 to R6 of
/// docs/specifications/processor-initialization.md; R7 as well when
/// containment is unknown); none is established.
pub const PREREQUISITES: u8 = 6;

pub fn eligibility(d: Derived) -> Eligibility {
    match d {
        Derived::Bootstrap | Derived::Unassigned | Derived::Unavailable => {
            Eligibility::NotApplicable
        }
        Derived::Initialized => Eligibility::Ineligible {
            unmet: PREREQUISITES,
        },
        Derived::ContainmentUnknown => Eligibility::Quarantined {
            unmet: PREREQUISITES + 1,
        },
    }
}
