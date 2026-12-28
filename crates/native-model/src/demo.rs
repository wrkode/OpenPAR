// SPDX-License-Identifier: Apache-2.0
//! The independent restart demonstration, as a model, with its measurements.
//!
//! For each partition in turn, the target: 100 operator restarts, 100 stops
//! each followed by a start, and 100 crashes each followed by a recovery: 300
//! operations. Every partition is a target once, so the run is symmetric by
//! construction, and the results per target can be compared.
//!
//! While a target is operated on, every other partition runs a workload that
//! writes its own memory once per tick, and an observer samples every
//! partition once per tick. Five measurements, kept apart:
//!
//! | Measurement | What it shows | Kind |
//! |---|---|---|
//! | peer forward progress | every peer advanced on every tick | functional |
//! | state continuity | no peer changed phase, operation, version or guest instance | functional |
//! | memory integrity | every peer's memory is exactly what its own writes made it | functional |
//! | restart latency | ticks from acceptance to completion, per operation kind | performance |
//! | observer reliability | samples recorded against samples due | validity of the run |
//!
//! The functional verdict is a pass only with every sample recorded. Without
//! them the absence of a violation proves nothing, and the verdict is
//! inconclusive; a violation that was seen is a failure either way. Latency is
//! reported in ticks, which have no duration: the 1 ms objective is
//! provisional and can only be judged against physical baselines, so the model
//! reports it as not measurable.
use crate::authorization::{Authorization, Operation, Part, Request, Sequencer, Source};
use crate::exit::{reason, RawExit};
use crate::lifecycle::{Kind, Phase, Response};
use crate::system::System;
use alloc::vec::Vec;

/// Operations of each kind per target.
pub const ROUNDS: u32 = 100;
/// The provisional latency objective, in microseconds. Not judged by the model.
pub const OBJECTIVE_MICROSECONDS: u64 = 1000;
/// Ticks an operation may take before the run counts it as hung.
const PATIENCE: u32 = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub rounds: u32,
    /// The observer misses every sample whose number is a multiple of this.
    pub observer_misses_every: Option<u64>,
    /// At this sample of each target's run, a hardware failure whose scope is
    /// every partition: what a shared domain the plan did not know of would
    /// do. Shows that the measurements notice a disturbed peer.
    pub shared_fault_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Objective {
    /// Model ticks have no duration.
    NotMeasurable,
}

/// Ticks from acceptance to completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Latency {
    pub count: u32,
    pub min: u32,
    pub max: u32,
    pub total: u64,
}

impl Latency {
    fn add(&mut self, ticks: u32) {
        self.min = if self.count == 0 {
            ticks
        } else {
            self.min.min(ticks)
        };
        self.max = self.max.max(ticks);
        self.total += u64::from(ticks);
        self.count += 1;
    }
}

/// Results for one target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Target {
    pub target: Part,
    /// Operations attempted: restarts, stop-and-start pairs, crash-and-recover
    /// pairs. 300 with the default rounds.
    pub attempted: u32,
    /// Those that ended as asked.
    pub completed: u32,
    /// An access outside the target's memory failed the target alone, and the
    /// target recovered.
    pub outside_access_contained: bool,
    /// Samples of a running peer that showed no progress since the last one.
    pub stalls: u32,
    /// Longest run of ticks without progress of any peer.
    pub longest_gap: u32,
    pub continuity_breaks: u32,
    pub memory_breaks: u32,
    pub restart: Latency,
    pub stop: Latency,
    pub start: Latency,
    pub recover: Latency,
    pub samples_due: u64,
    pub samples_recorded: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub targets: Vec<Target>,
    pub functional: Verdict,
    pub latency: Objective,
}

/// What the observer remembers of a peer.
#[derive(Clone, Copy)]
struct Seen {
    progress: u64,
    gap: u32,
    expected_memory: u64,
    epoch: u32,
    version: u32,
    phase: Phase,
}

struct Run<'s, 't, 'i, const N: usize, const L: usize> {
    system: &'s mut System<'t, 'i, N, L>,
    config: Config,
    nonce: u64,
    sample: u64,
    seen: Vec<Option<Seen>>,
    out: Target,
}

/// Runs the demonstration on every partition of the system, which has to start
/// with every partition stopped.
pub fn run<const N: usize, const L: usize>(
    system: &mut System<'_, '_, N, L>,
    config: Config,
) -> Report {
    let n = system.engine().parts().len();
    let mut nonce = 1;
    // Start everything first.
    for i in 0..n {
        let part = Part(i as u8);
        nonce += 1;
        let a = authorization(system, part, Operation::Start, nonce);
        system.apply(crate::lifecycle::Input::Request(a));
        for _ in 0..PATIENCE {
            if system.engine().part(part).is_some_and(|p| p.op.is_none()) {
                break;
            }
            system.apply(crate::lifecycle::Input::Tick);
        }
    }
    let mut targets = Vec::new();
    for t in 0..n {
        let mut run = Run {
            system,
            config,
            nonce,
            sample: 0,
            seen: Vec::new(),
            out: Target {
                target: Part(t as u8),
                ..Target::default()
            },
        };
        run.remember();
        run.target();
        nonce = run.nonce;
        targets.push(run.out);
    }
    let violated = targets.iter().any(|t| {
        t.completed != t.attempted
            || !t.outside_access_contained
            || t.stalls > 0
            || t.continuity_breaks > 0
            || t.memory_breaks > 0
    });
    let blind = targets.iter().any(|t| t.samples_recorded < t.samples_due);
    let functional = if violated {
        Verdict::Fail
    } else if blind || targets.is_empty() || n < 2 {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };
    Report {
        targets,
        functional,
        latency: Objective::NotMeasurable,
    }
}

fn authorization<const N: usize, const L: usize>(
    system: &System<'_, '_, N, L>,
    part: Part,
    operation: Operation,
    nonce: u64,
) -> Request {
    let e = system.engine();
    Request {
        authorization: Authorization {
            sequencer: Sequencer(1),
            operation,
            part,
            plan: e.plan(),
            boot: e.boot(),
            version: e.part(part).map_or(0, |p| p.version),
            nonce,
            until: e.now() + 1,
        },
        source: Source::Console,
    }
}

impl<const N: usize, const L: usize> Run<'_, '_, '_, N, L> {
    fn target(&mut self) {
        let t = self.out.target;
        for _ in 0..self.config.rounds {
            self.out.attempted += 1;
            if self.operate(Operation::Restart) {
                self.out.completed += 1;
            }
        }
        for _ in 0..self.config.rounds {
            self.out.attempted += 1;
            if self.operate(Operation::Stop) && self.operate(Operation::Start) {
                self.out.completed += 1;
            }
        }
        for _ in 0..self.config.rounds {
            self.out.attempted += 1;
            let crash = RawExit {
                reason: reason::TRIPLE_FAULT,
                ..RawExit::default()
            };
            if self.fails(crash) && self.operate(Operation::Recover) {
                self.out.completed += 1;
            }
        }
        // An access outside the target's memory: just past its last mapping.
        let outside = self
            .system
            .table(t)
            .and_then(|table| table.maps().last().map(|m| m.guest_end()))
            .unwrap_or(0);
        let access = RawExit {
            reason: reason::EPT_VIOLATION,
            address: outside,
            write: true,
            ..RawExit::default()
        };
        self.out.outside_access_contained = self.fails(access) && self.operate(Operation::Recover);
    }

    /// Whether the exit made the target, and only the target, fail.
    fn fails(&mut self, raw: RawExit) -> bool {
        let t = self.out.target;
        let (_, response) = self.system.exit(t, raw);
        response == Response::Done
            && self
                .system
                .engine()
                .part(t)
                .is_some_and(|p| p.phase == Phase::Failed)
            && self.system.engine().platform()
    }

    /// Requests an operation on the target and ticks until it ends. Whether it
    /// completed as asked.
    fn operate(&mut self, operation: Operation) -> bool {
        let t = self.out.target;
        self.nonce += 1;
        let request = authorization(self.system, t, operation, self.nonce);
        if self.system.apply(crate::lifecycle::Input::Request(request)) != Response::Accepted {
            return false;
        }
        let mut ticks = 0;
        while self.system.engine().part(t).is_some_and(|p| p.op.is_some()) && ticks < PATIENCE {
            self.tick();
            ticks += 1;
        }
        let want = Kind::of(operation).to();
        let done = self
            .system
            .engine()
            .part(t)
            .is_some_and(|p| p.op.is_none() && p.phase == want);
        if done {
            let latency = match operation {
                Operation::Restart => &mut self.out.restart,
                Operation::Stop => &mut self.out.stop,
                Operation::Start => &mut self.out.start,
                Operation::Recover => &mut self.out.recover,
            };
            latency.add(ticks);
        }
        done
    }

    /// One tick: every running partition writes, the machine advances, the
    /// observer samples.
    fn tick(&mut self) {
        let n = self.system.engine().parts().len();
        for i in 0..n {
            let part = Part(i as u8);
            let Some(p) = self.system.engine().part(part).copied() else {
                continue;
            };
            if p.running {
                let value = p.progress;
                self.system
                    .apply(crate::lifecycle::Input::Write { part, value });
                if let Some(Some(s)) = self.seen.get_mut(i) {
                    s.expected_memory = crate::lifecycle::mix(s.expected_memory, value);
                }
            }
        }
        self.system.apply(crate::lifecycle::Input::Tick);
        self.sample += 1;
        if self.config.shared_fault_at == Some(self.sample) {
            let n = self.system.engine().parts().len();
            let everyone = crate::scope::Parts(((1u32 << n) - 1) as u16);
            self.system.apply(crate::lifecycle::Input::Fault {
                scope: crate::scope::Scope::Parts(everyone),
                uncertain: 0,
            });
        }
        self.out.samples_due += 1;
        let missed = self
            .config
            .observer_misses_every
            .is_some_and(|k| k > 0 && self.sample % k == 0);
        if missed {
            return;
        }
        self.out.samples_recorded += 1;
        let target = self.out.target;
        for i in 0..n {
            let part = Part(i as u8);
            if part == target {
                continue;
            }
            let (Some(p), Some(Some(s))) = (
                self.system.engine().part(part).copied(),
                self.seen.get_mut(i),
            ) else {
                continue;
            };
            if p.progress > s.progress {
                s.gap = 0;
            } else {
                s.gap += 1;
                self.out.stalls += 1;
                self.out.longest_gap = self.out.longest_gap.max(s.gap);
            }
            s.progress = p.progress;
            if (p.epoch, p.version, p.phase) != (s.epoch, s.version, s.phase) || p.op.is_some() {
                self.out.continuity_breaks += 1;
                (s.epoch, s.version, s.phase) = (p.epoch, p.version, p.phase);
            }
            if p.memory != s.expected_memory {
                self.out.memory_breaks += 1;
                s.expected_memory = p.memory;
            }
        }
    }

    fn remember(&mut self) {
        let parts = self.system.engine().parts();
        self.seen = parts
            .iter()
            .map(|p| {
                Some(Seen {
                    progress: p.progress,
                    gap: 0,
                    expected_memory: p.memory,
                    epoch: p.epoch,
                    version: p.version,
                    phase: p.phase,
                })
            })
            .collect();
    }
}
