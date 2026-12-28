// SPDX-License-Identifier: Apache-2.0
//! A model backend that exercises the capability contract.
//!
//! It runs lifecycle and access operations against a validated plan and
//! reports what happened. The result is evidence about this model only. It
//! says nothing about any real runtime, processor or device.
#![no_std]
#![forbid(unsafe_code)]

/// The source that makes simulated evidence. It is part of the policy identity.
pub const RULES: &[(&str, &str)] = &[("sim/lib.rs", include_str!("lib.rs"))];

extern crate alloc;
use alloc::vec::Vec;
use openpar_core::capability::{Admitted, Capability, Evidence, Observation, Outcome, Stage};
use openpar_core::{CoreId, Holder, Provenance, ValidatedPlan};

/// What the model gets wrong on purpose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// Capabilities that the model violates.
    pub defects: Vec<Capability>,
    /// Capabilities whose effects the observer cannot see.
    pub blind: Vec<Capability>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guest {
    pub holder: Holder,
    pub running: bool,
    /// Counts starts. A change means that the guest lost its state.
    pub generation: u32,
    pub device_resets: u32,
    /// Advances only while the guest runs.
    pub progress: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Launch,
    Shutdown,
    /// Started by an operator.
    Relaunch,
    /// Started by the guest.
    Reboot,
    Fault,
    ResetDevice,
}

pub struct Machine<'m, 'p> {
    plan: ValidatedPlan<'p>,
    model: &'m Model,
    guests: Vec<Guest>,
}

impl<'m, 'p> Machine<'m, 'p> {
    /// Accepts only plans that were admitted for simulation. A plan admitted
    /// for hardware is refused, because a model run would not be that launch.
    pub fn start(admitted: &Admitted<'p>, model: &'m Model) -> Option<Self> {
        (admitted.stage() == Stage::Simulation).then(|| Self::running(*admitted.plan(), model))
    }

    fn stopped(plan: ValidatedPlan<'p>, model: &'m Model) -> Self {
        let guests = plan
            .partitions()
            .map(|c| Guest {
                holder: c.holder(),
                running: false,
                generation: 0,
                device_resets: 0,
                progress: 0,
            })
            .collect();
        Self {
            plan,
            model,
            guests,
        }
    }

    fn running(plan: ValidatedPlan<'p>, model: &'m Model) -> Self {
        let mut machine = Self::stopped(plan, model);
        for g in &mut machine.guests {
            g.running = true;
            g.generation = 1;
        }
        machine
    }

    pub fn guests(&self) -> &[Guest] {
        &self.guests
    }

    fn broken(&self, capability: Capability) -> bool {
        self.model.defects.contains(&capability)
    }

    pub fn step(&mut self) {
        for g in self.guests.iter_mut().filter(|g| g.running) {
            g.progress += 1;
        }
    }

    /// Returns false if the holder is not a partition of this plan.
    pub fn apply(&mut self, operation: Operation, holder: Holder) -> bool {
        use Capability as C;
        let Some(at) = self.guests.iter().position(|g| g.holder == holder) else {
            return false;
        };
        let broken = self.broken(match operation {
            Operation::Launch => C::IndependentLaunch,
            Operation::Shutdown => C::IndependentShutdown,
            Operation::Relaunch => C::OperatorRelaunch,
            Operation::Reboot => C::GuestReboot,
            Operation::Fault => C::FaultContainment,
            Operation::ResetDevice => C::DeviceResetContainment,
        });
        for (i, g) in self.guests.iter_mut().enumerate() {
            let own = i == at;
            match operation {
                Operation::Launch if own => {
                    g.running = true;
                    g.generation += 1;
                }
                Operation::Shutdown | Operation::Fault if own || broken => g.running = false,
                // The defect leaves the guest down, as if relaunch were missing.
                Operation::Relaunch if own => {
                    g.running = !broken;
                    g.generation += 1;
                }
                // The defect turns one reboot into a reset of the whole machine.
                Operation::Reboot | Operation::Launch if (own || broken) && g.running => {
                    g.generation += 1;
                }
                Operation::ResetDevice if own || broken => g.device_resets += 1,
                _ => {}
            }
        }
        true
    }

    /// Removes the general-purpose host, if the model has one.
    pub fn stop_host(&mut self) {
        if self.broken(Capability::HostIndependence) {
            for g in &mut self.guests {
                g.running = false;
            }
        }
    }

    /// Whether this holder's software can run on, or interrupt, a core.
    pub fn reaches_core(&self, by: Capability, holder: Holder, core: CoreId) -> bool {
        self.broken(by)
            || self
                .plan
                .claim(holder)
                .is_some_and(|c| c.cores().binary_search(&core).is_ok())
    }

    /// Whether this holder's processors or devices can reach an address.
    pub fn reaches_memory(&self, by: Capability, holder: Holder, address: u64) -> bool {
        self.broken(by)
            || self.plan.claim(holder).is_some_and(|c| {
                c.memory()
                    .iter()
                    .any(|e| e.start <= address && address < e.end)
            })
    }
}

/// Runs one capability's trial for every partition in turn. A trial needs
/// something to intrude on. Without a peer, or without a core or address that
/// belongs to somebody else, the answer is inconclusive.
pub fn probe(plan: ValidatedPlan, model: &Model, capability: Capability) -> Observation {
    let outcome = if model.blind.contains(&capability) {
        Outcome::Inconclusive
    } else {
        trial(plan, model, capability)
    };
    Observation {
        evidence: Evidence::Simulated,
        provenance: Provenance::MODEL,
        outcome,
    }
}

fn trial(plan: ValidatedPlan, model: &Model, capability: Capability) -> Outcome {
    use Capability as C;
    let holders: Vec<Holder> = plan.partitions().map(|c| c.holder()).collect();
    let passed = match capability {
        C::ExclusiveCpu | C::InterruptRemapping => {
            let cores = plan.inventory().cores();
            let m = Machine::running(plan, model);
            let mut claims = plan.partitions();
            if claims.clone().any(|c| c.cores().len() == cores.len()) {
                return Outcome::Inconclusive;
            }
            claims.all(|c| {
                cores.iter().all(|core| {
                    let own = c.cores().binary_search(&core.id).is_ok();
                    m.reaches_core(capability, c.holder(), core.id) == own
                })
            })
        }
        C::PrivateMemory | C::DmaRemapping => {
            let addresses = edges(&plan);
            holders.iter().all(|&h| {
                let m = Machine::running(plan, model);
                addresses.iter().all(|&a| {
                    let own = plan
                        .claim(h)
                        .is_some_and(|c| c.memory().iter().any(|e| (e.start..e.end).contains(&a)));
                    m.reaches_memory(capability, h, a) == own
                })
            })
        }
        C::HostIndependence => {
            let mut m = Machine::running(plan, model);
            m.stop_host();
            m.guests.iter().all(|g| g.running)
        }
        C::IndependentLaunch
        | C::IndependentShutdown
        | C::OperatorRelaunch
        | C::GuestReboot
        | C::FaultContainment
        | C::DeviceResetContainment => {
            if holders.len() < 2 {
                return Outcome::Inconclusive;
            }
            holders
                .iter()
                .all(|&h| peers_unharmed(plan, model, capability, h))
        }
    };
    if passed {
        Outcome::Passed
    } else {
        Outcome::Failed
    }
}

/// First and last byte of everything that has an owner or a boundary.
fn edges(plan: &ValidatedPlan) -> Vec<u64> {
    let inventory = plan.inventory();
    let claims = plan
        .claims()
        .iter()
        .flat_map(|c| c.memory().iter().copied());
    let mut all = Vec::new();
    for e in claims
        .chain(inventory.reserved().iter().map(|r| r.extent))
        .chain(inventory.memory().iter().map(|m| m.extent))
    {
        all.extend([e.start, e.end - 1]);
    }
    plan.unassigned_memory(&mut |m| all.push(m.extent.start));
    all
}

fn peers_unharmed(plan: ValidatedPlan, model: &Model, c: Capability, subject: Holder) -> bool {
    use Capability as C;
    let mut m = Machine::running(plan, model);
    let operation = match c {
        C::IndependentLaunch => {
            for g in m.guests.iter_mut().filter(|g| g.holder == subject) {
                g.running = false;
            }
            Operation::Launch
        }
        C::IndependentShutdown => Operation::Shutdown,
        C::OperatorRelaunch => Operation::Relaunch,
        C::GuestReboot => Operation::Reboot,
        C::FaultContainment => Operation::Fault,
        _ => Operation::ResetDevice,
    };
    let before = m.guests.clone();
    m.apply(operation, subject);
    m.step();
    let comes_back = !matches!(operation, Operation::Shutdown | Operation::Fault);
    before.iter().zip(&m.guests).all(|(was, is)| {
        if is.holder == subject {
            is.running == comes_back
        } else {
            is.progress == was.progress + 1
                && is.generation == was.generation
                && is.device_resets == was.device_resets
        }
    })
}
