// SPDX-License-Identifier: Apache-2.0
//! The model must notice each defect, and only that one.
use openpar_core::capability::*;
use openpar_core::*;
use openpar_plan::{Allocation, Assignment};
use openpar_sim::*;

fn on_plan(partitions: u32, test: impl FnOnce(ValidatedPlan)) {
    on(partitions, false, test);
}
fn on_whole_machine(test: impl FnOnce(ValidatedPlan)) {
    on(1, true, test);
}
fn on(partitions: u32, whole: bool, test: impl FnOnce(ValidatedPlan)) {
    let mut cpus: Vec<_> = (0..8)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            ..Cpu::default()
        })
        .collect();
    let mut table = vec![Core::default(); cpus.len()];
    let mut nodes = [NodeId(0)];
    let mut memory = [Memory {
        extent: Extent::new(0, 0x10_0000),
        node: NodeId(0),
    }];
    let mut reserved = [Reserved {
        extent: Extent::new(0, 0x1000),
        kind: ReservedKind::Firmware,
    }];
    let inventory = RawInventory {
        platform: "none",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut reserved,
        core_table: &mut table,
        pci: Completeness::Complete,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"))
    .unwrap();
    let holders = std::iter::once(Holder::Monitor).chain((1..=partitions).map(Holder::Partition));
    let allocation = Allocation {
        monitor: if whole {
            MonitorCpu::Resident
        } else {
            MonitorCpu::Dedicated
        },
        assignments: holders
            .zip(0u32..)
            .map(|(holder, n)| Assignment {
                holder,
                cores: match (whole, holder) {
                    (false, _) => vec![CoreId(n)],
                    (true, Holder::Monitor) => vec![],
                    (true, _) => (0..8).map(CoreId).collect(),
                },
                memory: vec![Extent::new(
                    u64::from(n + 1) * 0x1_0000,
                    u64::from(n + 2) * 0x1_0000,
                )],
                devices: vec![],
                wants: Wants::default(),
            })
            .collect(),
    };
    allocation.validate(&inventory, test).unwrap();
}

#[test]
fn a_sound_model_passes_every_trial() {
    on_plan(3, |plan| {
        for c in Capability::ALL {
            let seen = probe(plan, &Model::default(), c);
            assert_eq!(seen.outcome, Outcome::Passed, "{c}");
            assert_eq!(seen.evidence, Evidence::Simulated);
        }
    });
}
#[test]
fn each_defect_is_seen_and_only_where_it_is() {
    on_plan(2, |plan| {
        for defect in Capability::ALL {
            let model = Model {
                defects: vec![defect],
                blind: vec![],
            };
            for c in Capability::ALL {
                let want = if c == defect {
                    Outcome::Failed
                } else {
                    Outcome::Passed
                };
                assert_eq!(probe(plan, &model, c).outcome, want, "{defect} {c}");
            }
        }
    });
}
#[test]
fn unobservable_effects_are_inconclusive() {
    on_plan(2, |plan| {
        let model = Model {
            defects: vec![Capability::DmaRemapping],
            blind: vec![Capability::DmaRemapping],
        };
        let seen = probe(plan, &model, Capability::DmaRemapping);
        assert_eq!(seen.outcome, Outcome::Inconclusive);
    });
    on_plan(1, |plan| {
        let seen = probe(plan, &Model::default(), Capability::FaultContainment);
        assert_eq!(seen.outcome, Outcome::Inconclusive, "no peer to watch");
    });
    // One partition with every core leaves nothing to intrude on. A pass here
    // would hide the defect.
    on_whole_machine(|plan| {
        for c in [Capability::ExclusiveCpu, Capability::InterruptRemapping] {
            let model = Model {
                defects: vec![c],
                blind: vec![],
            };
            assert_eq!(probe(plan, &model, c).outcome, Outcome::Inconclusive);
        }
    });
}

/// The whole loop: rehearse, turn the results into a profile, ask for admission.
fn admitted_after_rehearsal(plan: ValidatedPlan, model: &Model, stage: Stage) -> bool {
    let observed = Capability::ALL.map(|c| [probe(plan, model, c)]);
    let assertions: Vec<_> = Capability::ALL
        .iter()
        .zip(&observed)
        .map(|(&capability, observations)| Assertion {
            capability,
            support: Support::Supported,
            observations,
        })
        .collect();
    let requirements: Vec<_> = Capability::ALL
        .iter()
        .flat_map(|&capability| {
            plan.partitions().map(move |c| Requirement {
                capability,
                subject: Subject::Holder(c.holder()),
            })
        })
        .collect();
    let scope = Scope {
        runtime: "model",
        revision: "1",
        configuration: "test",
        platform: "none",
    };
    let case = Case {
        plan,
        requirements: &requirements,
        target: scope,
        profile: Profile {
            scope,
            limits: Limits::default(),
            assertions: &assertions,
        },
        met: &[],
        described: Provenance::DECLARED,
        stage,
    };
    match admit(case, &mut |_| ()) {
        Some(a) => Machine::start(&a, model).is_some(),
        None => false,
    }
}
#[test]
fn a_claim_that_the_model_contradicts_is_not_admitted() {
    on_plan(2, |plan| {
        assert!(admitted_after_rehearsal(
            plan,
            &Model::default(),
            Stage::Simulation
        ));
        for defect in Capability::ALL {
            let model = Model {
                defects: vec![defect],
                blind: vec![],
            };
            assert!(!admitted_after_rehearsal(plan, &model, Stage::Simulation));
        }
    });
}
#[test]
fn simulation_never_admits_hardware() {
    on_plan(2, |plan| {
        assert!(!admitted_after_rehearsal(
            plan,
            &Model::default(),
            Stage::Hardware
        ));
    });
}
#[test]
fn operations_on_strangers_do_nothing() {
    on_plan(2, |plan| {
        let model = Model::default();
        let observations = [Observation {
            evidence: Evidence::Simulated,
            outcome: Outcome::Passed,
            provenance: Provenance::MODEL,
        }];
        let assertions = Capability::ALL.map(|capability| Assertion {
            capability,
            support: Support::Supported,
            observations: &observations,
        });
        let scope = Scope {
            runtime: "r",
            revision: "1",
            configuration: "c",
            platform: "none",
        };
        let admitted = admit(
            Case {
                plan,
                requirements: &[],
                target: scope,
                profile: Profile {
                    scope,
                    limits: Limits::default(),
                    assertions: &assertions,
                },
                met: &[],
                described: Provenance::DECLARED,
                stage: Stage::Simulation,
            },
            &mut |r| panic!("{r}"),
        )
        .unwrap();
        let mut machine = Machine::start(&admitted, &model).unwrap();
        let before = machine.guests().to_vec();
        assert!(!machine.apply(Operation::Fault, Holder::Monitor));
        assert!(!machine.apply(Operation::Reboot, Holder::Partition(9)));
        assert_eq!(machine.guests(), before);
        assert!(machine.apply(Operation::Reboot, Holder::Partition(1)));
        assert_eq!(machine.guests()[0].generation, 2);
        assert_eq!(machine.guests()[1].generation, 1);
    });
}
