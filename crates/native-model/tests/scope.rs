// SPDX-License-Identifier: Apache-2.0
//! Failure scope from the plan's domains, and the composed system.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{reason, RawExit};
use openpar_native_model::lifecycle::{Event, Input, Phase, Response};
use openpar_native_model::mapping::{MapError, Mapping};
use openpar_native_model::scope::{classify, of, Affected, Containment, Parts, Scope};
use openpar_native_model::system::{BootstrapError, System};

/// Cores 1 and 2 share a failure domain; core 3 has one of its own; core 4's
/// is unknown. Card 1 shares the domain of core 3; card 2 that of core 1.
fn machine() -> Machine {
    Machine {
        cards: 2,
        core_domains: vec![Some(1), Some(7), Some(7), Some(8), None],
        card_domains: vec![Some(8), Some(7)],
        ..Machine::simple()
    }
}

fn plan() -> Vec<openpar_plan::Assignment> {
    vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(4 * MIB, 8 * MIB)],
            &[],
        ),
        assignment(
            Holder::Partition(2),
            &[2],
            &[Extent::new(8 * MIB, 12 * MIB)],
            &[card(2)],
        ),
        assignment(
            Holder::Partition(3),
            &[3],
            &[Extent::new(12 * MIB, 16 * MIB)],
            &[card(1)],
        ),
        assignment(
            Holder::Partition(4),
            &[4],
            &[Extent::new(16 * MIB, 20 * MIB)],
            &[],
        ),
    ]
}

fn parts(list: &[u8]) -> Scope {
    Scope::Parts(list.iter().fold(Parts(0), |s, &p| s.with(Part(p))))
}

#[test]
fn scope_follows_the_domains() {
    with_plan(&machine(), plan(), |plan| {
        // Partitions 1 and 2 (indices 0 and 1) share a failure domain.
        assert_eq!(of(&plan, Affected::Core(CoreId(1))), parts(&[0, 1]));
        assert_eq!(of(&plan, Affected::Core(CoreId(2))), parts(&[0, 1]));
        assert_eq!(of(&plan, Affected::Device(card(2))), parts(&[0, 1]));
        assert_eq!(of(&plan, Affected::Core(CoreId(3))), parts(&[2]));
        assert_eq!(of(&plan, Affected::Device(card(1))), parts(&[2]));
        // Unknown domain: the scope cannot be established.
        assert_eq!(of(&plan, Affected::Core(CoreId(4))), Scope::Platform);
        // The monitor's core, an unassigned core, and an unknown device.
        assert_eq!(of(&plan, Affected::Core(CoreId(0))), Scope::Platform);
        assert_eq!(of(&plan, Affected::Core(CoreId(6))), Scope::Platform);
        assert_eq!(of(&plan, Affected::Device(card(9))), Scope::Platform);
        // Memory belongs to one holder.
        assert_eq!(of(&plan, Affected::Address(5 * MIB)), parts(&[0]));
        assert_eq!(of(&plan, Affected::Address(19 * MIB)), parts(&[3]));
        assert_eq!(
            of(&plan, Affected::Address(MIB)),
            Scope::Platform,
            "the monitor's"
        );
        assert_eq!(
            of(&plan, Affected::Address(100 * MIB)),
            Scope::Platform,
            "nobody's"
        );
        assert_eq!(of(&plan, Affected::Address(0)), Scope::Platform, "reserved");
    });
}

#[test]
fn a_domain_shared_with_the_monitor_is_platform_scope() {
    let mut m = machine();
    m.core_domains[0] = Some(8);
    with_plan(&m, plan(), |plan| {
        assert_eq!(of(&plan, Affected::Core(CoreId(3))), Scope::Platform);
        assert_eq!(of(&plan, Affected::Core(CoreId(1))), parts(&[0, 1]));
        // The class says why: a domain shared with the monitor is its integrity.
        assert_eq!(
            classify(&plan, Affected::Core(CoreId(3))),
            Containment::MonitorIntegrity
        );
    });
}

#[test]
fn failures_are_classified_and_unknown_is_never_local() {
    with_plan(&machine(), plan(), |plan| {
        use Containment::*;
        assert_eq!(classify(&plan, Affected::Core(CoreId(0))), MonitorIntegrity);
        assert_eq!(classify(&plan, Affected::Address(MIB)), MonitorIntegrity);
        assert_eq!(classify(&plan, Affected::Address(100 * MIB)), Unknown);
        assert_eq!(classify(&plan, Affected::Core(CoreId(4))), Unknown);
        assert_eq!(classify(&plan, Affected::Core(CoreId(6))), Unknown);
        assert_eq!(
            classify(&plan, Affected::Core(CoreId(1))),
            Partitions(Parts(0b11))
        );
        for c in [MonitorIntegrity, Platform, Unknown, Partitions(Parts(0))] {
            assert_eq!(c.scope(), Scope::Platform, "{c:?}");
        }
    });
}

#[test]
fn the_system_keeps_faults_in_their_scope() {
    with_plan(&machine(), plan(), |plan| {
        let mut buffer = [Mapping::default(); 8];
        let mut s: System<8, 16> =
            System::bootstrap(plan, PlanId(1), BootId(1), &mut buffer).unwrap();
        for i in 0..4u8 {
            let e = s.engine();
            let a = Authorization {
                sequencer: Sequencer(1),
                operation: Operation::Start,
                part: Part(i),
                plan: e.plan(),
                boot: e.boot(),
                version: 0,
                nonce: 1,
                until: 100,
            };
            assert_eq!(
                s.apply(Input::Request(Request {
                    authorization: a,
                    source: Source::Console
                })),
                Response::Accepted
            );
        }
        for _ in 0..3 {
            s.apply(Input::Tick);
        }
        assert!(s.engine().parts().iter().all(|p| p.phase == Phase::Running));
        assert_eq!(s.fault(Affected::Device(card(1)), 4), parts(&[2]));
        let phases: Vec<_> = s.engine().parts().iter().map(|p| p.phase).collect();
        assert_eq!(
            phases,
            [
                Phase::Running,
                Phase::Running,
                Phase::Failed,
                Phase::Running
            ]
        );
        // Reports stay with their partition.
        assert!(s
            .logs()
            .part(Part(2))
            .unwrap()
            .events()
            .any(|e| e == Event::Failed { part: Part(2) }));
        assert!(s
            .logs()
            .part(Part(0))
            .unwrap()
            .events()
            .all(|e| !matches!(e, Event::Failed { .. })));
        // An access outside partition 1's memory fails partition 1 alone.
        let (_, r) = s.exit(
            Part(0),
            RawExit {
                reason: reason::EPT_VIOLATION,
                address: 64 * MIB,
                ..RawExit::default()
            },
        );
        assert_eq!(r, Response::Done);
        assert_eq!(s.engine().parts()[0].phase, Phase::Failed);
        assert_eq!(s.engine().parts()[1].phase, Phase::Running);
        assert!(s.engine().platform());
        // An unattributable machine check is the platform's.
        s.exit(
            Part(1),
            RawExit {
                reason: reason::EXCEPTION,
                detail: 18,
                address: 1 << 40,
                ..RawExit::default()
            },
        );
        assert!(!s.engine().platform());
        assert!(s.logs().platform().events().any(|e| e == Event::Escalated));
    });
}

#[test]
fn bootstrap_is_all_or_nothing() {
    with_plan(&machine(), plan(), |plan| {
        let mut short = [Mapping::default(); 3];
        assert_eq!(
            System::<8, 4>::bootstrap(plan, PlanId(1), BootId(1), &mut short).err(),
            Some(BootstrapError::Map(MapError::Capacity { needed: 1 }))
        );
        let mut enough = [Mapping::default(); 4];
        assert_eq!(
            System::<3, 4>::bootstrap(plan, PlanId(1), BootId(1), &mut enough).err(),
            Some(BootstrapError::TooMany)
        );
        assert!(System::<4, 4>::bootstrap(plan, PlanId(1), BootId(1), &mut enough).is_ok());
    });
}

#[test]
fn a_full_log_drops_its_own_oldest_reports_only() {
    let (m, a) = plain(2);
    with_plan(&m, a, |plan| {
        let mut buffer = [Mapping::default(); 2];
        let mut s: System<2, 3> =
            System::bootstrap(plan, PlanId(1), BootId(1), &mut buffer).unwrap();
        let mut nonce = 0;
        let mut start = |s: &mut System<2, 3>, part: Part| {
            nonce += 1;
            let e = s.engine();
            let a = Authorization {
                sequencer: Sequencer(1),
                operation: Operation::Start,
                part,
                plan: e.plan(),
                boot: e.boot(),
                version: e.part(part).unwrap().version,
                nonce,
                until: e.now() + 5,
            };
            s.apply(Input::Request(Request {
                authorization: a,
                source: Source::Console,
            }));
            for _ in 0..3 {
                s.apply(Input::Tick);
            }
        };
        start(&mut s, Part(1));
        for _ in 0..10 {
            start(&mut s, Part(0));
            s.exit(
                Part(0),
                RawExit {
                    reason: reason::TRIPLE_FAULT,
                    ..RawExit::default()
                },
            );
            s.apply(Input::Fault {
                scope: Scope::Parts(Parts::one(Part(0))),
                uncertain: 0,
            });
        }
        let mine = s.logs().part(Part(0)).unwrap();
        assert!(mine.lost > 0 && mine.made == mine.lost + 3);
        let theirs = s.logs().part(Part(1)).unwrap();
        assert_eq!(
            (theirs.lost, theirs.made),
            (0, 1),
            "the peer's report is still there"
        );
    });
}

#[test]
fn an_unknown_domain_or_an_unheld_member_is_platform_scope() {
    let mut m = machine();
    m.core_domains[3] = Some(u64::MAX);
    with_plan(&m, plan(), |plan| {
        assert_eq!(of(&plan, Affected::Core(CoreId(3))), Scope::Platform);
    });
    // Known to have no boundary: whatever shares it cannot be told apart.
    let mut m = machine();
    m.core_domains[3] = Some(LABEL_UNISOLATED);
    with_plan(&m, plan(), |plan| {
        assert_eq!(of(&plan, Affected::Core(CoreId(3))), Scope::Platform);
    });
    // Core 6 belongs to nobody, and shares the domain of cores 1 and 2.
    let mut m = machine();
    m.core_domains.extend([None, Some(7)]);
    with_plan(&m, plan(), |plan| {
        assert_eq!(of(&plan, Affected::Core(CoreId(1))), Scope::Platform);
        assert_eq!(of(&plan, Affected::Core(CoreId(3))), parts(&[2]));
    });
}
