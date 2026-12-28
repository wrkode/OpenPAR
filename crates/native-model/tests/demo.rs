// SPDX-License-Identifier: Apache-2.0
//! The independent restart demonstration, as a model.
mod common;
use common::*;
use openpar_native_model::authorization::{BootId, PlanId};
use openpar_native_model::demo::*;
use openpar_native_model::mapping::Mapping;
use openpar_native_model::system::System;

fn demonstrate(partitions: u32, config: Config) -> Report {
    let (m, a) = plain(partitions);
    with_plan(&m, a, |plan| {
        let mut buffer = vec![Mapping::default(); 16];
        let mut s: System<8, 64> =
            System::bootstrap(plan, PlanId(1), BootId(1), &mut buffer).unwrap();
        run(&mut s, config)
    })
}

fn full() -> Config {
    Config {
        rounds: ROUNDS,
        observer_misses_every: None,
        shared_fault_at: None,
    }
}

#[test]
fn two_partitions_pass_symmetrically() {
    let report = demonstrate(2, full());
    assert_eq!(report.functional, Verdict::Pass);
    assert_eq!(report.latency, Objective::NotMeasurable);
    assert_eq!(report.targets.len(), 2);
    for t in &report.targets {
        assert_eq!((t.attempted, t.completed), (300, 300), "{t:?}");
        assert!(t.outside_access_contained);
        assert_eq!(
            (
                t.stalls,
                t.longest_gap,
                t.continuity_breaks,
                t.memory_breaks
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(t.samples_recorded, t.samples_due);
        // Ticks, not time: one per step.
        assert_eq!((t.restart.min, t.restart.max, t.restart.count), (6, 6, 100));
        assert_eq!((t.stop.max, t.start.max, t.recover.max), (3, 3, 7));
        assert_eq!(t.recover.count, 101, "100 crashes and the outside access");
    }
    // Symmetry: the targets' results are the same, but for the name.
    let (a, b) = (&report.targets[0], &report.targets[1]);
    assert_eq!(
        openpar_native_model::demo::Target {
            target: b.target,
            ..a.clone()
        },
        *b
    );
}

#[test]
fn several_partitions_pass_and_every_one_is_a_target() {
    let report = demonstrate(
        4,
        Config {
            rounds: 20,
            ..full()
        },
    );
    assert_eq!(report.functional, Verdict::Pass);
    assert_eq!(report.targets.len(), 4);
    let first = &report.targets[0];
    for t in &report.targets {
        assert_eq!((t.attempted, t.completed), (60, 60));
        assert_eq!(t.restart, first.restart);
        assert_eq!(t.samples_due, first.samples_due);
    }
}

#[test]
fn an_unreliable_observer_makes_the_result_inconclusive() {
    let report = demonstrate(
        2,
        Config {
            observer_misses_every: Some(97),
            ..full()
        },
    );
    assert_eq!(report.functional, Verdict::Inconclusive);
    assert!(report
        .targets
        .iter()
        .all(|t| t.samples_recorded < t.samples_due));
    // Nothing was wrong in what it did see.
    assert!(report
        .targets
        .iter()
        .all(|t| t.stalls == 0 && t.continuity_breaks == 0));
}

#[test]
fn one_partition_alone_proves_nothing() {
    let report = demonstrate(
        1,
        Config {
            rounds: 5,
            ..full()
        },
    );
    assert_eq!(report.functional, Verdict::Inconclusive, "no peer to watch");
}

#[test]
fn a_disturbed_peer_fails_the_run() {
    let report = demonstrate(
        2,
        Config {
            shared_fault_at: Some(500),
            ..full()
        },
    );
    assert_eq!(report.functional, Verdict::Fail);
    assert!(report
        .targets
        .iter()
        .any(|t| t.stalls > 0 || t.continuity_breaks > 0));
    // Seen with an unreliable observer, a violation is still a failure.
    let report = demonstrate(
        2,
        Config {
            shared_fault_at: Some(500),
            observer_misses_every: Some(7),
            ..full()
        },
    );
    assert_eq!(report.functional, Verdict::Fail);
}
