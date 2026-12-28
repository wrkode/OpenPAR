// SPDX-License-Identifier: Apache-2.0
//! Tests of the execution-contract models against the
//! table of docs/specifications/execution-contracts.md and an independent reference.
#[path = "../../native-model/tests/common/mod.rs"]
mod common;

use common::*;
use openpar_core::{Extent, Holder};
use openpar_execution_model::execution::{
    self, Event, Outcome, Record, Refusal as RecordRefusal, State, Step, RESOURCES,
};
use openpar_execution_model::image::{
    place, sound, Image, Object, Refusal as ImageRefusal, LOW, PAGE,
};
use openpar_execution_model::layout::{consistent, describe, of_table, LayoutError, Range};
use openpar_execution_model::observation::{Observer, Seen};
use openpar_execution_model::reference;
use openpar_execution_model::restart::{
    decide, Authority, Decision, Health, Mechanism, Refusal as Decided, Trigger, AUTHORITIES,
    TRIGGERS,
};
use openpar_execution_model::scope::{established, intended, Cause, Class, CAUSES};
use openpar_native_model::mapping::{self, Access, Mapping, HOLE};

fn layout_of(plan: &openpar_core::ValidatedPlan, holder: Holder) -> Vec<Range> {
    let mut maps = vec![Mapping::default(); 64];
    let table = mapping::map(plan, holder, &mut maps).expect("a partition");
    let mut out = vec![Range::default(); 64];
    of_table(&table, &mut out).expect("ranges").to_vec()
}

// ---------------------------------------------------------------- layout

#[test]
fn the_layout_of_every_plan_is_consistent() {
    for partitions in 1..=4 {
        let (m, a) = plain(partitions);
        with_plan(&m, a, |plan| {
            for k in 1..=partitions {
                let l = layout_of(&plan, Holder::Partition(k));
                assert!(consistent(&plan, Holder::Partition(k), &l), "{l:?}");
            }
        });
    }
    let mut rng = Rng(7);
    for _ in 0..200 {
        let partitions = 1 + rng.below(3) as u32;
        let (m, a) = random(&mut rng, partitions);
        with_plan(&m, a, |plan| {
            for k in 1..=partitions {
                let l = layout_of(&plan, Holder::Partition(k));
                assert!(consistent(&plan, Holder::Partition(k), &l), "{l:?}");
                // Never the monitor's layout, never another partition's total.
                assert!(
                    !consistent(&plan, Holder::Monitor, &l)
                        || plan.claim(Holder::Monitor).is_none()
                );
            }
        });
    }
}

fn map_at(guest: u64, host: u64, bytes: u64) -> Mapping {
    Mapping {
        guest,
        host: Extent::new(host, host + bytes),
        access: Access::RAM,
    }
}

#[test]
fn ranges_merge_exactly_the_guest_contiguous_mappings() {
    let mut out = [Range::default(); 4];
    // Two host extents, contiguous in guest space: one range.
    let r = describe(
        &[
            map_at(0, 0x10_0000, 0x1000),
            map_at(0x1000, 0x90_0000, 0x1000),
        ],
        &mut out,
    )
    .unwrap();
    assert_eq!(
        r,
        &[Range {
            guest: 0,
            bytes: 0x2000
        }]
    );
    // Across the hole: two ranges.
    let below = HOLE.start;
    let r = describe(
        &[map_at(0, 0, below), map_at(HOLE.end, below, 0x1000)],
        &mut out,
    )
    .unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(
        r[1],
        Range {
            guest: HOLE.end,
            bytes: 0x1000
        }
    );
    assert_eq!(describe(&[], &mut out), Err(LayoutError::Empty));
    let mut short = [Range::default(); 1];
    assert_eq!(
        describe(
            &[map_at(0, 0, below), map_at(HOLE.end, below, 0x1000)],
            &mut short
        ),
        Err(LayoutError::Capacity { needed: 2 })
    );
}

/// Layouts of a wrong size, overlap or type. `consistent` does not notice every
/// wrong layout: docs/specifications/execution-contracts.md, section 5.
#[test]
fn a_wrong_layout_is_never_consistent() {
    let (m, a) = plain(1);
    with_plan(&m, a, |plan| {
        let p = Holder::Partition(1);
        let good = layout_of(&plan, p);
        assert!(consistent(&plan, p, &good));
        let total = good.iter().map(|r| r.bytes).sum::<u64>();
        let wrong: [&[Range]; 6] = [
            &[],
            &[Range {
                guest: 0,
                bytes: total - PAGE,
            }],
            &[Range {
                guest: 0,
                bytes: total + PAGE,
            }],
            &[
                Range {
                    guest: 0,
                    bytes: total / 2,
                },
                Range {
                    guest: total / 2,
                    bytes: total - total / 2,
                },
            ],
            &[Range {
                guest: HOLE.start - PAGE,
                bytes: total,
            }],
            &[
                Range { guest: 0, bytes: 0 },
                Range {
                    guest: 0,
                    bytes: total,
                },
            ],
        ];
        for w in wrong {
            assert!(!consistent(&plan, p, w), "{w:?}");
        }
        assert!(!consistent(&plan, Holder::Partition(9), &good));
    });
}

// ---------------------------------------------------------------- images

fn image() -> Image {
    Image {
        protocol: 0x020f,
        kernel_64: true,
        relocatable: true,
        preferred: 0x100_0000,
        kernel_bytes: 12 << 20,
        kernel_align: 2 << 20,
        initrd_bytes: 8 << 20,
        initrd_max: 0x7fff_ffff,
        cmdline_bytes: 64,
        cmdline_max: 2048,
        cmdline_nul_inside: false,
        min_memory: 64 << 20,
        processors: 1,
        devices: 0,
    }
}

const ONE: [Range; 1] = [Range {
    guest: 0,
    bytes: 256 << 20,
}];

#[test]
fn a_compatible_image_is_placed_soundly() {
    let i = image();
    let p = place(&i, &ONE, 1).expect("compatible");
    assert!(sound(&i, &ONE, &p));
    assert_eq!(p.parameters, LOW);
    assert_eq!(p.command_line, LOW + PAGE);
    assert_eq!(p.kernel % i.kernel_align, 0);
    assert!(p.initial_ram_disk.is_some());
}

#[test]
fn every_image_requirement_refuses_in_order() {
    let c0 = Image {
        protocol: 0x020b,
        kernel_64: false,
        ..image()
    };
    let c1 = Image {
        kernel_64: false,
        devices: 1,
        ..image()
    };
    let c2 = Image {
        devices: 1,
        processors: 0,
        ..image()
    };
    let c3 = Image {
        processors: 0,
        ..image()
    };
    let c4 = Image {
        processors: 2,
        ..image()
    };
    let c5 = Image {
        cmdline_bytes: 0,
        ..image()
    };
    let c6 = Image {
        cmdline_bytes: 2049,
        cmdline_nul_inside: true,
        ..image()
    };
    let c7 = Image {
        cmdline_nul_inside: true,
        kernel_align: 3,
        ..image()
    };
    let c8 = Image {
        kernel_align: 3,
        ..image()
    };
    let c9 = Image {
        kernel_align: 2048,
        ..image()
    };
    let c10 = Image {
        min_memory: 256 << 20,
        ..image()
    };
    let c11 = Image {
        relocatable: false,
        preferred: 0x10_0001 << 4,
        ..image()
    };
    let c12 = Image {
        relocatable: false,
        preferred: 0,
        ..image()
    };
    let c13 = Image {
        relocatable: false,
        preferred: 250 << 20,
        ..image()
    };
    let c14 = Image {
        initrd_max: 20 << 20,
        ..image()
    };
    for (i, want) in [
        (c0, ImageRefusal::Protocol),
        (c1, ImageRefusal::Entry),
        (c2, ImageRefusal::Devices),
        (c3, ImageRefusal::Processors),
        (c4, ImageRefusal::Processors),
        (c5, ImageRefusal::CommandLineLength),
        (c6, ImageRefusal::CommandLineLength),
        (c7, ImageRefusal::CommandLineContent),
        (c8, ImageRefusal::Alignment),
        (c9, ImageRefusal::Alignment),
        (c10, ImageRefusal::Memory),
        (c11, ImageRefusal::Preferred),
        (c12, ImageRefusal::Preferred),
        (c13, ImageRefusal::Preferred),
        (c14, ImageRefusal::Fit(Object::InitialRamDisk)),
    ] {
        assert_eq!(place(&i, &ONE, 1), Err(want), "{i:?}");
    }
    // A kernel too large for any single range, though the total suffices.
    let split = [
        Range {
            guest: 0,
            bytes: 64 << 20,
        },
        Range {
            guest: HOLE.end,
            bytes: 64 << 20,
        },
    ];
    let big = Image {
        kernel_bytes: 65 << 20,
        min_memory: 0,
        initrd_bytes: 0,
        ..image()
    };
    assert_eq!(
        place(&big, &split, 1),
        Err(ImageRefusal::Fit(Object::Kernel))
    );
    // The non-relocatable kernel at its preferred address.
    let fixed = Image {
        relocatable: false,
        preferred: 16 << 20,
        ..image()
    };
    assert_eq!(place(&fixed, &ONE, 1).map(|p| p.kernel), Ok(16 << 20));
    // No initial RAM disk: none placed.
    let bare = Image {
        initrd_bytes: 0,
        ..image()
    };
    assert_eq!(place(&bare, &ONE, 1).map(|p| p.initial_ram_disk), Ok(None));
}

#[test]
fn random_images_are_placed_soundly_or_refused() {
    let mut rng = Rng(11);
    let mut placed = 0;
    for _ in 0..20_000 {
        let mut ranges = vec![];
        let mut at = rng.below(4) * PAGE;
        for _ in 0..1 + rng.below(3) {
            let bytes = (1 + rng.below(96)) << 20;
            ranges.push(Range { guest: at, bytes });
            at += bytes + rng.below(3) * (1 << 20) + PAGE;
        }
        let i = Image {
            relocatable: rng.chance(80),
            preferred: rng.below(128) << 20,
            kernel_bytes: rng.below(40) << 20,
            kernel_align: [PAGE, 1 << 20, 2 << 20, 3 << 20][rng.below(4) as usize],
            initrd_bytes: rng.below(30) << 20,
            initrd_max: [u64::MAX, 0x7fff_ffff, 64 << 20][rng.below(3) as usize],
            cmdline_bytes: rng.below(5000),
            min_memory: rng.below(64) << 20,
            processors: rng.below(4) as u32,
            ..image()
        };
        let cores = rng.below(4) as u32;
        match place(&i, &ranges, cores) {
            Ok(p) => {
                placed += 1;
                assert!(sound(&i, &ranges, &p), "{i:?} {ranges:?} {p:?}");
                assert!(i.processors >= 1 && i.processors <= cores);
            }
            Err(ImageRefusal::Processors) => assert!(i.processors == 0 || i.processors > cores),
            Err(ImageRefusal::Alignment) => assert!(!i.kernel_align.is_power_of_two()),
            Err(_) => {}
        }
    }
    assert!(
        placed > 1000,
        "too few placements to mean anything: {placed}"
    );
}

// ---------------------------------------------------------------- authority and mechanism

#[test]
fn the_mapping_is_the_specified_table() {
    use Health::*;
    let healths: [&[Health]; 4] = [
        &[Established; 4],
        &[Established, PendingRevalidation, Established, Established],
        &[Established, Established, Quarantined, Established],
        &[PendingRevalidation, Quarantined, Established, Established],
    ];
    for &t in &TRIGGERS {
        for &a in &AUTHORITIES {
            for h in healths {
                let healthy = h.iter().all(|x| *x == Established);
                let quarantined = h.contains(&Quarantined);
                let want = match (t, a) {
                    (Trigger::Reassignment, Authority::Reconfiguration) => {
                        Decision::Mechanism(Mechanism::C)
                    }
                    (Trigger::Reclamation, Authority::Reclamation) => {
                        Decision::Mechanism(Mechanism::D)
                    }
                    (Trigger::GuestCrash, Authority::Recovery) if healthy => {
                        Decision::Mechanism(Mechanism::A)
                    }
                    (Trigger::GuestCrash, Authority::Recovery) if quarantined => {
                        Decision::Refused(Decided::Quarantined)
                    }
                    (Trigger::GuestCrash, Authority::Recovery) => Decision::Mechanism(Mechanism::B),
                    (Trigger::Boot, Authority::Plan)
                    | (Trigger::OperatorRestart, Authority::Restart)
                    | (Trigger::GuestReboot, Authority::GuestSelf) => {
                        if healthy {
                            Decision::Mechanism(Mechanism::A)
                        } else if quarantined {
                            Decision::Refused(Decided::Quarantined)
                        } else {
                            Decision::Refused(Decided::NotEstablished)
                        }
                    }
                    _ => Decision::Refused(Decided::Authority),
                };
                assert_eq!(decide(t, a, h), want, "{t:?} {a:?} {h:?}");
                // A never with an unestablished resource; B never with a
                // quarantined one; no authority stands in for another.
                if decide(t, a, h) == Decision::Mechanism(Mechanism::A) {
                    assert!(healthy);
                }
                if decide(t, a, h) == Decision::Mechanism(Mechanism::B) {
                    assert!(!quarantined && t == Trigger::GuestCrash && a == Authority::Recovery);
                }
            }
        }
    }
}

#[test]
fn containment_is_never_promoted() {
    for &c in &CAUSES {
        for e in [false, true] {
            let got = established(c, e);
            assert!(
                got >= intended(c),
                "{c:?}: {got:?} more local than intended"
            );
            if got == Class::PartitionLocal {
                assert!(e && intended(c) == Class::PartitionLocal);
            }
            if !e {
                assert_ne!(got, Class::PartitionLocal, "{c:?}");
            }
        }
    }
    assert_eq!(
        established(Cause::Unclassified, true),
        Class::UnknownContainment
    );
    assert_eq!(
        established(Cause::MonitorStateEntry, true),
        Class::MonitorIntegrity
    );
    assert_eq!(
        established(Cause::Incomplete, false),
        Class::UnknownContainment
    );
}

// ---------------------------------------------------------------- execution

fn random_record(rng: &mut Rng) -> Record {
    let mut r = Record::new(
        1 + rng.below(3) as u32,
        1 + rng.below(3) as u32,
        rng.below(6) as u32,
    );
    r.structures_free = r.structures_total;
    for h in r.health.iter_mut() {
        *h = match rng.below(10) {
            0 => Health::Quarantined,
            1 => Health::PendingRevalidation,
            _ => Health::Established,
        };
    }
    r.image_compatible = rng.chance(90);
    r.cores_confirmed = rng.chance(90);
    if rng.chance(5) {
        r.epoch = u64::MAX - rng.below(2);
    } else {
        r.epoch = rng.below(5);
    }
    // Any consistent state: Starting and Running only with every resource
    // established and the structures held; Stopped and Failed with any
    // health (resources may have become uncertain outside this model).
    let healthy = r.health.iter().all(|h| *h == Health::Established);
    let choices: &[State] = if healthy && r.structures_total >= r.processors {
        &[
            State::Defined,
            State::Starting,
            State::Running,
            State::Stopped,
            State::Failed,
        ]
    } else {
        &[State::Defined, State::Stopped, State::Failed]
    };
    r.state = choices[rng.below(choices.len() as u64) as usize];
    if matches!(r.state, State::Starting | State::Running) {
        r.structures_free = r.structures_total - r.processors;
        r.scrubbed = r.state == State::Running || rng.chance(50);
    }
    if r.state == State::Starting {
        r.step = Some([Step::Scrub, Step::ResetVirtual, Step::Enter][rng.below(3) as usize]);
        r.scrubbed = r.step != Some(Step::Scrub);
    }
    r
}

/// The authority each trigger normally comes with.
fn usual(t: Trigger) -> Authority {
    match t {
        Trigger::Boot => Authority::Plan,
        Trigger::OperatorRestart => Authority::Restart,
        Trigger::GuestReboot => Authority::GuestSelf,
        Trigger::GuestCrash => Authority::Recovery,
        Trigger::Reassignment => Authority::Reconfiguration,
        Trigger::Reclamation => Authority::Reclamation,
    }
}

fn random_event(rng: &mut Rng) -> Event {
    match rng.below(20) {
        0..=7 => {
            let t = TRIGGERS[rng.below(6) as usize];
            let a = if rng.chance(70) {
                usual(t)
            } else {
                AUTHORITIES[rng.below(6) as usize]
            };
            Event::Request(t, a)
        }
        8..=13 => Event::StepDone,
        14 => Event::Interrupted {
            known: rng.chance(70),
        },
        15 | 16 => Event::Exit {
            cause: CAUSES[rng.below(8) as usize],
            containment: rng.chance(80),
        },
        _ => Event::GuestShutdown,
    }
}

fn rank(h: Health) -> u8 {
    match h {
        Health::Established => 0,
        Health::PendingRevalidation => 1,
        Health::Quarantined => 2,
    }
}

/// The invariants of one step, before `r` and after `n`.
fn check(r: &Record, e: Event, n: &Record, o: Outcome) {
    assert_eq!(n.owner, r.owner, "ownership changed by {e:?}");
    assert_eq!(n.partition, r.partition);
    for k in 0..RESOURCES {
        assert!(
            rank(n.health[k]) >= rank(r.health[k]),
            "health improved by {e:?}"
        );
    }
    if matches!(n.state, State::Starting | State::Running) {
        assert!(
            n.health.iter().all(|h| *h == Health::Established),
            "running with an unestablished resource"
        );
    }
    assert_eq!(n.step.is_some(), n.state == State::Starting, "{n:?}");
    assert!(n.epoch >= r.epoch);
    if let Outcome::Refused(_) = o {
        assert_eq!(n, r, "a refusal changed the record");
    }
    if n.epoch > r.epoch {
        assert_eq!(n.epoch, r.epoch + 1);
        assert_eq!(n.state, State::Starting);
        assert!(matches!(e, Event::Request(..)) && o == Outcome::Accepted);
    }
    if r.state == State::Contained {
        assert_eq!((n, o), (r, Outcome::Refused(RecordRefusal::Contained)));
    }
    if n.state != State::Contained {
        assert_eq!(
            n.structures_free + n.held(),
            n.structures_total,
            "structures not conserved: {e:?} {n:?}"
        );
    }
    if let Outcome::Failed(c) = o {
        assert_ne!(n.state, State::Running);
        assert_eq!(c == Class::PartitionLocal, n.state != State::Contained);
    }
    if n.state == State::Running && r.state != State::Running {
        assert!(n.scrubbed, "entered without scrubbing");
    }
}

#[test]
fn the_model_agrees_with_the_reference_and_keeps_every_invariant() {
    let mut rng = Rng(23);
    let mut outcomes = std::collections::BTreeMap::new();
    for _ in 0..20_000 {
        let mut r = random_record(&mut rng);
        for _ in 0..12 {
            let e = random_event(&mut rng);
            let (n, o) = execution::step(&r, e);
            assert_eq!((n, o), reference::step(&r, e), "{r:?} {e:?}");
            check(&r, e, &n, o);
            *outcomes.entry(format!("{o:?}")).or_insert(0) += 1;
            r = n;
        }
    }
    // Every kind of outcome was reached, so the comparison means something.
    for want in [
        "Accepted",
        "Failed(PartitionLocal)",
        "Failed(UnknownContainment)",
        "Failed(MonitorIntegrity)",
        "Refused(Contained)",
        "Refused(Busy)",
        "Refused(State)",
        "Refused(Decided(Authority))",
        "Refused(Decided(Quarantined))",
        "Refused(Decided(NotEstablished))",
        "Refused(Phase(B))",
        "Refused(Phase(C))",
        "Refused(Phase(D))",
        "Refused(Image)",
        "Refused(Cores)",
        "Refused(Epochs)",
        "Refused(Structures)",
        "Refused(NoOperation)",
    ] {
        assert!(
            outcomes.contains_key(want),
            "never reached: {want}; got {outcomes:?}"
        );
    }
}

#[test]
fn an_interrupted_start_never_leaves_the_partition_running() {
    for after in 0..3 {
        for known in [true, false] {
            let mut r = Record::new(1, 2, 2);
            r = execution::step(&r, Event::Request(Trigger::Boot, Authority::Plan)).0;
            for _ in 0..after {
                r = execution::step(&r, Event::StepDone).0;
            }
            let (n, o) = execution::step(&r, Event::Interrupted { known });
            assert_ne!(n.state, State::Running);
            assert_eq!(n.step, None);
            if known {
                assert_eq!(
                    (n.state, o),
                    (State::Stopped, Outcome::Failed(Class::PartitionLocal))
                );
                assert_eq!(n.structures_free, 2);
            } else {
                assert_eq!(
                    (n.state, o),
                    (State::Contained, Outcome::Failed(Class::UnknownContainment))
                );
                assert!(n.health.iter().all(|h| *h == Health::PendingRevalidation));
                // A contained partition takes nothing more, restart included.
                let (m, o) = execution::step(
                    &n,
                    Event::Request(Trigger::OperatorRestart, Authority::Restart),
                );
                assert_eq!((m, o), (n, Outcome::Refused(RecordRefusal::Contained)));
            }
        }
    }
}

#[test]
fn exhaustion_is_refused_before_anything_changes() {
    let mut r = Record::new(1, 2, 2);
    r.epoch = u64::MAX;
    assert_eq!(
        execution::step(&r, Event::Request(Trigger::Boot, Authority::Plan)),
        (r, Outcome::Refused(RecordRefusal::Epochs))
    );
    let mut r = Record::new(1, 2, 1);
    r.structures_free = 1;
    assert_eq!(
        execution::step(&r, Event::Request(Trigger::Boot, Authority::Plan)),
        (r, Outcome::Refused(RecordRefusal::Structures))
    );
    // A running guest's restart reuses what it holds.
    let mut r = Record::new(1, 2, 2);
    for e in [
        Event::Request(Trigger::Boot, Authority::Plan),
        Event::StepDone,
        Event::StepDone,
        Event::StepDone,
    ] {
        r = execution::step(&r, e).0;
    }
    assert_eq!((r.state, r.structures_free), (State::Running, 0));
    let (n, o) = execution::step(
        &r,
        Event::Request(Trigger::GuestReboot, Authority::GuestSelf),
    );
    assert_eq!(
        (o, n.state, n.epoch, n.step, n.structures_free),
        (Outcome::Accepted, State::Starting, 2, Some(Step::Scrub), 0)
    );
}

#[test]
fn stale_repeated_and_future_observations_are_never_evidence() {
    let mut o = Observer::default();
    assert_eq!(o.observe(3, 3, 1), Seen::Accepted);
    assert_eq!(o.observe(3, 3, 1), Seen::Repeated);
    assert_eq!(o.observe(3, 3, 0), Seen::Repeated);
    assert_eq!(o.observe(3, 2, 99), Seen::Stale);
    assert_eq!(o.observe(3, 4, 0), Seen::Future);
    assert_eq!(o.observe(3, 3, 2), Seen::Accepted);
    // A new epoch starts the sequence again; the old epoch is stale.
    assert_eq!(o.observe(4, 4, 0), Seen::Accepted);
    assert_eq!(o.observe(4, 3, 5), Seen::Stale);
    let mut rng = Rng(5);
    let mut o = Observer::default();
    let mut current = 0u64;
    let mut last: Option<(u64, u64)> = None;
    for _ in 0..50_000 {
        if rng.chance(5) {
            current += 1;
        }
        let epoch = current.saturating_sub(1) + rng.below(3);
        let seq = rng.below(40);
        let before = o;
        match o.observe(current, epoch, seq) {
            Seen::Accepted => {
                assert_eq!(epoch, current);
                if let Some((e, s)) = last {
                    assert!(e < epoch || s < seq);
                }
                last = Some((epoch, seq));
            }
            _ => assert_eq!(o, before, "a refused observation changed the observer"),
        }
    }
}

// ---------------------------------------------------------------- scenarios

fn parse_event(words: &[&str]) -> Event {
    let trigger = |w: &str| match w {
        "boot" => Trigger::Boot,
        "restart" => Trigger::OperatorRestart,
        "reboot" => Trigger::GuestReboot,
        "crash" => Trigger::GuestCrash,
        "reassign" => Trigger::Reassignment,
        "reclaim" => Trigger::Reclamation,
        other => panic!("trigger {other}"),
    };
    let authority = |w: &str| match w {
        "plan" => Authority::Plan,
        "restart" => Authority::Restart,
        "self" => Authority::GuestSelf,
        "recovery" => Authority::Recovery,
        "reconfiguration" => Authority::Reconfiguration,
        "reclamation" => Authority::Reclamation,
        other => panic!("authority {other}"),
    };
    let cause = |w: &str| match w {
        "triple-fault" => Cause::TripleFault,
        "outside" => Cause::OutsideLayout,
        "forbidden" => Cause::Forbidden,
        "guest-state" => Cause::GuestStateEntry,
        "monitor-state" => Cause::MonitorStateEntry,
        "unclassified" => Cause::Unclassified,
        other => panic!("cause {other}"),
    };
    match words {
        ["request", t, a] => Event::Request(trigger(t), authority(a)),
        ["step"] => Event::StepDone,
        ["interrupt", k] => Event::Interrupted {
            known: *k == "known",
        },
        ["exit", c, k] => Event::Exit {
            cause: cause(c),
            containment: *k == "contained",
        },
        ["shutdown"] => Event::GuestShutdown,
        other => panic!("event {other:?}"),
    }
}

fn health(w: &str) -> Health {
    match w {
        "E" => Health::Established,
        "P" => Health::PendingRevalidation,
        "Q" => Health::Quarantined,
        other => panic!("health {other}"),
    }
}

/// Replays every scenario in tests/scenarios: deterministic, line by line,
/// against both the model and the reference.
#[test]
fn scenarios_replay() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/scenarios");
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(files.len() >= 8, "scenarios missing");
    let mut lines_checked = 0;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let mut r = Record::new(1, 1, 1);
        for (no, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let at = format!("{}:{}", f.display(), no + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            if words[0] == "record" {
                r = Record::new(1, 1, 1);
                for kv in &words[1..] {
                    let (k, v) = kv.split_once('=').unwrap();
                    match k {
                        "processors" => r.processors = v.parse().unwrap(),
                        "structures" => {
                            r.structures_total = v.parse().unwrap();
                            r.structures_free = r.structures_total;
                        }
                        "epoch" => r.epoch = v.parse().unwrap(),
                        "image" => r.image_compatible = v == "yes",
                        "cores" => r.cores_confirmed = v == "yes",
                        "health" => {
                            let h: Vec<Health> = v.split(',').map(health).collect();
                            r.health = h.try_into().unwrap();
                        }
                        other => panic!("{at}: {other}"),
                    }
                }
                continue;
            }
            let arrow = words
                .iter()
                .position(|w| *w == "=>")
                .unwrap_or_else(|| panic!("{at}: no =>"));
            let e = parse_event(&words[..arrow]);
            let (n, o) = execution::step(&r, e);
            assert_eq!((n, o), reference::step(&r, e), "{at}");
            check(&r, e, &n, o);
            for want in &words[arrow + 1..] {
                let ok = match want.split_once('=') {
                    None => {
                        format!("{o:?}")
                            .to_lowercase()
                            .replace(['(', ')'], " ")
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(":")
                            == *want
                    }
                    Some(("state", s)) => format!("{:?}", n.state).to_lowercase() == s,
                    Some(("epoch", v)) => n.epoch.to_string() == v,
                    Some(("free", v)) => n.structures_free.to_string() == v,
                    Some(("health", v)) => {
                        n.health
                            .iter()
                            .map(|h| format!("{h:?}").chars().next().unwrap().to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                            == v
                    }
                    Some((k, _)) => panic!("{at}: {k}"),
                };
                assert!(ok, "{at}: expected {want}, got {o:?} {n:?}");
                lines_checked += 1;
            }
            r = n;
        }
    }
    assert!(lines_checked > 40, "{lines_checked}");
}

#[test]
fn image_boundaries_are_inclusive() {
    // The oldest supported protocol, as many processors as cores, the longest
    // command line, an object ending exactly at its range's end and exactly
    // the memory needed are all accepted.
    let i = Image {
        protocol: 0x020c,
        processors: 2,
        cmdline_bytes: 2048,
        ..image()
    };
    assert!(place(&i, &ONE, 2).is_ok());
    let exact = Image {
        relocatable: false,
        preferred: 244 << 20,
        initrd_bytes: 0,
        kernel_bytes: 12 << 20,
        ..image()
    };
    assert_eq!(place(&exact, &ONE, 1).map(|p| p.kernel), Ok(244 << 20));
    let need = PAGE + 64 + (12 << 20) + (8 << 20);
    let tight = [Range {
        guest: 0,
        bytes: 64 << 20,
    }];
    let all = Image {
        min_memory: (64 << 20) - need,
        ..image()
    };
    assert!(place(&all, &tight, 1).is_ok());
    let more = Image {
        min_memory: (64 << 20) - need + 1,
        ..image()
    };
    assert_eq!(place(&more, &tight, 1), Err(ImageRefusal::Memory));
    let limit = Image {
        initrd_max: (14 << 20) + (8 << 20),
        ..image()
    };
    assert_eq!(
        place(&limit, &ONE, 1).and_then(|p| p.initial_ram_disk.ok_or(ImageRefusal::Memory)),
        Ok(14 << 20)
    );
    assert!(Range {
        guest: 0,
        bytes: 10
    }
    .contains(10, 0));
    assert!(Range {
        guest: 0,
        bytes: 10
    }
    .contains(4, 6));
    assert!(!Range {
        guest: 0,
        bytes: 10
    }
    .contains(5, 6));
}

#[test]
fn every_refusal_of_the_record_is_reached_and_changes_nothing() {
    let defined = Record::new(1, 1, 1);
    let mut starting = defined;
    starting = execution::step(&starting, Event::Request(Trigger::Boot, Authority::Plan)).0;
    let mut contained = defined;
    contained = execution::step(
        &contained,
        Event::Exit {
            cause: Cause::Unclassified,
            containment: false,
        },
    )
    .0;
    let mut quarantined = defined;
    quarantined.health[1] = Health::Quarantined;
    let mut pending = defined;
    pending.health[2] = Health::PendingRevalidation;
    let mut failed_pending = pending;
    failed_pending.state = State::Failed;
    let no_image = Record {
        image_compatible: false,
        ..defined
    };
    let no_cores = Record {
        cores_confirmed: false,
        ..defined
    };
    let no_epochs = Record {
        epoch: u64::MAX,
        ..defined
    };
    let no_structures = Record {
        structures_free: 0,
        structures_total: 0,
        ..defined
    };
    let boot = Event::Request(Trigger::Boot, Authority::Plan);
    for (r, e, want) in [
        (contained, boot, RecordRefusal::Contained),
        (starting, boot, RecordRefusal::Busy),
        (
            defined,
            Event::Request(Trigger::GuestReboot, Authority::GuestSelf),
            RecordRefusal::State,
        ),
        (
            defined,
            Event::Request(Trigger::Boot, Authority::Restart),
            RecordRefusal::Decided(Decided::Authority),
        ),
        (
            quarantined,
            boot,
            RecordRefusal::Decided(Decided::Quarantined),
        ),
        (
            pending,
            boot,
            RecordRefusal::Decided(Decided::NotEstablished),
        ),
        (
            failed_pending,
            Event::Request(Trigger::GuestCrash, Authority::Recovery),
            RecordRefusal::Phase(Mechanism::B),
        ),
        (
            defined,
            Event::Request(Trigger::Reassignment, Authority::Reconfiguration),
            RecordRefusal::Phase(Mechanism::C),
        ),
        (
            defined,
            Event::Request(Trigger::Reclamation, Authority::Reclamation),
            RecordRefusal::Phase(Mechanism::D),
        ),
        (no_image, boot, RecordRefusal::Image),
        (no_cores, boot, RecordRefusal::Cores),
        (no_epochs, boot, RecordRefusal::Epochs),
        (no_structures, boot, RecordRefusal::Structures),
        (defined, Event::StepDone, RecordRefusal::NoOperation),
        (defined, Event::GuestShutdown, RecordRefusal::State),
    ] {
        assert_eq!(
            execution::step(&r, e),
            (r, Outcome::Refused(want)),
            "{r:?} {e:?}"
        );
        assert_eq!(reference::step(&r, e), (r, Outcome::Refused(want)));
    }
    // Every class of failure, and every judgement of an observation.
    for (cause, containment, class) in [
        (Cause::TripleFault, true, Class::PartitionLocal),
        (Cause::TripleFault, false, Class::UnknownContainment),
        (Cause::MonitorStateEntry, true, Class::MonitorIntegrity),
    ] {
        assert_eq!(established(cause, containment), class);
    }
    let mut o = Observer::default();
    for (current, epoch, seq, want) in [
        (1, 1, 1, Seen::Accepted),
        (1, 1, 1, Seen::Repeated),
        (1, 0, 9, Seen::Stale),
        (1, 2, 0, Seen::Future),
    ] {
        assert_eq!(o.observe(current, epoch, seq), want);
    }
}
