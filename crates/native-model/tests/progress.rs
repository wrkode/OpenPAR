// SPDX-License-Identifier: Apache-2.0
//! The asynchronous model against its invariants, its reference, an
//! adversarial environment, renamings, and the alternative designs it rejects.
mod common;
use common::Rng;
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{Cause, GuestRequest, Outcome};
use openpar_native_model::lifecycle::{Kind, Phase, Step, CORES, MEMORY};
use openpar_native_model::progress::*;
use openpar_native_model::progress_reference::{self as reference, State};
use openpar_native_model::scope::{Containment, Parts};
use std::collections::{BTreeMap, BTreeSet};

const PLAN: PlanId = PlanId(3);
const BOOT: BootId = BootId(5);
const N: usize = 8;
type M = Machine<N>;

fn apply(m: &mut M, i: Input) -> (Response, Vec<Event>, usize) {
    let mut ev = vec![];
    let (r, w) = m.apply(i, &mut |e| ev.push(e));
    (r, ev, w)
}

/// Reports the environment has sent, so that it can send them again, late or
/// out of order.
#[derive(Default)]
struct Environment {
    sent: Vec<(Part, u32, u8)>,
}

/// An input chosen by an environment that may lose, delay, repeat and reorder
/// reports, and that schedules partitions unevenly.
fn input(rng: &mut Rng, m: &M, env: &mut Environment) -> Input {
    let n = m.parts().len() as u64;
    let beyond = u64::from(rng.chance(3));
    let part = Part(rng.below(n + beyond) as u8);
    let record = m.part(part).copied().unwrap_or_default();
    let order = |rng: &mut Rng, last: u64, kind: OrderKind| Order {
        kind,
        plan: if rng.chance(3) { PlanId(9) } else { PLAN },
        boot: if rng.chance(3) { BootId(9) } else { BOOT },
        sequencer: if rng.chance(4) {
            Sequencer(2)
        } else {
            Sequencer(1)
        },
        nonce: last + rng.below(3),
        until: (m.now() + rng.below(3)).saturating_sub(2 * u64::from(rng.chance(5))),
    };
    match rng.below(100) {
        0..=17 => Input::Clock,
        18..=29 => Input::Run(part),
        30..=33 => Input::Write {
            part,
            value: rng.next(),
        },
        34..=48 => {
            if let (Some(last), true) = (record.last, rng.chance(8)) {
                return Input::Request(Request {
                    authorization: last,
                    source: Source::Console,
                });
            }
            let nonce = record.last.map_or(1, |l| l.nonce + rng.below(3));
            Input::Request(Request {
                authorization: Authorization {
                    sequencer: Sequencer(1),
                    operation: Operation::ALL[rng.below(4) as usize],
                    part,
                    plan: PLAN,
                    boot: if rng.chance(3) { BootId(6) } else { BOOT },
                    version: if rng.chance(90) {
                        record.version
                    } else {
                        record.version.wrapping_add(1)
                    },
                    nonce,
                    until: m.now() + rng.below(3),
                },
                source: Source::Console,
            })
        }
        49..=70 => {
            // A report: the awaited one, usually; else stale, repeated or early.
            if let (Some(op), true) = (record.op, rng.chance(70)) {
                let step = match rng.below(10) {
                    0 => op.step + 1,
                    1 => op.step.saturating_sub(1),
                    _ => op.step,
                };
                env.sent.push((part, op.id, step));
                Input::Done {
                    part,
                    id: op.id,
                    step,
                    ok: rng.chance(93),
                }
            } else if let Some(&(p, id, step)) =
                env.sent.get(rng.below(env.sent.len() as u64 + 1) as usize)
            {
                Input::Done {
                    part: p,
                    id,
                    step,
                    ok: true,
                }
            } else {
                Input::Clock
            }
        }
        71..=76 => Input::Exit {
            part,
            outcome: match rng.below(12) {
                0..=2 => Outcome::Resume,
                3 => Outcome::Request(GuestRequest::Reboot),
                4 => Outcome::Request(GuestRequest::Shutdown),
                5..=6 => Outcome::Fail(Cause::TripleFault),
                7 => Outcome::Platform(Cause::EntryUnknown { reason: 40 }),
                _ => Outcome::Fail(Cause::EntryFailed { reason: 33 }),
            },
        },
        77..=82 => Input::Fault {
            containment: match rng.below(20) {
                0 => Containment::MonitorIntegrity,
                1 => Containment::Platform,
                2 => Containment::Unknown,
                _ => {
                    let bits = if rng.chance(5) { n + 1 } else { n };
                    Containment::Partitions(Parts(rng.below(1 << bits) as u16))
                }
            },
            uncertain: rng.below(8) as u8,
        },
        83..=85 => Input::Live {
            part,
            matches: rng.chance(80),
        },
        86..=88 => {
            let kind = match rng.below(4) {
                0 => OrderKind::ContainPartition { part },
                1 => OrderKind::ContainPlatform,
                _ => OrderKind::ContainInstance {
                    part,
                    epoch: record.epoch.saturating_sub(rng.below(2) as u32),
                },
            };
            let last = record.contain_last.unwrap_or(0).max(m_contain(m));
            Input::Order(order(rng, last, kind))
        }
        89..=90 => {
            let kind = OrderKind::RecoverPlatform {
                failure_epoch: m.failure_epoch().saturating_sub(rng.below(2) as u32),
                evidence: if rng.chance(80) {
                    m.evidence().unwrap_or(1)
                } else {
                    rng.below(3)
                },
            };
            Input::Order(order(rng, m_platform(m), kind))
        }
        91 => Input::Order(order(rng, record.floor, OrderKind::Revoke { part })),
        92..=94 => Input::PlatformObserved {
            evidence: rng.below(3),
            holds: rng.chance(70),
        },
        95 if rng.chance(10) => Input::ClockFault,
        _ => Input::Endpoint(rng.chance(75)),
    }
}

// The orders' numbers are not readable from outside; guessing near the
// sequence position is enough for the generator.
fn m_contain(m: &M) -> u64 {
    m.now() / 4
}
fn m_platform(m: &M) -> u64 {
    m.now() / 3
}

fn bound(kind: Kind) -> u64 {
    (kind.steps().len() as u64 - 1) * (STEP_BUDGET + 1)
}

fn sequence(seed: u64, length: usize, seen: &mut BTreeSet<String>) {
    let mut rng = Rng(seed);
    let n = 1 + rng.below(5) as usize;
    let emergency = seed % 2 == 1;
    let mut m = M::new(n, PLAN, BOOT)
        .unwrap()
        .with_emergency_policy(emergency);
    let mut r = State::new(n, PLAN, BOOT);
    r.emergency = emergency;
    let mut env = Environment::default();
    let mut pending_since: BTreeMap<(u8, u32), (Kind, u64)> = BTreeMap::new();
    let mut clocks = 0u64;
    for step in 0..length {
        let i = input(&mut rng, &m, &mut env);
        let at = format!("seed {seed:#x}, input {step}: {i:?}");
        let before = m.clone();
        let (resp, ev, work) = apply(&mut m, i);
        let (next, want, want_ev) = reference::next(&r, &i);
        r = next;
        assert_eq!((resp, &ev), (want, &want_ev), "reference, {at}");
        for k in 0..n {
            assert_eq!(m.parts()[k], r.record(k), "record {k}, {at}");
        }
        assert_eq!(
            (
                m.now(),
                m.platform(),
                m.endpoint(),
                m.evidence(),
                m.fresh(),
                m.failure_epoch()
            ),
            (
                r.now,
                r.platform,
                r.endpoint,
                r.evidence,
                r.fresh,
                r.failure_epoch
            ),
            "{at}"
        );
        for e in &ev {
            seen.insert(
                format!("{e:?}")
                    .split([' ', '{', '('])
                    .next()
                    .unwrap()
                    .to_string(),
            );
        }
        seen.insert(format!("{resp:?}"));
        // S1, S11.
        assert!(well_formed(&m), "S1, {at}");
        assert!(work <= work_bound(n), "S11, {at}");
        // S2: an input about one partition leaves the others alone.
        if let Some(p) = concerns(&i) {
            for k in (0..n).filter(|&k| k != usize::from(p.0)) {
                assert_eq!(before.parts()[k], m.parts()[k], "S2, {at}");
            }
        }
        // S4, S5: a refusal, a repetition, or a report that is not the awaited
        // one changes nothing at all.
        if matches!(
            resp,
            Response::Refused(_) | Response::Repeated | Response::Ignored
        ) {
            assert_eq!(m, before, "S4/S5, {at}");
        }
        // V3: running is exactly what makes a scheduled unit count.
        if let Input::Run(p) = i {
            if let Some(b) = before.part(p) {
                assert_eq!(
                    m.part(p).unwrap().progress,
                    b.progress + u64::from(b.running),
                    "V3, {at}"
                );
            }
        }
        // S6: a failure that is not attributable reaches every partition.
        if let Input::Fault { containment, .. } = i {
            let local =
                matches!(containment, Containment::Partitions(Parts(b)) if b != 0 && b >> n == 0);
            if !local {
                assert!(!m.platform(), "S6, {at}");
                assert!(
                    m.parts().iter().all(|p| !p.running && p.op.is_none()),
                    "S6, {at}"
                );
            }
        }
        // S20: without freshness, broad containment only under the emergency
        // policy (docs/specifications/authorities.md, section 7, C7).
        if let Input::Order(Order {
            kind: OrderKind::ContainPartition { .. } | OrderKind::ContainPlatform,
            ..
        }) = i
        {
            if !before.fresh() && resp == Response::Accepted {
                assert!(m.emergency_policy(), "S20, {at}");
            }
        }
        // S7: containment and platform recovery start nothing.
        if let Input::Order(_) = i {
            for k in 0..n {
                let (b, a) = (before.parts()[k], m.parts()[k]);
                assert!(!a.running || b.running, "S7, {at}");
                assert!(a.epoch == b.epoch, "S7, {at}");
            }
        }
        if let Input::Order(Order {
            kind: OrderKind::RecoverPlatform { .. },
            ..
        }) = i
        {
            assert_eq!(m.parts(), before.parts(), "S7, {at}");
        }
        // S8: quarantine is final.
        for k in 0..n {
            assert!(
                before.parts()[k].phase != Phase::Quarantined
                    || m.parts()[k].phase == Phase::Quarantined,
                "S8, {at}"
            );
        }
        // V1: no operation instance is pending longer than its steps' budgets.
        if let Input::Clock = i {
            clocks += 1;
        }
        for (k, p) in m.parts().iter().enumerate() {
            if let Some(op) = p.op {
                let (kind, since) = *pending_since
                    .entry((k as u8, op.id))
                    .or_insert((op.kind, clocks));
                assert!(clocks - since <= bound(kind), "V1, {at}");
            }
        }
        // S3: a clock tick acts on each partition from its own record.
        if let Input::Clock = i {
            for q in 0..n {
                let mut twin = before.clone();
                for k in (0..n).filter(|&k| k != q) {
                    let mut other = before.parts()[k];
                    other.progress = rng.next();
                    other.memory = rng.next();
                    twin.replace_for_tests(Part(k as u8), other);
                }
                apply(&mut twin, Input::Clock);
                assert_eq!(twin.parts()[q], m.parts()[q], "S3, {at}");
            }
        }
    }
}

#[test]
fn adversarial_environments_keep_every_invariant_and_match_the_reference() {
    let mut seen = BTreeSet::new();
    for seed in 0..400u64 {
        sequence(0x4e31_0000 + seed, 400, &mut seen);
    }
    // Coverage: every kind of report, every refusal that matters here.
    for want in [
        "Completed",
        "StepFailed",
        "TimedOut",
        "Interrupted",
        "Failed",
        "Quarantined",
        "Defect",
        "Stale",
        "Duplicate",
        "Early",
        "Contained",
        "Escalated",
        "PlatformRecovered",
        "Accepted",
        "Repeated",
        "Ignored",
        "Refused(Revalidation)",
        "Refused(Busy)",
        "Refused(Stale)",
        "Refused(Replayed)",
        "Refused(WrongBinding)",
        "Refused(NoEndpoint)",
        "Refused(Expired)",
        "Revoked",
        "ClockLost",
        "Refused(WrongSequencer)",
        "Refused(NoFreshness)",
        "Refused(WrongInstance)",
        "Refused(WrongEvidence)",
        "Refused(Revoked)",
    ] {
        assert!(seen.contains(want), "{want} never seen: {seen:?}");
    }
}

/// An environment that answers every command, correctly, within the budget.
fn fair_answer(m: &mut M, part: Part, delay: u64) -> usize {
    let mut reports = 0;
    while let Some(op) = m.part(part).and_then(|p| p.op) {
        for _ in 0..delay.min(STEP_BUDGET) {
            apply(m, Input::Clock);
        }
        let (r, _, _) = apply(
            m,
            Input::Done {
                part,
                id: op.id,
                step: op.step,
                ok: true,
            },
        );
        assert_eq!(r, Response::Done);
        reports += 1;
    }
    reports
}

fn ask(m: &mut M, part: Part, operation: Operation, nonce: u64) -> Response {
    let version = m.part(part).unwrap().version;
    let a = Authorization {
        sequencer: Sequencer(1),
        operation,
        part,
        plan: PLAN,
        boot: BOOT,
        version,
        nonce,
        until: m.now() + 100,
    };
    apply(
        m,
        Input::Request(Request {
            authorization: a,
            source: Source::Console,
        }),
    )
    .0
}

#[test]
fn a_fair_environment_completes_every_operation() {
    // V2, which depends on fairness: answered within the budget, every
    // operation completes, after exactly one report per step after the first.
    let mut rng = Rng(0x4e31_1000);
    for _ in 0..200 {
        let mut m = M::new(3, PLAN, BOOT).unwrap();
        let mut nonce = 0;
        for k in 0..3u8 {
            nonce += 1;
            assert_eq!(
                ask(&mut m, Part(k), Operation::Start, nonce),
                Response::Accepted
            );
            assert_eq!(fair_answer(&mut m, Part(k), rng.below(5)), 2);
        }
        for _ in 0..20 {
            let k = Part(rng.below(3) as u8);
            nonce += 1;
            let op = match m.part(k).unwrap().phase {
                Phase::Running => [Operation::Restart, Operation::Stop][rng.below(2) as usize],
                Phase::Stopped => Operation::Start,
                _ => Operation::Recover,
            };
            assert_eq!(ask(&mut m, k, op, nonce), Response::Accepted);
            let reports = fair_answer(&mut m, k, rng.below(5));
            assert_eq!(reports, Kind::of(op).steps().len() - 1);
            assert_eq!(m.part(k).unwrap().phase, Kind::of(op).to());
        }
    }
}

#[test]
fn silence_fails_the_operation_and_nothing_else() {
    // Operations that never complete, and unresponsive processors.
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    for k in 0..2 {
        ask(&mut m, Part(k), Operation::Start, 1);
        fair_answer(&mut m, Part(k), 0);
    }
    let peer = m.parts()[1];
    assert_eq!(
        ask(&mut m, Part(0), Operation::Restart, 2),
        Response::Accepted
    );
    for _ in 0..STEP_BUDGET {
        apply(&mut m, Input::Clock);
        assert!(m.parts()[0].op.is_some());
    }
    let (_, ev, _) = apply(&mut m, Input::Clock);
    assert!(ev.contains(&Event::TimedOut {
        part: Part(0),
        kind: Kind::Restart,
        step: Step::Quiesce
    }));
    let a = m.parts()[0];
    assert_eq!(
        (a.phase, a.running, a.uncertain),
        (Phase::Failed, false, CORES | MEMORY)
    );
    assert_eq!(m.parts()[1], peer, "the peer's record is untouched");
    // The late report, when it comes, changes nothing.
    let before = m.clone();
    let (r, ev, _) = apply(
        &mut m,
        Input::Done {
            part: Part(0),
            id: 1,
            step: 1,
            ok: true,
        },
    );
    assert_eq!(
        (r, ev),
        (Response::Ignored, vec![Event::Stale { part: Part(0) }])
    );
    assert_eq!(m, before);
    // Recovery waits for the processors again; still silent: quarantined.
    assert_eq!(
        ask(&mut m, Part(0), Operation::Recover, 3),
        Response::Accepted
    );
    for _ in 0..=STEP_BUDGET {
        apply(&mut m, Input::Clock);
    }
    assert_eq!(m.parts()[0].phase, Phase::Quarantined);
    assert_eq!(m.parts()[1], peer);
}

#[test]
fn peer_progress_is_what_the_environment_schedules() {
    // V3 and the fairness assumption F1. B's progress is the number of times
    // the environment ran it while it ran; operations on A change neither that
    // nor whether B may run. An environment that never runs B leaves B
    // without progress, and the model does not hide it.
    for schedule_b in [true, false] {
        let mut m = M::new(2, PLAN, BOOT).unwrap();
        for k in 0..2 {
            ask(&mut m, Part(k), Operation::Start, 1);
            fair_answer(&mut m, Part(k), 0);
        }
        let mut runs_b = 0;
        let mut nonce = 1;
        let mut rng = Rng(0x4e31_2000);
        for _ in 0..300 {
            nonce += 1;
            let a = Part(0);
            let op = match m.part(a).unwrap().phase {
                Phase::Running => Operation::Restart,
                Phase::Stopped => Operation::Start,
                _ => Operation::Recover,
            };
            assert_eq!(ask(&mut m, a, op, nonce), Response::Accepted);
            while let Some(p) = m.part(a).unwrap().op {
                if schedule_b {
                    apply(&mut m, Input::Run(Part(1)));
                    runs_b += 1;
                }
                if rng.chance(30) {
                    apply(&mut m, Input::Clock);
                }
                apply(
                    &mut m,
                    Input::Done {
                        part: a,
                        id: p.id,
                        step: p.step,
                        ok: true,
                    },
                );
            }
            assert!(m.part(Part(1)).unwrap().running, "B may run throughout");
        }
        assert_eq!(m.part(Part(1)).unwrap().progress, runs_b);
        assert_eq!(m.part(Part(1)).unwrap().epoch, 1);
        if !schedule_b {
            assert_eq!(runs_b, 0, "no progress without the environment");
        }
    }
}

#[test]
fn independent_failures_commute() {
    // Simultaneous failures in disjoint scopes: either order, the same state.
    let mut rng = Rng(0x4e31_3000);
    for _ in 0..500 {
        let mut m = M::new(4, PLAN, BOOT).unwrap();
        for _ in 0..60 {
            let i = input(&mut rng, &m, &mut Environment::default());
            apply(&mut m, i);
        }
        let x = rng.below(15) as u16 + 1;
        let y = (rng.below(16) as u16) & !x & 15;
        if y == 0 {
            continue;
        }
        let (fx, fy) = (
            Input::Fault {
                containment: Containment::Partitions(Parts(x)),
                uncertain: rng.below(8) as u8,
            },
            Input::Fault {
                containment: Containment::Partitions(Parts(y)),
                uncertain: rng.below(8) as u8,
            },
        );
        let (mut a, mut b) = (m.clone(), m.clone());
        apply(&mut a, fx);
        apply(&mut a, fy);
        apply(&mut b, fy);
        apply(&mut b, fx);
        assert_eq!(a, b);
    }
}

#[test]
fn unknown_containment_is_never_local() {
    for class in [
        Containment::Unknown,
        Containment::MonitorIntegrity,
        Containment::Platform,
    ] {
        let mut m = M::new(3, PLAN, BOOT).unwrap();
        for k in 0..3 {
            ask(&mut m, Part(k), Operation::Start, 1);
            fair_answer(&mut m, Part(k), 0);
        }
        let (_, ev, _) = apply(
            &mut m,
            Input::Fault {
                containment: class,
                uncertain: 0,
            },
        );
        assert_eq!(ev[0], Event::Escalated { class });
        assert!(!m.platform());
        assert!(m.parts().iter().all(|p| p.phase == Phase::Failed));
    }
    // A guest's refused entry: attributable for its own state, otherwise not.
    for (cause, local) in [
        (Outcome::Fail(Cause::EntryFailed { reason: 33 }), true),
        (
            Outcome::Platform(Cause::MonitorIntegrity { reason: 34 }),
            false,
        ),
        (Outcome::Platform(Cause::EntryUnknown { reason: 40 }), false),
    ] {
        let mut m = M::new(2, PLAN, BOOT).unwrap();
        for k in 0..2 {
            ask(&mut m, Part(k), Operation::Start, 1);
            fair_answer(&mut m, Part(k), 0);
        }
        apply(
            &mut m,
            Input::Exit {
                part: Part(0),
                outcome: cause,
            },
        );
        assert_eq!(m.platform(), local);
        assert_eq!(m.parts()[1].running, local);
    }
}

/// docs/specifications/authorities.md, section 7, C7: without freshness, containment of one instance
/// and the monitor's own containment still act; containment of a whole
/// partition or of the platform is refused unless an emergency authorization
/// policy is configured; with it, both are accepted, and nothing else that
/// needs freshness is.
#[test]
fn broad_containment_without_freshness_needs_the_emergency_policy() {
    for emergency in [false, true] {
        let mut m = M::new(3, PLAN, BOOT)
            .unwrap()
            .with_emergency_policy(emergency);
        for k in 0..3 {
            ask(&mut m, Part(k), Operation::Start, 1);
            fair_answer(&mut m, Part(k), 0);
        }
        let order = |nonce, kind| {
            Input::Order(Order {
                kind,
                plan: PLAN,
                boot: BOOT,
                sequencer: Sequencer(1),
                nonce,
                until: 100,
            })
        };
        // With freshness, the policy changes nothing.
        let fresh = M::new(1, PLAN, BOOT).unwrap();
        assert!(fresh.fresh() && !fresh.emergency_policy());
        apply(&mut m, Input::ClockFault);
        assert!(!m.fresh());
        let before = m.clone();
        let broad = [
            OrderKind::ContainPartition { part: Part(1) },
            OrderKind::ContainPlatform,
        ];
        if !emergency {
            for kind in broad {
                assert_eq!(
                    apply(&mut m, order(5, kind)).0,
                    Response::Refused(Refusal::NoFreshness),
                    "{kind:?}"
                );
            }
            assert_eq!(m, before, "a refusal changes nothing");
            // Instance containment still acts, on the instance named.
            let epoch = m.parts()[0].epoch;
            let instance = OrderKind::ContainInstance {
                part: Part(0),
                epoch,
            };
            assert_eq!(apply(&mut m, order(6, instance)).0, Response::Accepted);
            assert_eq!(m.parts()[0].phase, Phase::Failed);
            assert_eq!(m.parts()[1].phase, Phase::Running);
            // The monitor's own containment needs no order and no freshness.
            apply(
                &mut m,
                Input::Fault {
                    containment: Containment::Unknown,
                    uncertain: 0,
                },
            );
            assert!(!m.platform());
            assert!(m.parts().iter().all(|p| !p.running));
        } else {
            assert_eq!(apply(&mut m, order(5, broad[0])).0, Response::Accepted);
            assert_eq!(
                (m.parts()[0].phase, m.parts()[1].phase),
                (Phase::Running, Phase::Failed)
            );
            assert_eq!(apply(&mut m, order(6, broad[1])).0, Response::Accepted);
            assert!(m.parts().iter().all(|p| !p.running));
            // The policy covers broad containment only.
            let failure_epoch = m.failure_epoch();
            let recover = OrderKind::RecoverPlatform {
                failure_epoch,
                evidence: 0,
            };
            assert_eq!(
                apply(&mut m, order(7, recover)).0,
                Response::Refused(Refusal::NoFreshness)
            );
        }
    }
}

#[test]
fn containment_stops_and_platform_recovery_restores_only_the_guarantees() {
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    for k in 0..2 {
        ask(&mut m, Part(k), Operation::Start, 1);
        fair_answer(&mut m, Part(k), 0);
    }
    let order = |nonce, kind| Order {
        kind,
        plan: PLAN,
        boot: BOOT,
        sequencer: Sequencer(1),
        nonce,
        until: 100,
    };
    let epoch = m.parts()[0].epoch;
    let contain_a = OrderKind::ContainInstance {
        part: Part(0),
        epoch,
    };
    let (r, _, _) = apply(&mut m, Input::Order(order(1, contain_a)));
    assert_eq!(r, Response::Accepted);
    assert_eq!(
        (m.parts()[0].phase, m.parts()[1].phase),
        (Phase::Failed, Phase::Running)
    );
    assert_eq!(
        apply(&mut m, Input::Order(order(1, contain_a))).0,
        Response::Refused(Refusal::Replayed)
    );
    // The platform authority cannot act while the platform holds.
    let recover = |e: u32, x: u64| OrderKind::RecoverPlatform {
        failure_epoch: e,
        evidence: x,
    };
    assert_eq!(
        apply(&mut m, Input::Order(order(1, recover(0, 0)))).0,
        Response::Refused(Refusal::WrongPhase)
    );
    apply(
        &mut m,
        Input::Fault {
            containment: Containment::Unknown,
            uncertain: 0,
        },
    );
    assert_eq!(
        m.evidence(),
        None,
        "an earlier observation is no evidence now"
    );
    assert_eq!(
        apply(&mut m, Input::Order(order(2, recover(1, 5)))).0,
        Response::Refused(Refusal::Revalidation)
    );
    apply(
        &mut m,
        Input::PlatformObserved {
            evidence: 5,
            holds: true,
        },
    );
    assert_eq!(
        apply(&mut m, Input::Order(order(3, recover(0, 5)))).0,
        Response::Refused(Refusal::WrongEvidence),
        "bound to an earlier failure"
    );
    assert_eq!(
        apply(&mut m, Input::Order(order(4, recover(1, 6)))).0,
        Response::Refused(Refusal::WrongEvidence),
        "bound to other evidence"
    );
    let parts = m.parts().to_vec();
    assert_eq!(
        apply(&mut m, Input::Order(order(5, recover(1, 5)))).0,
        Response::Accepted
    );
    assert!(m.platform());
    assert_eq!(
        m.parts(),
        &parts[..],
        "every partition still needs its own recovery"
    );
    assert_eq!(
        ask(&mut m, Part(1), Operation::Recover, 5),
        Response::Accepted
    );
}

#[test]
fn a_shared_operation_budget_would_couple_partitions() {
    // The rejected alternative: one pool of operation slots for the whole
    // platform. A request for B is then refused or accepted depending on A's
    // operation: interference, found by comparing B's answer with and without
    // A's operation in progress. Per-partition budgets have no such effect.
    let shared = |m: &M, request: &Request| -> Response {
        let busy = m.parts().iter().filter(|p| p.op.is_some()).count();
        if busy >= 1
            && m.part(request.authorization.part)
                .is_some_and(|p| p.op.is_none())
        {
            Response::Refused(Refusal::Busy)
        } else {
            Response::Accepted
        }
    };
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    for k in 0..2 {
        ask(&mut m, Part(k), Operation::Start, 1);
        fair_answer(&mut m, Part(k), 0);
    }
    let b = Request {
        authorization: Authorization {
            sequencer: Sequencer(1),
            operation: Operation::Restart,
            part: Part(1),
            plan: PLAN,
            boot: BOOT,
            version: m.parts()[1].version,
            nonce: 9,
            until: 100,
        },
        source: Source::Console,
    };
    let idle = shared(&m, &b);
    ask(&mut m, Part(0), Operation::Restart, 2);
    let busy = shared(&m, &b);
    assert_ne!(
        idle, busy,
        "the shared pool lets A's operation decide B's request"
    );
    // The model's own answer for B does not depend on A.
    let mut twin = m.clone();
    assert_eq!(apply(&mut twin, Input::Request(b)).0, Response::Accepted);
}

#[test]
fn renaming_the_partitions_renames_the_results() {
    let mut rng = Rng(0x4e31_4000);
    for _ in 0..100 {
        let n = 2 + rng.below(3) as usize;
        let mut pi: Vec<u8> = (0..n as u8).collect();
        for k in (1..n).rev() {
            pi.swap(k, rng.below(k as u64 + 1) as usize);
        }
        let map = |p: Part| Part(*pi.get(usize::from(p.0)).unwrap_or(&p.0));
        let mut a = M::new(n, PLAN, BOOT).unwrap();
        let mut b = a.clone();
        let mut env = Environment::default();
        for _ in 0..300 {
            let i = input(&mut rng, &a, &mut env);
            let j = match i {
                Input::Run(p) => Input::Run(map(p)),
                Input::Write { part, value } => Input::Write {
                    part: map(part),
                    value,
                },
                Input::Request(mut q) => {
                    q.authorization.part = map(q.authorization.part);
                    Input::Request(q)
                }
                Input::Order(mut o) => {
                    o.kind = match o.kind {
                        OrderKind::ContainInstance { part, epoch } => OrderKind::ContainInstance {
                            part: map(part),
                            epoch,
                        },
                        OrderKind::ContainPartition { part } => {
                            OrderKind::ContainPartition { part: map(part) }
                        }
                        OrderKind::Revoke { part } => OrderKind::Revoke { part: map(part) },
                        other => other,
                    };
                    Input::Order(o)
                }
                Input::Done { part, id, step, ok } => Input::Done {
                    part: map(part),
                    id,
                    step,
                    ok,
                },
                Input::Exit { part, outcome } => Input::Exit {
                    part: map(part),
                    outcome,
                },
                Input::Live { part, matches } => Input::Live {
                    part: map(part),
                    matches,
                },
                Input::Fault {
                    containment: Containment::Partitions(Parts(bits)),
                    uncertain,
                } => {
                    let mut out = 0u16;
                    for k in 0..16u8 {
                        if bits & (1 << k) != 0 {
                            out |= 1 << map(Part(k)).0;
                        }
                    }
                    Input::Fault {
                        containment: Containment::Partitions(Parts(out)),
                        uncertain,
                    }
                }
                other => other,
            };
            let (ra, _, _) = apply(&mut a, i);
            let (rb, _, _) = apply(&mut b, j);
            assert_eq!(ra, rb);
            for (k, &to) in pi.iter().enumerate() {
                let mut want = a.parts()[k];
                if let Some(l) = want.last.as_mut() {
                    l.part = map(l.part);
                }
                assert_eq!(b.parts()[usize::from(to)], want);
            }
        }
    }
}

/// An observer outside both partitions that samples B when the environment
/// lets it. It judges continuity from what it saw, and says when it saw too
/// little.
fn observe(miss_every: Option<u64>, disturb: bool) -> openpar_native_model::demo::Verdict {
    use openpar_native_model::demo::Verdict;
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    for k in 0..2 {
        ask(&mut m, Part(k), Operation::Start, 1);
        fair_answer(&mut m, Part(k), 0);
    }
    let mut rng = Rng(0x4e31_6000);
    let (mut due, mut seen, mut broken) = (0u64, 0u64, false);
    let mut last = *m.part(Part(1)).unwrap();
    let mut nonce = 1;
    for round in 0..300u64 {
        nonce += 1;
        let op = match m.part(Part(0)).unwrap().phase {
            Phase::Running => Operation::Restart,
            _ => Operation::Recover,
        };
        ask(&mut m, Part(0), op, nonce);
        while let Some(p) = m.part(Part(0)).unwrap().op {
            apply(&mut m, Input::Run(Part(1)));
            if rng.chance(20) {
                apply(&mut m, Input::Clock);
            }
            apply(
                &mut m,
                Input::Done {
                    part: Part(0),
                    id: p.id,
                    step: p.step,
                    ok: true,
                },
            );
            due += 1;
            if miss_every.is_some_and(|k| due % k == 0) {
                continue;
            }
            seen += 1;
            let b = *m.part(Part(1)).unwrap();
            if b.progress <= last.progress
                || (b.epoch, b.version, b.phase) != (last.epoch, last.version, last.phase)
            {
                broken = true;
            }
            last = b;
        }
        if disturb && round == 150 {
            apply(
                &mut m,
                Input::Fault {
                    containment: Containment::Partitions(Parts(0b11)),
                    uncertain: 0,
                },
            );
            let n = nonce + 1;
            nonce += 1;
            ask(&mut m, Part(1), Operation::Recover, n);
            fair_answer(&mut m, Part(1), 0);
        }
    }
    if broken {
        Verdict::Fail
    } else if seen < due {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    }
}

#[test]
fn an_observer_that_misses_samples_proves_nothing() {
    use openpar_native_model::demo::Verdict;
    assert_eq!(observe(None, false), Verdict::Pass);
    assert_eq!(observe(Some(13), false), Verdict::Inconclusive);
    assert_eq!(observe(None, true), Verdict::Fail);
    assert_eq!(
        observe(Some(13), true),
        Verdict::Fail,
        "a violation seen is a failure"
    );
}

#[test]
fn instance_numbers_are_a_bounded_budget() {
    // Found by Kani: with instance numbers wrapping, an operation could get a
    // number that a late report from an old instance still carries. When the
    // numbers are used up, the partition refuses new operations instead.
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    let mut a = *m.part(Part(0)).unwrap();
    a.next_id = u32::MAX;
    m.replace_for_tests(Part(0), a);
    assert_eq!(
        ask(&mut m, Part(0), Operation::Start, 1),
        Response::Refused(Refusal::Exhausted)
    );
    assert!(well_formed(&m));
    // The other partition is not affected.
    assert_eq!(
        ask(&mut m, Part(1), Operation::Start, 1),
        Response::Accepted
    );
    fair_answer(&mut m, Part(1), 0);
    // A guest's own request is refused the same way.
    let mut b = *m.part(Part(1)).unwrap();
    b.next_id = u32::MAX;
    m.replace_for_tests(Part(1), b);
    let reboot = Input::Exit {
        part: Part(1),
        outcome: Outcome::Request(GuestRequest::Reboot),
    };
    assert_eq!(
        apply(&mut m, reboot).0,
        Response::Refused(Refusal::Exhausted)
    );
}

#[test]
fn a_guest_request_is_revalidated_too() {
    // A guest's own reboot must pass revalidation like any
    // operation; a partition whose live resources no longer match the plan
    // refuses it.
    let mut m = M::new(2, PLAN, BOOT).unwrap();
    for k in 0..2 {
        ask(&mut m, Part(k), Operation::Start, 1);
        fair_answer(&mut m, Part(k), 0);
    }
    apply(
        &mut m,
        Input::Live {
            part: Part(0),
            matches: false,
        },
    );
    let before = m.clone();
    let reboot = Input::Exit {
        part: Part(0),
        outcome: Outcome::Request(GuestRequest::Reboot),
    };
    assert_eq!(
        apply(&mut m, reboot).0,
        Response::Refused(Refusal::Revalidation)
    );
    assert_eq!(m, before);
    apply(
        &mut m,
        Input::Live {
            part: Part(0),
            matches: true,
        },
    );
    assert_eq!(apply(&mut m, reboot).0, Response::Accepted);
}
