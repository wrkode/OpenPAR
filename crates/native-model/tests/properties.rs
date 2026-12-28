// SPDX-License-Identifier: Apache-2.0
//! Random input sequences against the invariants, the reference model,
//! permutations of the partitions and the source of requests.
mod common;
use common::Rng;
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{Cause, GuestRequest, Outcome};
use openpar_native_model::invariant::*;
use openpar_native_model::lifecycle::*;
use openpar_native_model::reference::{self, Reference};
use openpar_native_model::scope::{Parts, Scope};
use std::collections::BTreeMap;

const PLAN: PlanId = PlanId(3);
const BOOT: BootId = BootId(5);
const N: usize = 8;

/// An input that is often meaningful in the present state, and sometimes not.
fn input(rng: &mut Rng, e: &Engine<N>) -> Input {
    let n = e.parts().len() as u64;
    let beyond = u64::from(rng.chance(3));
    let part = Part(rng.below(n + beyond) as u8);
    let record = e.part(part).copied().unwrap_or_default();
    match rng.below(100) {
        0..=34 => Input::Tick,
        35..=59 => {
            let last = record.last;
            if let (Some(last), true) = (last, rng.chance(8)) {
                return Input::Request(Request {
                    authorization: last,
                    source: Source::Console,
                });
            }
            let nonce = match (last, rng.below(10)) {
                (Some(l), 0) => l.nonce,
                (Some(l), 1) => l.nonce.saturating_sub(1),
                (Some(l), _) => l.nonce + 1 + rng.below(3),
                (None, _) => 1 + rng.below(3),
            };
            Input::Request(Request {
                authorization: Authorization {
                    sequencer: Sequencer(1),
                    operation: Operation::ALL[rng.below(4) as usize],
                    part,
                    plan: if rng.chance(3) { PlanId(4) } else { PLAN },
                    boot: if rng.chance(3) { BootId(6) } else { BOOT },
                    version: if rng.chance(85) {
                        record.version
                    } else {
                        record
                            .version
                            .wrapping_add(rng.below(3) as u32)
                            .wrapping_sub(1)
                    },
                    nonce,
                    until: (e.now() + rng.below(4)).saturating_sub(u64::from(rng.chance(5)) * 2),
                },
                source: if rng.chance(50) {
                    Source::Console
                } else {
                    Source::Partition(Part(rng.below(n) as u8))
                },
            })
        }
        60..=71 => Input::Exit {
            part,
            outcome: match rng.below(100) {
                0..=39 => Outcome::Resume,
                40..=59 => Outcome::Request(GuestRequest::Reboot),
                60..=74 => Outcome::Request(GuestRequest::Shutdown),
                75..=89 => Outcome::Fail(Cause::TripleFault),
                90..=98 => Outcome::Fail(Cause::EntryFailed { reason: 33 }),
                _ => Outcome::Platform(Cause::TablesInconsistent { address: 0 }),
            },
        },
        72..=79 => Input::Fail(part),
        80..=86 => Input::Write {
            part,
            value: rng.next(),
        },
        87..=91 => Input::Live {
            part,
            matches: rng.chance(75),
        },
        92..=96 => Input::Fault {
            scope: if rng.chance(5) {
                Scope::Platform
            } else {
                // Within the partitions, but now and then beyond them.
                let bits = if rng.chance(3) { n + 1 } else { n };
                Scope::Parts(Parts(rng.below(1 << bits) as u16))
            },
            uncertain: rng.below(8) as u8,
        },
        _ => Input::Endpoint(rng.chance(70)),
    }
}

fn apply(e: &mut Engine<N>, i: Input) -> (Response, Vec<Event>, usize) {
    let mut events = vec![];
    let (r, work) = e.apply(i, &mut |ev| events.push(ev));
    (r, events, work)
}

/// One sequence, with every check after every input. Returns the inputs.
fn sequence(seed: u64, length: usize) -> Vec<Input> {
    let mut rng = Rng(seed);
    let n = 1 + rng.below(6) as usize;
    let mut e = Engine::<N>::new(n, PLAN, BOOT).unwrap();
    let mut r = Reference::new(n, PLAN, BOOT);
    let mut accepted: BTreeMap<(u8, u64), Authorization> = BTreeMap::new();
    let mut begun: BTreeMap<u8, u64> = BTreeMap::new();
    let mut ticks = 0u64;
    let mut inputs = vec![];
    for step in 0..length {
        let i = input(&mut rng, &e);
        inputs.push(i);
        let before = e.clone();
        let (response, events, work) = apply(&mut e, i);
        let at = format!("seed {seed:#x}, input {step}: {i:?}");

        // The reference model: same response, same events, same records.
        let (next, want, want_events) = reference::next(&r, &i);
        r = next;
        assert_eq!(response, want, "response, {at}");
        assert_eq!(events, want_events, "events, {at}");
        for k in 0..n {
            assert_eq!(e.parts()[k], r.record(k), "record {k}, {at}");
        }
        assert_eq!(
            (e.now(), e.endpoint(), e.platform()),
            (r.now, r.endpoint, r.platform),
            "{at}"
        );

        // L1, L10.
        assert!(well_formed(&e), "L1, {at}");
        assert!(work <= work_bound(n), "L10, {at}");
        // L2: an input about one partition leaves the others alone.
        if let Some(p) = concerns(&i) {
            assert!(others_unchanged(&before, &e, p), "L2, {at}");
        }
        // L5: nothing happens on a refusal, a repetition or an ignored input.
        if matches!(
            response,
            Response::Refused(_) | Response::Repeated | Response::Ignored
        ) {
            assert_eq!(e, before, "L5, {at}");
        }
        // L7.
        for k in 0..n {
            assert!(
                quarantine_kept(&before.parts()[k], &e.parts()[k]),
                "L7, {at}"
            );
        }
        // L11: the endpoint touches no partition.
        if let Input::Endpoint(_) = i {
            assert_eq!(e.parts(), before.parts(), "L11, {at}");
        }
        // L4: an authorization is accepted once.
        if let (Input::Request(q), Response::Accepted) = (i, response) {
            let a = q.authorization;
            assert!(
                accepted.insert((a.part.0, a.nonce), a).is_none(),
                "L4, {at}"
            );
        }
        // L14: where a request came from changes nothing.
        if let Input::Request(q) = i {
            let mut twin = before.clone();
            let other = Request {
                source: match q.source {
                    Source::Console => Source::Partition(Part(0)),
                    Source::Partition(_) => Source::Console,
                },
                ..q
            };
            let (twin_response, _, _) = apply(&mut twin, Input::Request(other));
            assert_eq!((twin_response, &twin), (response, &e), "L14, {at}");
        }
        // L6: an operation completes exactly when all its steps ran, one per
        // tick, the first being revalidation, after it was accepted.
        if let Input::Tick = i {
            ticks += 1;
        }
        for k in 0..n {
            let (was, is) = (before.parts()[k].op, e.parts()[k].op);
            if was.is_none() && is.is_some() {
                begun.insert(k as u8, ticks);
            }
        }
        for ev in &events {
            if let Event::Completed { part, kind } = ev {
                let since = ticks - begun[&part.0];
                assert_eq!(since, kind.steps().len() as u64, "L6, {at}");
            }
        }
        // L3: a tick advances each partition from its own record alone.
        if let Input::Tick = i {
            for q in 0..n {
                let mut twin = before.clone();
                for k in (0..n).filter(|&k| k != q) {
                    let scrambled = scramble(&mut rng, &before.parts()[k]);
                    twin.replace_for_tests(Part(k as u8), scrambled);
                }
                let (_, twin_events, _) = apply(&mut twin, Input::Tick);
                assert_eq!(twin.parts()[q], e.parts()[q], "L3, {at}");
                let mine = |evs: &[Event]| evs.iter().filter(|ev| part_of(ev) == Some(q)).count();
                assert_eq!(mine(&twin_events), mine(&events), "L3 events, {at}");
            }
        }
    }
    inputs
}

/// Another well-formed record: the same one in another phase.
fn scramble(rng: &mut Rng, p: &Partition) -> Partition {
    let mut s = *p;
    s.progress = rng.next();
    s.memory = rng.next();
    s.version = rng.next() as u32;
    if s.op.is_none() && s.phase != Phase::Quarantined && rng.chance(50) {
        s.phase = Phase::Failed;
        s.running = false;
    }
    assert!(partition_well_formed(&s));
    s
}

fn part_of(e: &Event) -> Option<usize> {
    match *e {
        Event::Completed { part, .. }
        | Event::Refused { part, .. }
        | Event::StepFailed { part, .. }
        | Event::Interrupted { part, .. }
        | Event::Failed { part }
        | Event::Quarantined { part }
        | Event::Defect { part } => Some(usize::from(part.0)),
        Event::Escalated => None,
    }
}

#[test]
fn random_sequences_keep_every_invariant_and_match_the_reference() {
    let mut kinds = BTreeMap::<&str, usize>::new();
    for seed in 0..400u64 {
        for i in sequence(0x4e30_1000 + seed, 300) {
            let name = match i {
                Input::Tick => "tick",
                Input::Request(_) => "request",
                Input::Exit { .. } => "exit",
                Input::Fail(_) => "fail",
                Input::Write { .. } => "write",
                Input::Live { .. } => "live",
                Input::Fault { .. } => "fault",
                Input::Endpoint(_) => "endpoint",
            };
            *kinds.entry(name).or_default() += 1;
        }
    }
    assert_eq!(kinds.len(), 8, "{kinds:?}");
}

#[test]
fn the_sequences_reach_every_phase_step_and_refusal() {
    // Coverage of the state space, so that the property test above is not
    // vacuous.
    let mut phases = std::collections::BTreeSet::new();
    let mut steps = std::collections::BTreeSet::new();
    let mut responses = std::collections::BTreeSet::new();
    for seed in 0..400u64 {
        let mut rng = Rng(0x4e30_1000 + seed);
        let n = 1 + rng.below(6) as usize;
        let mut e = Engine::<N>::new(n, PLAN, BOOT).unwrap();
        for _ in 0..300 {
            let i = input(&mut rng, &e);
            let (r, _, _) = apply(&mut e, i);
            responses.insert(format!("{r:?}"));
            for p in e.parts() {
                phases.insert(p.phase);
                if let Some(op) = p.op {
                    steps.insert((op.kind, op.next()));
                }
            }
        }
    }
    assert_eq!(phases.len(), 4);
    let all_steps: usize = Kind::ALL.iter().map(|k| k.steps().len()).sum();
    assert_eq!(steps.len(), all_steps, "{steps:?}");
    for want in [
        "Accepted",
        "Repeated",
        "Ignored",
        "Done",
        "NoEndpoint",
        "UnknownPartition",
        "WrongBinding",
        "Expired",
        "Replayed",
        "Stale",
        "Busy",
        "WrongPhase",
        "Quarantined",
    ] {
        assert!(
            responses.iter().any(|r| r.contains(want)),
            "{want} never seen"
        );
    }
}

fn permute_input(i: Input, pi: &[u8]) -> Input {
    let map = |p: Part| Part(*pi.get(usize::from(p.0)).unwrap_or(&p.0));
    match i {
        Input::Request(mut q) => {
            q.authorization.part = map(q.authorization.part);
            if let Source::Partition(p) = q.source {
                q.source = Source::Partition(map(p));
            }
            Input::Request(q)
        }
        Input::Exit { part, outcome } => Input::Exit {
            part: map(part),
            outcome,
        },
        Input::Fail(p) => Input::Fail(map(p)),
        Input::Write { part, value } => Input::Write {
            part: map(part),
            value,
        },
        Input::Live { part, matches } => Input::Live {
            part: map(part),
            matches,
        },
        Input::Fault {
            scope: Scope::Parts(Parts(bits)),
            uncertain,
        } => {
            let mut out = 0u16;
            for k in 0..16u8 {
                if bits & (1 << k) != 0 {
                    out |= 1 << map(Part(k)).0;
                }
            }
            Input::Fault {
                scope: Scope::Parts(Parts(out)),
                uncertain,
            }
        }
        other => other,
    }
}

#[test]
fn renaming_the_partitions_renames_the_results() {
    // L12: no partition has a role by its position, the first included.
    for seed in 0..200u64 {
        let mut rng = Rng(0x4e30_2000 + seed);
        let n = 2 + rng.below(5) as usize;
        // A random permutation of 0..n; the identity elsewhere.
        let mut pi: Vec<u8> = (0..n as u8).collect();
        for k in (1..n).rev() {
            pi.swap(k, rng.below(k as u64 + 1) as usize);
        }
        let mut a = Engine::<N>::new(n, PLAN, BOOT).unwrap();
        let mut b = a.clone();
        for step in 0..300 {
            let i = input(&mut rng, &a);
            let j = permute_input(i, &pi);
            let (ra, mut ea, _) = apply(&mut a, i);
            let (rb, mut eb, _) = apply(&mut b, j);
            assert_eq!(ra, rb, "seed {seed}, step {step}, {i:?}");
            for k in 0..n {
                let mut want = a.parts()[k];
                if let Some(last) = want.last.as_mut() {
                    last.part = Part(pi[usize::from(last.part.0)]);
                }
                assert_eq!(
                    b.parts()[usize::from(pi[k])],
                    want,
                    "seed {seed}, step {step}"
                );
            }
            let rename = |e: &Event| match *e {
                Event::Completed { part, kind } => Event::Completed {
                    part: Part(pi[usize::from(part.0)]),
                    kind,
                },
                Event::Refused { part, kind } => Event::Refused {
                    part: Part(pi[usize::from(part.0)]),
                    kind,
                },
                Event::StepFailed { part, kind, step } => Event::StepFailed {
                    part: Part(pi[usize::from(part.0)]),
                    kind,
                    step,
                },
                Event::Interrupted { part, kind } => Event::Interrupted {
                    part: Part(pi[usize::from(part.0)]),
                    kind,
                },
                Event::Failed { part } => Event::Failed {
                    part: Part(pi[usize::from(part.0)]),
                },
                Event::Quarantined { part } => Event::Quarantined {
                    part: Part(pi[usize::from(part.0)]),
                },
                Event::Defect { part } => Event::Defect {
                    part: Part(pi[usize::from(part.0)]),
                },
                Event::Escalated => Event::Escalated,
            };
            let mut renamed: Vec<Event> = ea.iter().map(rename).collect();
            let key = |e: &Event| format!("{e:?}");
            renamed.sort_by_key(key);
            eb.sort_by_key(key);
            ea.clear();
            assert_eq!(renamed, eb, "seed {seed}, step {step}");
        }
    }
}
