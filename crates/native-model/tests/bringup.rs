// SPDX-License-Identifier: Apache-2.0
//! Handover contract version 3 and the processor bring-up accounting.
//! Every refusal of the processor table; every category of the accounting;
//! the verdict; and the allocation-free accounting against a reference
//! written independently with maps, on random processor tables and logs.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::authorization::{BootId, PlanId};
use openpar_native_model::bringup::{
    account, bound_ms, derived, eligibility, hold, memory, must_start, normalized, owner,
    requested, resources_fit, slot, Account, Confirmation, Derived, Eligibility, Failure, Limits,
    Outcome, Owner, Requested, Verdict, PREREQUISITES,
};
use openpar_native_model::handover_v2::{self as v2, MapKind as K};
use openpar_native_model::handover_v3::{self as v3, Processor, State};
use std::collections::BTreeMap;

const BASE: u64 = 32 * MIB;

/// Version 2 part: monitor on core 0; partition 1 on core 1; partition 2 on
/// cores 2 and 3; core 4 is in the inventory and held by nobody.
fn base(then: impl FnOnce(v2::Block)) {
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(BASE, 48 * MIB)], &[]),
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(64 * MIB, 128 * MIB)],
            &[],
        ),
        assignment(
            Holder::Partition(2),
            &[2, 3],
            &[Extent::new(128 * MIB, 192 * MIB)],
            &[],
        ),
    ];
    let map = vec![
        (K::Usable, Extent::new(0, 0x8000)),
        (K::Loader, Extent::new(0x8000, 0x9000)),
        (K::Reserved, Extent::new(0x9000, MIB)),
        (K::Usable, Extent::new(MIB, BASE)),
        (K::Loader, Extent::new(BASE, 48 * MIB)),
        (K::Usable, Extent::new(48 * MIB, GIB - 16 * MIB)),
        (K::Loader, Extent::new(GIB - 16 * MIB, GIB)),
        (K::Reserved, Extent::new(GIB, GIB + MIB)),
    ];
    with_plan(&Machine::simple(), a, |plan| {
        then(v2::prepare(
            &plan,
            PlanId(0x0a11),
            BootId(0x5eed_0001),
            [1; 32],
            [2; 32],
            v2::placement(BASE, BASE).unwrap(),
            0x8000,
            0,
            0xfee0_0000,
            false,
            map,
        ))
    });
}

fn on(apic: u32, core: u32, socket: u32) -> Processor {
    Processor {
        apic,
        core,
        socket,
        state: State::Enabled,
    }
}
fn off(apic: u32) -> Processor {
    Processor {
        apic,
        core: v3::NONE,
        socket: v3::NONE,
        state: State::Unavailable,
    }
}

/// SMT: two threads per core, cores 0 to 4 on two sockets, and two
/// unavailable processors.
fn processors() -> Vec<Processor> {
    let mut ps = vec![];
    for core in 0..5u32 {
        let socket = u32::from(core >= 3);
        ps.push(on(socket << 4 | (core % 3) << 1, core, socket));
        ps.push(on(socket << 4 | (core % 3) << 1 | 1, core, socket));
    }
    ps.extend([off(40), off(41)]);
    ps
}

fn sample(then: impl FnOnce(v3::Block)) {
    base(|b| then(v3::prepare(b, 0, processors())));
}

fn expect(b: &v3::Block) -> v2::Expect {
    v2::Expect {
        boot: b.base.boot,
        placement: b.base.placement,
    }
}

fn tampered(b: &v3::Block, change: impl FnOnce(&mut v3::Block)) -> Result<v3::Block, v3::Error> {
    let mut c = b.clone();
    change(&mut c);
    v3::decode(&v3::encode(&c), &expect(&c))
}

#[test]
fn a_version_3_block_round_trips_and_keeps_version_2_checks() {
    sample(|b| {
        assert_eq!(v3::check(&b), Ok(()));
        assert_eq!(v3::decode(&v3::encode(&b), &expect(&b)), Ok(b.clone()));
        // The inner block is checked and bound exactly as version 2.
        let other = v2::Expect {
            boot: BootId(1),
            ..expect(&b)
        };
        assert_eq!(
            v3::decode(&v3::encode(&b), &other),
            Err(v3::Error::Inner(v2::Error::Binding))
        );
        assert_eq!(
            tampered(&b, |c| c.base.lapic_base = 0),
            Err(v3::Error::Inner(v2::Error::Processor))
        );
    });
}

#[test]
fn other_versions_and_altered_bytes_are_refused() {
    sample(|b| {
        let bytes = v3::encode(&b);
        let e = expect(&b);
        assert_eq!(
            v3::decode(&v2::encode(&b.base), &e),
            Err(v3::Error::Version)
        );
        let mut v4 = bytes.clone();
        v4[8] = 4;
        assert_eq!(v3::decode(&v4, &e), Err(v3::Error::Version));
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(v3::decode(&magic, &e), Err(v3::Error::BadMagic));
        let mut flipped = bytes.clone();
        flipped[bytes.len() - 40] ^= 1;
        assert_eq!(v3::decode(&flipped, &e), Err(v3::Error::Digest));
        // Only the stored digest's last byte wrong.
        let mut tail = bytes.clone();
        let last = tail.len() - 1;
        tail[last] ^= 1;
        assert_eq!(v3::decode(&tail, &e), Err(v3::Error::Digest));
        assert_eq!(v3::decode(&bytes[..12], &e), Err(v3::Error::Truncated));
        let reseal = |mut raw: Vec<u8>| {
            let body = raw.len() - 32;
            let d = openpar_digest::Digest::of(&raw[..body]).0;
            raw[body..].copy_from_slice(&d);
            raw
        };
        // One byte more than the table: trailing; a state byte undefined.
        let mut extra = bytes[..bytes.len() - 32].to_vec();
        extra.extend_from_slice(&[0; 33]);
        assert_eq!(v3::decode(&reseal(extra), &e), Err(v3::Error::Trailing));
        let mut state = bytes.clone();
        let last_state = bytes.len() - 33;
        state[last_state] = 7;
        assert_eq!(v3::decode(&reseal(state), &e), Err(v3::Error::Value));
        // A count far beyond the limit, with the bytes of the real table:
        // refused for the count, before any read is sized by it.
        let mut huge = bytes[..bytes.len() - 32].to_vec();
        let count_at = huge.len() - 13 * b.processors.len() - 4;
        huge[count_at..count_at + 4].copy_from_slice(&1_000_000u32.to_le_bytes());
        huge.extend_from_slice(&[0; 32]);
        assert_eq!(v3::decode(&reseal(huge), &e), Err(v3::Error::Count));
        let mut short = bytes[..bytes.len() - 45].to_vec();
        short.extend_from_slice(&[0; 32]);
        assert_eq!(v3::decode(&reseal(short), &e), Err(v3::Error::Truncated));
    });
}

#[test]
fn the_processor_table_must_agree_with_ownership_and_itself() {
    sample(|b| {
        assert_eq!(
            tampered(&b, |c| c.processors.clear()),
            Err(v3::Error::Count)
        );
        assert_eq!(
            tampered(&b, |c| c.processors =
                (0..257).map(|i| on(i, 0, 0)).collect()),
            Err(v3::Error::Count)
        );
        // An enabled processor the xAPIC destination cannot name:
        // 255 is the broadcast, and 256 would be truncated to 0, the
        // bootstrap processor itself. An unavailable one is never signalled.
        for apic in [255, 256, 511, u32::MAX] {
            assert_eq!(
                tampered(&b, |c| c.processors.push(on(apic, 0, 0))),
                Err(v3::Error::Unaddressable),
                "{apic}"
            );
            assert_eq!(
                tampered(&b, |c| c.processors.push(off(apic))).map(|_| ()),
                Ok(()),
                "{apic}"
            );
        }
        assert_ne!(
            tampered(&b, |c| c.processors.push(on(254, 0, 0))),
            Err(v3::Error::Unaddressable)
        );
        // One APIC ID twice, even with another core: contradictory identity.
        assert_eq!(
            tampered(&b, |c| c.processors.push(on(1, 4, 1))),
            Err(v3::Error::Duplicate)
        );
        // An unavailable processor with a core; an enabled one without.
        assert_eq!(
            tampered(&b, |c| c.processors[10].core = 2),
            Err(v3::Error::Contradictory)
        );
        assert_eq!(
            tampered(&b, |c| c.processors[2].socket = v3::NONE),
            Err(v3::Error::Contradictory)
        );
        // The two threads of one core on two sockets.
        assert_eq!(
            tampered(&b, |c| c.processors[3].socket = 1),
            Err(v3::Error::Contradictory)
        );
        // A held core with no enabled processor: core 3 made unavailable.
        assert_eq!(
            tampered(&b, |c| {
                c.processors.retain(|p| p.core != 3);
                c.processors.extend([off(16), off(17)]);
            }),
            Err(v3::Error::Missing)
        );
        // The bootstrap processor: absent, unavailable, or on another core.
        assert_eq!(tampered(&b, |c| c.bsp_apic = 99), Err(v3::Error::Bootstrap));
        assert_eq!(tampered(&b, |c| c.bsp_apic = 40), Err(v3::Error::Bootstrap));
        assert_eq!(tampered(&b, |c| c.bsp_apic = 2), Err(v3::Error::Bootstrap));
        // An unassigned core's processors are allowed.
        assert_eq!(
            tampered(&b, |c| c.processors.retain(|p| p.core != 4)).map(|_| ()),
            Ok(())
        );
    });
}

const LIMITS: Limits = Limits {
    prompt: 100,
    deadline: 1000,
};

fn run(b: &v3::Block, log: &[Confirmation]) -> (Account, Verdict, Vec<Outcome>) {
    let mut out = vec![Outcome::NotStarted; b.processors.len()];
    let (a, v) = account(b, log, LIMITS, &mut out);
    (a, v, out)
}

fn confirm(apic: u32, after: u64) -> Confirmation {
    Confirmation {
        target: apic,
        reported: apic,
        after,
        own_stack: true,
        complete: true,
    }
}

#[test]
fn owners_and_starts_follow_the_cores() {
    sample(|b| {
        let owners: Vec<Owner> = b.processors.iter().map(|p| owner(&b, p)).collect();
        assert_eq!(&owners[..2], &[Owner::Monitor, Owner::Monitor]);
        assert_eq!(&owners[2..4], &[Owner::Partition(0), Owner::Partition(0)]);
        assert_eq!(&owners[4..8], &[Owner::Partition(1); 4]);
        assert_eq!(&owners[8..10], &[Owner::Unassigned, Owner::Unassigned]);
        assert_eq!(&owners[10..], &[Owner::Unavailable, Owner::Unavailable]);
        let starts: Vec<u32> = b
            .processors
            .iter()
            .filter(|p| must_start(&b, p))
            .map(|p| p.apic)
            .collect();
        // The bootstrap thread runs already; its sibling is started.
        assert_eq!(starts, vec![1, 2, 3, 4, 5, 16, 17]);
    });
}

#[test]
fn a_complete_bring_up_is_initialized_and_accounted() {
    sample(|b| {
        let log: Vec<_> = [1, 2, 3, 4, 5, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        let (a, v, out) = run(&b, &log);
        assert_eq!(v, Verdict::Initialized);
        assert_eq!(
            a,
            Account {
                expected: 10,
                observed: 8,
                monitor: 2,
                partition: 6,
                unassigned: 2,
                unavailable: 2,
                started: 7,
                ..Account::default()
            }
        );
        assert_eq!(out[0], Outcome::Bootstrap);
        assert!(out[1..8].iter().all(|o| *o == Outcome::Confirmed));
        assert!(out[8..].iter().all(|o| *o == Outcome::NotStarted));
    });
}

#[test]
fn every_failure_is_counted_and_named() {
    sample(|b| {
        let all = |f: &dyn Fn(u32) -> Vec<Confirmation>| -> Vec<Confirmation> {
            [1, 2, 3, 4, 5, 16, 17].iter().flat_map(|&a| f(a)).collect()
        };
        // Missing: processor 5 never confirms.
        let (a, v, out) = run(
            &b,
            &all(&|x| if x == 5 { vec![] } else { vec![confirm(x, 3)] }),
        );
        assert_eq!((a.missing, a.observed), (1, 7));
        assert_eq!(v, Verdict::Failed(Failure::Missing { apic: 5 }));
        assert_eq!(out[5], Outcome::Missing);
        // Delayed: accepted and counted; late: not accepted, and missing.
        let (a, v, out) = run(
            &b,
            &all(&|x| vec![confirm(x, if x == 4 { 500 } else { 3 })]),
        );
        assert_eq!((a.delayed, v), (1, Verdict::Initialized));
        assert_eq!(out[4], Outcome::Delayed);
        let (a, v, _) = run(
            &b,
            &all(&|x| vec![confirm(x, if x == 4 { 1001 } else { 3 })]),
        );
        assert_eq!((a.late, a.missing), (1, 1));
        assert_eq!(v, Verdict::Failed(Failure::Missing { apic: 4 }));
        // Exactly at the limits.
        let (a, _, out) = run(
            &b,
            &all(&|x| vec![confirm(x, if x == 4 { 1000 } else { 100 })]),
        );
        assert_eq!((a.delayed, a.late), (1, 0));
        assert_eq!(out[1], Outcome::Confirmed);
        // Duplicate.
        let (a, v, _) = run(
            &b,
            &all(&|x| vec![confirm(x, 3); if x == 2 { 2 } else { 1 }]),
        );
        assert_eq!(a.duplicate, 1);
        assert_eq!(v, Verdict::Failed(Failure::Duplicate { apic: 2 }));
        // Contradictory: another identity than the target; an unassigned or
        // unavailable processor; the bootstrap processor.
        for bad in [
            Confirmation {
                target: 3,
                reported: 64,
                after: 3,
                own_stack: true,
                complete: true,
            },
            confirm(18, 3),
            confirm(40, 3),
            confirm(0, 3),
        ] {
            let mut log = all(&|x| vec![confirm(x, 3)]);
            log.push(bad);
            let (a, v, _) = run(&b, &log);
            assert_eq!(a.contradictory, 1, "{bad:?}");
            assert_eq!(
                v,
                Verdict::Failed(Failure::Contradictory {
                    reported: bad.reported
                })
            );
        }
        // The order of naming: contradictory before duplicate before missing.
        // A late confirmation is never named: its processor is missing or
        // duplicated as well.
        let mut log = all(&|x| match x {
            1 => vec![],
            2 => vec![confirm(2, 3), confirm(2, 4)],
            4 => vec![confirm(4, 2000)],
            _ => vec![confirm(x, 3)],
        });
        assert_eq!(
            run(&b, &log).1,
            Verdict::Failed(Failure::Duplicate { apic: 2 })
        );
        log.push(Confirmation {
            target: 3,
            reported: 9,
            after: 1,
            own_stack: true,
            complete: true,
        });
        assert_eq!(
            run(&b, &log).1,
            Verdict::Failed(Failure::Contradictory { reported: 9 })
        );
    });
}

#[test]
fn one_processor_starts_nothing() {
    base(|mut b2| {
        // Only the bootstrap processor's core is held.
        b2.holders.truncate(1);
        b2.holders[0].cores = 1;
        b2.cores.truncate(1);
        let b = v3::Block {
            base: b2,
            bsp_apic: 0,
            processors: vec![on(0, 0, 0)],
        };
        let (a, v, out) = run(&b, &[]);
        assert_eq!((a.expected, a.observed, a.started), (1, 1, 0));
        assert_eq!(v, Verdict::Initialized);
        assert_eq!(out, vec![Outcome::Bootstrap]);
    });
}

#[test]
fn memory_is_counted_once() {
    sample(|b| {
        let m = memory(&b).unwrap();
        assert_eq!(m.monitor, 16 * MIB);
        assert_eq!(m.partitions, 128 * MIB);
        assert_eq!(m.startup, 4096);
        assert_eq!(m.boot_stage, 16 * MIB);
        assert_eq!(m.reserved, MIB - 0x9000 + MIB);
        assert_eq!(
            m.monitor + m.partitions + m.startup + m.boot_stage + m.unassigned + m.reserved,
            m.total
        );
        let mut broken = b.clone();
        broken.base.map.retain(|(k, _)| *k != K::Loader);
        assert_eq!(memory(&broken), None);
    });
}

/// The reference: the same semantics written with maps and sets.
fn reference(b: &v3::Block, log: &[Confirmation]) -> (Account, Option<i8>) {
    let mut a = Account::default();
    let start: BTreeMap<u32, bool> = b
        .processors
        .iter()
        .map(|p| (p.apic, must_start(b, p)))
        .collect();
    let mut kinds = vec![];
    for c in log {
        if !c.complete {
            a.incomplete += 1;
            continue;
        }
        if !c.own_stack {
            a.interference += 1;
            kinds.push(-1i8);
        }
        if c.reported != c.target || !start.get(&c.target).copied().unwrap_or(false) {
            a.contradictory += 1;
            kinds.push(0);
        }
    }
    if a.incomplete > 0 {
        kinds.push(2);
    }
    for p in &b.processors {
        match owner(b, p) {
            Owner::Monitor => a.monitor += 1,
            Owner::Partition(_) => a.partition += 1,
            Owner::Unassigned => a.unassigned += 1,
            Owner::Unavailable => a.unavailable += 1,
        }
        a.expected += u32::from(p.state == State::Enabled);
    }
    a.observed = 1;
    for (&apic, &must) in &start {
        if !must {
            continue;
        }
        a.started += 1;
        let own: Vec<u64> = log
            .iter()
            .filter(|c| c.complete && c.own_stack && c.target == apic && c.reported == apic)
            .map(|c| c.after)
            .collect();
        a.late += own.iter().filter(|&&t| t > LIMITS.deadline).count() as u32;
        if own.len() > 1 {
            a.duplicate += own.len() as u32 - 1;
            kinds.push(1);
        }
        match own.iter().find(|&&t| t <= LIMITS.deadline) {
            None => {
                a.missing += 1;
                kinds.push(3);
            }
            Some(&t) => {
                a.observed += 1;
                a.delayed += u32::from(t > LIMITS.prompt);
            }
        }
    }
    (a, kinds.into_iter().min())
}

#[test]
fn the_accounting_agrees_with_the_reference_on_random_logs() {
    sample(|b| {
        let mut rng = Rng(0x0c2);
        let ids = [0u32, 1, 2, 3, 4, 5, 16, 17, 18, 19, 40, 41, 64];
        for round in 0..3000 {
            let n = rng.below(14) as usize;
            let log: Vec<Confirmation> = (0..n)
                .map(|_| {
                    let target = ids[rng.below(ids.len() as u64) as usize];
                    let reported = if rng.chance(85) {
                        target
                    } else {
                        ids[rng.below(ids.len() as u64) as usize]
                    };
                    let after = [0, 50, 100, 101, 999, 1000, 1001, 5000][rng.below(8) as usize];
                    Confirmation {
                        target,
                        reported,
                        after,
                        own_stack: rng.chance(95),
                        complete: rng.chance(95),
                    }
                })
                .collect();
            let (a, v, out) = run(&b, &log);
            let (want, kind) = reference(&b, &log);
            assert_eq!(a, want, "round {round}: {log:?}");
            let got = match v {
                Verdict::Initialized => None,
                Verdict::Failed(Failure::Interference { .. }) => Some(-1),
                Verdict::Failed(Failure::Contradictory { .. }) => Some(0),
                Verdict::Failed(Failure::Duplicate { .. }) => Some(1),
                Verdict::Failed(Failure::Incomplete { .. }) => Some(2),
                Verdict::Failed(Failure::Missing { .. }) => Some(3),
            };
            assert_eq!(got, kind, "round {round}: {log:?}");
            // Initialized exactly when every started processor confirmed once,
            // in time, and nothing contradicts.
            let clean =
                a.missing + a.duplicate + a.late + a.contradictory + a.interference + a.incomplete
                    == 0;
            assert_eq!(v == Verdict::Initialized, clean);
            assert_eq!(a.observed, 1 + a.started - a.missing);
            assert_eq!(
                out.iter()
                    .filter(|o| matches!(o, Outcome::Confirmed | Outcome::Delayed))
                    .count() as u32,
                a.started - a.missing
            );
        }
    });
}

#[test]
fn unconfirmed_and_unassigned_processors_are_held() {
    sample(|b| {
        let mut log: Vec<_> = [1, 2, 3, 4, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        // 5 never confirmed; 18 and 19 are unassigned; 40, 41 unavailable;
        // 0 is the bootstrap processor; a late confirmation parks 17 anyway.
        log[5].after = 5000;
        let held: Vec<u32> = b
            .processors
            .iter()
            .filter(|p| hold(&b, p, &log))
            .map(|p| p.apic)
            .collect();
        assert_eq!(held, vec![5, 18, 19]);
        // A confirmation with another identity does not exempt the target.
        log.push(Confirmation {
            target: 5,
            reported: 69,
            after: 3,
            own_stack: true,
            complete: true,
        });
        let held: Vec<u32> = b
            .processors
            .iter()
            .filter(|p| hold(&b, p, &log))
            .map(|p| p.apic)
            .collect();
        assert_eq!(held, vec![5, 18, 19]);
    });
}

/// Late initialization: a processor's initialization resources are found by its own
/// identity, and a confirmation is accepted only on the processor's own
/// stack and from a completely written record.
#[test]
fn resources_follow_identity_and_interference_is_a_failure() {
    let table = [0u32, 1, 2, 3, 4, 5, 16, 17];
    for (i, &apic) in table.iter().enumerate() {
        assert_eq!(slot(&table, apic), Some(i));
    }
    assert_eq!(slot(&table, 6), None, "an unknown processor gets nothing");
    sample(|b| {
        let all: Vec<_> = [1, 2, 3, 4, 5, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        // Processor 4 confirmed on another processor's stack.
        let mut log = all.clone();
        log[3].own_stack = false;
        let (a, v, out) = run(&b, &log);
        assert_eq!((a.interference, a.missing), (1, 1));
        assert_eq!(v, Verdict::Failed(Failure::Interference { apic: 4 }));
        assert_eq!(out[4], Outcome::Missing);
        // Interference is named before anything else.
        log.push(Confirmation {
            reported: 99,
            ..confirm(2, 3)
        });
        assert_eq!(
            run(&b, &log).1,
            Verdict::Failed(Failure::Interference { apic: 4 })
        );
        // An incomplete record proves nothing: missing, counted incomplete,
        // the processor quarantined and held.
        let mut log = all.clone();
        log[0].complete = false;
        let (a, v, _) = run(&b, &log);
        assert_eq!((a.incomplete, a.missing, a.contradictory), (1, 1, 0));
        // An incomplete record fails the bring-up by itself, named
        // before the processor it hides is missing.
        assert_eq!(v, Verdict::Failed(Failure::Incomplete { records: 1 }));
        let p1 = b.processors.iter().find(|p| p.apic == 1).unwrap();
        assert_eq!(derived(&b, p1, &log, LIMITS), Derived::ContainmentUnknown);
        assert!(hold(&b, p1, &log));
        assert_eq!(
            requested(&b, p1, &log),
            Requested {
                initialization: true,
                hold: true
            }
        );
    });
}

#[test]
fn derived_states_keep_requests_and_reports_apart() {
    sample(|b| {
        let log: Vec<_> = [1, 2, 3, 4, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        let state = |apic: u32| {
            let p = b.processors.iter().find(|p| p.apic == apic).unwrap();
            (derived(&b, p, &log, LIMITS), requested(&b, p, &log))
        };
        let none = Requested::default();
        assert_eq!(state(0), (Derived::Bootstrap, none));
        assert_eq!(
            state(1),
            (
                Derived::Initialized,
                Requested {
                    initialization: true,
                    hold: false
                }
            )
        );
        assert_eq!(
            state(5),
            (
                Derived::ContainmentUnknown,
                Requested {
                    initialization: true,
                    hold: true
                }
            )
        );
        assert_eq!(
            state(18),
            (
                Derived::Unassigned,
                Requested {
                    initialization: false,
                    hold: true
                }
            )
        );
        assert_eq!(state(40), (Derived::Unavailable, none));
        // Late is not initialized: the deadline decides.
        let late: Vec<_> = vec![confirm(1, 2000)];
        let p1 = b.processors.iter().find(|p| p.apic == 1).unwrap();
        assert_eq!(derived(&b, p1, &late, LIMITS), Derived::ContainmentUnknown);
    });
}

/// An incomplete record, or a record lost to a full log, alone
/// fails the bring-up even when every processor confirmed.
#[test]
fn an_incomplete_or_lost_record_fails_an_otherwise_complete_bring_up() {
    sample(|b| {
        let mut log: Vec<_> = [1, 2, 3, 4, 5, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        assert_eq!(run(&b, &log).1, Verdict::Initialized);
        log.push(Confirmation {
            complete: false,
            ..confirm(9, 3)
        });
        log.push(Confirmation {
            complete: false,
            ..confirm(1, 3)
        });
        let (a, v, _) = run(&b, &log);
        assert_eq!((a.incomplete, a.observed, a.missing), (2, 8, 0));
        assert_eq!(v, Verdict::Failed(Failure::Incomplete { records: 2 }));
    });
}

#[test]
fn exhaustion_is_refused_before_any_start_and_every_outcome_is_bounded() {
    assert!(resources_fit(7, 16 << 10, 4 << 20));
    assert!(resources_fit(256, 16 << 10, 4 << 20));
    assert!(!resources_fit(257, 16 << 10, 4 << 20));
    assert!(!resources_fit(u64::MAX, 2, u64::MAX), "overflow refuses");
    assert!(resources_fit(0, 16 << 10, 0));
    // The bound: per processor 10 + 1 + 1000 + 1 ms, then the grace period.
    assert_eq!(bound_ms(3, 10, 1, LIMITS, 2500, 500), 3 * 1012 + 2500 + 500);
    assert_eq!(bound_ms(u64::MAX, 10, 1, LIMITS, 2500, 500), u64::MAX);
}

#[test]
fn the_normalized_accounting_ignores_time_and_instance_only() {
    sample(|b| {
        let log1: Vec<_> = [1, 2, 3, 4, 5, 16, 17]
            .iter()
            .map(|&a| confirm(a, 3))
            .collect();
        let log2: Vec<_> = [17, 16, 5, 4, 3, 2, 1]
            .iter()
            .map(|&a| confirm(a, 500))
            .collect();
        let text = |b: &v3::Block, log: &[Confirmation]| {
            let (a, _, _) = run(b, log);
            normalized(b, log, LIMITS, &a)
        };
        // Another order and other delays, delayed ones included: the same
        // text (delays are timing, left out).
        assert_eq!(text(&b, &log1), text(&b, &log2));
        // Another boot instance: the same text.
        let mut other = b.clone();
        other.base.boot = openpar_native_model::authorization::BootId(77);
        assert_eq!(text(&b, &log1), text(&other, &log1));
        // Two failures with the same counts, different processors: the text
        // names which processor's state is unknown.
        let without = |gone: u32| -> Vec<Confirmation> {
            log1.iter().copied().filter(|c| c.target != gone).collect()
        };
        assert_ne!(text(&b, &without(1)), text(&b, &without(2)));
        // A missing processor, or another plan: a different text.
        assert_ne!(text(&b, &log1), text(&b, &log1[1..]));
        let mut plan = b.clone();
        plan.base.plan = PlanId(1);
        assert_ne!(text(&b, &log1), text(&plan, &log1));
        assert!(
            text(&b, &log1).starts_with("openpar-bringup-normal 1 plan=0000000000000a11 0:0:0:m:b")
        );
    });
}

#[test]
fn recovery_eligibility_is_modelled_and_nothing_is_eligible() {
    assert_eq!(eligibility(Derived::Bootstrap), Eligibility::NotApplicable);
    assert_eq!(eligibility(Derived::Unassigned), Eligibility::NotApplicable);
    assert_eq!(
        eligibility(Derived::Unavailable),
        Eligibility::NotApplicable
    );
    assert_eq!(
        eligibility(Derived::Initialized),
        Eligibility::Ineligible {
            unmet: PREREQUISITES
        }
    );
    assert_eq!(
        eligibility(Derived::ContainmentUnknown),
        Eligibility::Quarantined {
            unmet: PREREQUISITES + 1
        }
    );
}
