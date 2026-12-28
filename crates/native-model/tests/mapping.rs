// SPDX-License-Identifier: Apache-2.0
//! Invariants M1 to M8: validated plans to guest-physical mappings.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::invariant::{check_tables, MapViolation};
use openpar_native_model::mapping::*;

/// Builds every partition's table, checks M1 to M7, and hands them over.
fn tables_of(plan: ValidatedPlan, then: impl FnOnce(&ValidatedPlan, &[Table])) {
    let sizes: Vec<usize> = plan
        .partitions()
        .map(|c| entries(&plan, c.holder()).unwrap())
        .collect();
    let mut buffer = vec![Mapping::default(); sizes.iter().sum()];
    let mut rest = buffer.as_mut_slice();
    let mut tables = vec![];
    for (c, n) in plan.partitions().zip(&sizes) {
        let (mine, after) = rest.split_at_mut(*n);
        rest = after;
        tables.push(map(&plan, c.holder(), mine).unwrap());
    }
    assert_eq!(check_tables(&plan, &tables), Ok(()));
    then(&plan, &tables);
}

/// M8, by a second definition. The guest address of a claimed host byte is
/// the number of claimed bytes below it, moved past the hole once it reaches
/// the hole. Its inverse, written as a search over bytes ranked in order.
fn reference_translate(claim: &[Extent], guest: u64) -> Option<u64> {
    if (HOLE.start..HOLE.end).contains(&guest) {
        return None;
    }
    let mut rank = if guest >= HOLE.end {
        guest - HOLE.bytes()
    } else {
        guest
    };
    for e in claim {
        if rank < e.bytes() {
            return Some(e.start + rank);
        }
        rank -= e.bytes();
    }
    None
}

fn guest_of(claim: &[Extent], host: u64) -> Option<u64> {
    let mut rank = 0;
    for e in claim {
        if (e.start..e.end).contains(&host) {
            let r = rank + (host - e.start);
            return Some(if r >= HOLE.start { r + HOLE.bytes() } else { r });
        }
        rank += e.bytes();
    }
    None
}

/// Addresses worth trying: every edge of every mapping and of the hole, and
/// some at random.
fn probes(tables: &[Table], rng: &mut Rng) -> Vec<u64> {
    let mut all = vec![
        0,
        HOLE.start - 1,
        HOLE.start,
        HOLE.end - 1,
        HOLE.end,
        GUEST_LIMIT - 1,
        u64::MAX,
    ];
    for t in tables {
        for m in t.maps() {
            all.extend([
                m.guest,
                m.guest_end() - 1,
                m.guest_end(),
                m.guest.wrapping_sub(1),
            ]);
        }
    }
    for _ in 0..64 {
        all.push(rng.below(12 * GIB));
    }
    all
}

#[test]
fn each_partition_sees_exactly_its_own_memory() {
    let (m, a) = plain(3);
    with_plan(&m, a, |plan| {
        tables_of(plan, |plan, tables| {
            assert_eq!(tables.len(), 3);
            for (t, c) in tables.iter().zip(plan.partitions()) {
                assert_eq!(t.holder(), c.holder());
                assert_eq!(t.maps().len(), 1);
                assert_eq!(
                    t.maps()[0].guest,
                    0,
                    "every partition starts at guest address 0"
                );
                assert_eq!(t.bytes(), c.memory()[0].bytes());
            }
        })
    });
}

#[test]
fn memory_skips_the_hole_and_is_split_there() {
    let m = Machine::simple();
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        // 4 GiB and then 1 GiB: the first is cut where the guest reaches the hole.
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(GIB, 5 * GIB), Extent::new(6 * GIB, 7 * GIB)],
            &[],
        ),
    ];
    with_plan(&m, a, |plan| {
        tables_of(plan, |_, tables| {
            let maps = tables[0].maps();
            let seen: Vec<_> = maps
                .iter()
                .map(|m| (m.guest, m.host.start, m.host.end))
                .collect();
            assert_eq!(
                seen,
                [
                    (0, GIB, 4 * GIB),
                    (HOLE.end, 4 * GIB, 5 * GIB),
                    (HOLE.end + GIB, 6 * GIB, 7 * GIB)
                ]
            );
            assert_eq!(
                tables[0].translate(HOLE.start, Access::READ),
                Translation::Unmapped
            );
            assert_eq!(
                tables[0].translate(HOLE.end - 1, Access::READ),
                Translation::Unmapped
            );
            assert_eq!(
                tables[0].translate(HOLE.end, Access::READ),
                Translation::Host(4 * GIB)
            );
            assert_eq!(
                tables[0].translate(HOLE.end + 2 * GIB, Access::READ),
                Translation::Unmapped
            );
        })
    });
}

#[test]
fn translation_matches_the_definition_on_random_plans() {
    let mut rng = Rng(0x4e30_0001);
    let (mut split, mut extents) = (0, 0);
    for round in 0..300 {
        let partitions = 1 + rng.below(4) as u32;
        let (m, a) = random(&mut rng, partitions);
        with_plan(&m, a, |plan| {
            tables_of(plan, |plan, tables| {
                for (t, c) in tables.iter().zip(plan.partitions()) {
                    split += usize::from(t.maps().len() > c.memory().len());
                    extents += c.memory().len();
                    for guest in probes(tables, &mut rng) {
                        let want = reference_translate(c.memory(), guest);
                        let got = match t.translate(guest, Access::RAM) {
                            Translation::Host(h) => Some(h),
                            Translation::Unmapped => None,
                            Translation::Denied => panic!("RAM is never denied"),
                        };
                        assert_eq!(got, want, "round {round}, guest {guest:#x}");
                        if let Some(h) = got {
                            assert_eq!(guest_of(c.memory(), h), Some(guest), "injective");
                        }
                    }
                }
            })
        });
    }
    // The cases that matter were there: tables cut at the hole, many extents.
    assert!(
        split > 50 && extents > 3000,
        "{split} split, {extents} extents"
    );
}

#[test]
fn nothing_but_the_claim_is_reachable() {
    // M1, M4 and M5 seen from the host side: every host byte the inventory
    // knows of is reachable from at most one partition, and only from its owner.
    let mut rng = Rng(0x4e30_0002);
    for _ in 0..40 {
        let (m, a) = random(&mut rng, 3);
        with_plan(&m, a, |plan| {
            tables_of(plan, |plan, tables| {
                for _ in 0..400 {
                    let host = rng.below(8 * GIB + MIB);
                    let owner = plan
                        .claims()
                        .iter()
                        .find(|c| c.memory().iter().any(|e| (e.start..e.end).contains(&host)))
                        .map(|c| c.holder());
                    for (t, c) in tables.iter().zip(plan.partitions()) {
                        let reaches = guest_of(c.memory(), host).is_some_and(|g| {
                            t.translate(g, Access::READ) == Translation::Host(host)
                        });
                        assert_eq!(reaches, owner == Some(c.holder()), "{host:#x}");
                    }
                }
            })
        });
    }
}

#[test]
fn devices_are_granted_to_their_owner_only_and_never_executable() {
    let m = Machine {
        cards: 2,
        ..Machine::simple()
    };
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(4 * MIB, 8 * MIB)],
            &[card(1)],
        ),
        assignment(
            Holder::Partition(2),
            &[2],
            &[Extent::new(8 * MIB, 12 * MIB)],
            &[card(2)],
        ),
    ];
    with_plan(&m, a, |plan| {
        tables_of(plan, |_, tables| {
            assert_eq!(tables[0].grant(card(1)), Access::DEVICE);
            assert_eq!(tables[0].grant(card(2)), Access::NONE);
            assert_eq!(tables[1].grant(card(1)), Access::NONE);
            assert!(!Access::DEVICE.allows(Access::EXECUTE));
            assert!(Access::RAM.allows(Access::EXECUTE));
            assert!(
                !Access::RAM.allows(Access(8)),
                "unknown permissions are never granted"
            );
            assert!(
                !Access(0xff).allows(Access(8)),
                "not even by a mapping that carries them"
            );
        })
    });
}

#[test]
fn a_table_that_does_not_fit_is_refused_whole() {
    let m = Machine::simple();
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        assignment(
            Holder::Partition(1),
            &[1],
            &[
                Extent::new(4 * MIB, 8 * MIB),
                Extent::new(16 * MIB, 20 * MIB),
            ],
            &[],
        ),
    ];
    with_plan(&m, a, |plan| {
        assert_eq!(entries(&plan, Holder::Partition(1)), Some(2));
        let mut one = [Mapping::default(); 1];
        assert_eq!(
            map(&plan, Holder::Partition(1), &mut one).unwrap_err(),
            MapError::Capacity { needed: 2 }
        );
        assert_eq!(
            map(&plan, Holder::Monitor, &mut one).unwrap_err(),
            MapError::NotAPartition
        );
        assert_eq!(entries(&plan, Holder::Monitor), None);
        assert_eq!(entries(&plan, Holder::Partition(9)), None);
    });
}

#[test]
fn the_checker_notices_each_kind_of_wrong_table() {
    // The checker is a test oracle. Violations are seen on
    // tables made wrong on purpose.
    let (m, a) = plain(2);
    with_plan(&m, a, |plan| {
        let mut one = [Mapping::default(); 1];
        let mut two = [Mapping::default(); 1];
        let good_one = map(&plan, Holder::Partition(1), &mut one).unwrap().maps()[0];
        let good_two = map(&plan, Holder::Partition(2), &mut two).unwrap().maps()[0];
        let check = |a: Mapping, b: Mapping| {
            let (x, y) = ([a], [b]);
            let tables = [table(&plan, 1, &x), table(&plan, 2, &y)];
            check_tables(&plan, &tables)
        };
        assert_eq!(check(good_one, good_two), Ok(()));
        let mut wrong = good_one;
        wrong.access = Access(3);
        assert_eq!(check(wrong, good_two), Err(MapViolation::Permission));
        let mut wrong = good_one;
        wrong.host.end -= 4096;
        assert_eq!(check(wrong, good_two), Err(MapViolation::Incomplete));
        let mut wrong = good_one;
        wrong.host = good_two.host;
        assert_eq!(check(wrong, good_two), Err(MapViolation::OutsideClaim));
        let mut wrong = good_one;
        wrong.guest = HOLE.start;
        assert_eq!(check(wrong, good_two), Err(MapViolation::GuestLayout));
        let mut wrong = good_two;
        wrong.host = good_one.host;
        let (x, y) = ([good_one], [wrong]);
        let shared = [table(&plan, 1, &x), table(&plan, 2, &y)];
        assert_eq!(check_tables(&plan, &shared[..1]), Ok(()));
        assert!(check_tables(&plan, &shared).is_err());
    });
}

/// A table over given mappings, as a monitor with a defect might build one.
fn table<'t, 'i>(plan: &ValidatedPlan<'i>, k: u32, maps: &'t [Mapping]) -> Table<'t, 'i> {
    let devices = plan.claim(Holder::Partition(k)).unwrap().devices();
    Table::unchecked_for_tests(Holder::Partition(k), maps, devices)
}

#[test]
fn memory_beyond_the_guest_space_is_refused() {
    let m = Machine {
        memory: vec![Extent::new(0, GUEST_LIMIT + 4 * GIB)],
        ..Machine::simple()
    };
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        // Fits only because the hole is not counted: one byte too many.
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(GIB, GIB + GUEST_LIMIT - HOLE.bytes())],
            &[],
        ),
        assignment(
            Holder::Partition(2),
            &[2],
            &[Extent::new(GUEST_LIMIT + GIB, GUEST_LIMIT + GIB + 4096)],
            &[],
        ),
    ];
    with_plan(&m, a, |plan| {
        assert_eq!(entries(&plan, Holder::Partition(1)), Some(2));
        let mut buffer = [Mapping::default(); 2];
        let t = map(&plan, Holder::Partition(1), &mut buffer).unwrap();
        assert_eq!(t.maps()[1].guest_end(), GUEST_LIMIT);
        assert_eq!(entries(&plan, Holder::Partition(2)), Some(1));
    });
    let a = vec![
        assignment(Holder::Monitor, &[0], &[Extent::new(MIB, 2 * MIB)], &[]),
        assignment(
            Holder::Partition(1),
            &[1],
            &[Extent::new(GIB, GIB + GUEST_LIMIT - HOLE.bytes() + 4096)],
            &[],
        ),
    ];
    with_plan(&m, a, |plan| {
        assert_eq!(entries(&plan, Holder::Partition(1)), None);
        let mut buffer = [Mapping::default(); 2];
        assert_eq!(
            map(&plan, Holder::Partition(1), &mut buffer).unwrap_err(),
            MapError::GuestSpace
        );
    });
}

#[test]
fn permissions_beyond_the_mapping_are_denied() {
    let (m, a) = plain(1);
    with_plan(&m, a, |plan| {
        let mut buffer = [Mapping::default(); 1];
        let t = map(&plan, Holder::Partition(1), &mut buffer).unwrap();
        assert_eq!(t.translate(0, Access(8)), Translation::Denied);
        assert_eq!(
            t.translate(0, Access::RAM),
            Translation::Host(t.maps()[0].host.start)
        );
        assert_eq!(
            t.translate(4096, Access::NONE),
            Translation::Host(t.maps()[0].host.start + 4096)
        );
    });
}
