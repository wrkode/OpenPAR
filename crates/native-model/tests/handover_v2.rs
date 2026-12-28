// SPDX-License-Identifier: Apache-2.0
//! Handover contract version 2. Round trip; every refusal of
//! `check` and `decode`; normalization of the memory map and its consistency
//! with the final allocation state; version 1 refused.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::authorization::{BootId, Part, PlanId};
use openpar_native_model::handover::{self, HandoverError};
use openpar_native_model::handover_v2::{MapKind as K, *};

const ID: PlanId = PlanId(0x0a11);
const BOOT: BootId = BootId(0x5eed_0001);
const BASE: u64 = 32 * MIB;
const STARTUP: u64 = 0x8000;

fn map() -> Vec<(K, Extent)> {
    vec![
        (K::Usable, Extent::new(0, STARTUP)),
        (K::Loader, Extent::new(STARTUP, STARTUP + PAGE)),
        (K::Reserved, Extent::new(STARTUP + PAGE, MIB)),
        (K::Usable, Extent::new(MIB, BASE)),
        (K::Loader, Extent::new(BASE, 48 * MIB)),
        (K::Usable, Extent::new(48 * MIB, GIB)),
        (K::Reserved, Extent::new(GIB, GIB + MIB)),
    ]
}

fn sample(then: impl FnOnce(Block)) {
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
            &[card(1)],
        ),
    ];
    let m = Machine {
        cards: 1,
        ..Machine::simple()
    };
    with_plan(&m, a, |plan| {
        then(prepare(
            &plan,
            ID,
            BOOT,
            [1; 32],
            [2; 32],
            placement(BASE, BASE + 0x1000).unwrap(),
            STARTUP,
            0,
            0xfee0_0000,
            false,
            map(),
        ))
    });
}

fn expect(b: &Block) -> Expect {
    Expect {
        boot: b.boot,
        placement: b.placement,
    }
}

/// Re-encodes after a change, so that the digest is right and only the
/// checks can refuse it.
fn tampered(b: &Block, change: impl FnOnce(&mut Block)) -> Result<Block, Error> {
    let mut c = b.clone();
    change(&mut c);
    decode(&encode(&c), &expect(&c))
}

#[test]
fn a_prepared_block_survives_the_round_trip() {
    sample(|b| {
        assert_eq!(b.version, 2);
        assert_eq!(check(&b), Ok(()));
        assert_eq!(decode(&encode(&b), &expect(&b)), Ok(b.clone()));
        assert_eq!(b.holders.len(), 3);
        assert_eq!(b.cores, vec![0, 1, 2, 3]);
    });
}

#[test]
fn identities_are_separate_and_mandatory() {
    sample(|b| {
        // Another boot instance of the same media and plan: same plan and
        // artifact identities, a different boot identity, both valid.
        let again = Block {
            boot: BootId(0x5eed_0002),
            ..b.clone()
        };
        assert_eq!(check(&again), Ok(()));
        assert_eq!(
            (again.plan, again.manifest, again.image),
            (b.plan, b.manifest, b.image)
        );
        assert_ne!(encode(&again), encode(&b));
        for change in [
            (|c: &mut Block| c.plan = PlanId(0)) as fn(&mut Block),
            |c| c.boot = BootId(0),
            |c| c.boot = BootId(u64::MAX),
            |c| c.manifest = [0; 32],
            |c| c.image = [0; 32],
        ] {
            assert_eq!(tampered(&b, change), Err(Error::Identity));
        }
    });
}

#[test]
fn the_monitor_binds_the_block_to_what_it_knows() {
    sample(|b| {
        let bytes = encode(&b);
        let other = Expect {
            boot: BootId(0x5eed_0002),
            ..expect(&b)
        };
        assert_eq!(decode(&bytes, &other), Err(Error::Binding));
        // A boot instance one bit apart, as one of the emulated experiments hands over.
        let near = Expect {
            boot: BootId(b.boot.0 ^ 1),
            ..expect(&b)
        };
        assert_eq!(decode(&bytes, &near), Err(Error::Binding));
        // The same image, another entry point: built differently.
        let mut entry = expect(&b);
        entry.placement.entry += 16;
        assert_eq!(decode(&bytes, &entry), Err(Error::Placement));
        let elsewhere = Expect {
            placement: placement(BASE + 8 * MIB, BASE + 8 * MIB + 0x1000).unwrap(),
            ..expect(&b)
        };
        assert_eq!(decode(&bytes, &elsewhere), Err(Error::Placement));
    });
}

#[test]
fn corruption_truncation_and_other_versions_are_refused() {
    sample(|b| {
        let bytes = encode(&b);
        let e = expect(&b);
        for at in [0, 9, 20, 100, bytes.len() / 2, bytes.len() - 1] {
            let mut c = bytes.clone();
            c[at] ^= 1;
            assert!(decode(&c, &e).is_err(), "byte {at}");
        }
        for len in [0, 8, 10, 40, bytes.len() - 32, bytes.len() - 1] {
            assert!(decode(&bytes[..len], &e).is_err(), "length {len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode(&longer, &e).is_err());
        // Exact outcomes: a body cut short, bytes left over, a wrong digest.
        assert_eq!(decode(&bytes[..9], &e), Err(Error::Truncated));
        assert_eq!(decode(&bytes[..20], &e), Err(Error::Truncated));
        let mut flipped = bytes.clone();
        flipped[40] ^= 1;
        assert_eq!(decode(&flipped, &e), Err(Error::Digest));
        let resealed = |mut raw: Vec<u8>| {
            let body = raw.len() - 32;
            let digest = openpar_digest::Digest::of(&raw[..body]).0;
            raw[body..].copy_from_slice(&digest);
            raw
        };
        let mut extra = bytes[..bytes.len() - 32].to_vec();
        extra.extend_from_slice(&[0; 33]);
        assert_eq!(decode(&resealed(extra), &e), Err(Error::Trailing));
        let short = bytes[..bytes.len() - 33].to_vec();
        let mut short = short;
        short.extend_from_slice(&[0; 32]);
        assert_eq!(decode(&resealed(short), &e), Err(Error::Truncated));
        // Version 1, and a version 2 magic with another version number.
        with_plan(
            &Machine::simple(),
            vec![
                assignment(Holder::Monitor, &[0], &[Extent::new(BASE, 48 * MIB)], &[]),
                assignment(
                    Holder::Partition(1),
                    &[1],
                    &[Extent::new(64 * MIB, 128 * MIB)],
                    &[],
                ),
            ],
            |plan| {
                let v1 = handover::encode(&handover::prepare(&plan, ID, BOOT));
                assert_eq!(decode(&v1, &e), Err(Error::Version));
            },
        );
        let mut v3 = bytes.clone();
        v3[8] = 3;
        assert_eq!(decode(&v3, &e), Err(Error::Version));
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(decode(&magic, &e), Err(Error::BadMagic));
        // An undefined value, with a correct digest.
        let mut x2apic = b.clone();
        x2apic.x2apic = true;
        let mut raw = encode(&x2apic);
        let flag = 10 + 16 + 64 + 16 + 8 + 48 + 8 + 4 + 8;
        assert_eq!(raw[flag], 1);
        raw[flag] = 2;
        let body = raw.len() - 32;
        let digest = openpar_digest::Digest::of(&raw[..body]).0;
        raw[body..].copy_from_slice(&digest);
        assert_eq!(decode(&raw, &e), Err(Error::Value));
    });
}

#[test]
fn version_1_structure_checks_still_apply() {
    sample(|b| {
        assert_eq!(
            tampered(&b, |c| c.holders[1].part = Some(Part(5))),
            Err(Error::Structure(HandoverError::Holders))
        );
        assert_eq!(
            tampered(&b, |c| c.holders[1].cores += 1),
            Err(Error::Structure(HandoverError::Ranges))
        );
        assert_eq!(
            tampered(&b, |c| {
                c.scope.pop();
            }),
            Err(Error::Structure(HandoverError::ScopeIncomplete))
        );
    });
}

#[test]
fn ownership_bounds_and_overlap_are_checked() {
    sample(|b| {
        assert_eq!(
            tampered(&b, |c| c.memory[1] = Extent::new(64 * MIB, 64 * MIB)),
            Err(Error::Bounds)
        );
        assert_eq!(
            tampered(&b, |c| c.memory[1] = Extent::new(64 * MIB + 1, 128 * MIB)),
            Err(Error::Bounds)
        );
        assert_eq!(
            tampered(&b, |c| c.memory[2] = Extent::new(100 * MIB, 192 * MIB)),
            Err(Error::Overlap)
        );
        // A partition's memory inside the monitor's.
        assert_eq!(
            tampered(&b, |c| c.memory[1] = Extent::new(40 * MIB, 128 * MIB)),
            Err(Error::Overlap)
        );
        // One core twice, in two holders' ranges: version 1's scope check
        // already refuses it (one scope entry per resource), so version 2's
        // own duplicate check is defence in depth and has no deliberate fault.
        assert_eq!(
            tampered(&b, |c| {
                c.cores[1] = 2;
                c.scope.retain(|(r, _)| *r != handover::Resource::Core(1));
            }),
            Err(Error::Structure(HandoverError::ScopeInconsistent))
        );
    });
}

#[test]
fn the_map_must_be_sorted_disjoint_and_normalized() {
    sample(|b| {
        assert_eq!(tampered(&b, |c| c.map.swap(0, 1)), Err(Error::Map));
        assert_eq!(
            tampered(&b, |c| c.map[3].1 = Extent::new(MIB - PAGE, BASE)),
            Err(Error::Map)
        );
        // Two adjacent entries of one kind: not normalized.
        assert_eq!(
            tampered(&b, |c| {
                c.map[5] = (K::Usable, Extent::new(48 * MIB, 512 * MIB));
                c.map.insert(6, (K::Usable, Extent::new(512 * MIB, GIB)));
            }),
            Err(Error::Map)
        );
        assert_eq!(
            tampered(&b, |c| c.map[0].1 = Extent::new(1, STARTUP)),
            Err(Error::Map)
        );
    });
}

#[test]
fn placement_is_the_contracts_and_inside_the_monitor() {
    sample(|b| {
        assert_eq!(
            tampered(&b, |c| c.placement.stack.end += PAGE),
            Err(Error::Placement)
        );
        assert_eq!(
            tampered(&b, |c| c.placement.entry = BASE + IMAGE_SIZE),
            Err(Error::Placement)
        );
        assert_eq!(
            tampered(&b, |c| c.placement =
                placement(BASE + 12 * MIB, BASE + 12 * MIB).unwrap()),
            Err(Error::Placement)
        );
        assert_eq!(
            tampered(&b, |c| c.placement = placement(BASE + 1, BASE + 1).unwrap()),
            Err(Error::Placement)
        );
        assert!(placement(u64::MAX - MIB, 0).is_none());
    });
}

#[test]
fn the_map_must_agree_with_who_holds_what() {
    sample(|b| {
        // The monitor's memory free in the map: not allocated for it.
        assert_eq!(
            tampered(&b, |c| {
                c.map[3].1.end = 48 * MIB;
                c.map.remove(4);
                c.map[4].1.start = 48 * MIB;
                let merged = Extent::new(MIB, GIB);
                c.map.splice(3..5, [(K::Usable, merged)]);
            }),
            Err(Error::MapInconsistent)
        );
        // A partition's memory allocated to the boot stage.
        assert_eq!(
            tampered(&b, |c| {
                c.map.splice(
                    5..6,
                    [
                        (K::Usable, Extent::new(48 * MIB, 100 * MIB)),
                        (K::Loader, Extent::new(100 * MIB, 101 * MIB)),
                        (K::Usable, Extent::new(101 * MIB, GIB)),
                    ],
                );
            }),
            Err(Error::MapInconsistent)
        );
    });
}

#[test]
fn the_startup_page_is_below_1_mib_and_nobody_elses() {
    sample(|b| {
        for (page, want) in [
            (0, Error::Startup),
            (STARTUP + 1, Error::Startup),
            (MIB, Error::Startup),
            (MIB - PAGE / 2, Error::Startup),
            (0x9000, Error::MapInconsistent),
        ] {
            assert_eq!(tampered(&b, |c| c.startup = page), Err(want), "{page:#x}");
        }
        // The monitor itself holding the page.
        assert_eq!(
            tampered(&b, |c| {
                c.memory.insert(0, Extent::new(0, 0x10000));
                c.holders[0].extents += 1;
            }),
            Err(Error::Startup)
        );
    });
}

/// The end of the start-up page is computed without wrapping. A page
/// at the top of the address space used to have the end 0, which passed the
/// limit, every disjointness check and the map check, and the block was
/// accepted. Every page whose end does not fit, or lies above the limit, is
/// refused as a start-up page.
#[test]
fn the_startup_page_does_not_wrap() {
    sample(|b| {
        for page in [!(PAGE - 1), (1 << 63) & !(PAGE - 1), u64::MAX - PAGE + 1] {
            assert_eq!(
                tampered(&b, |c| c.startup = page),
                Err(Error::Startup),
                "{page:#x}"
            );
        }
        // The last page below the limit is a start-up page; the next is not.
        let last = MIB - PAGE;
        assert_ne!(tampered(&b, |c| c.startup = last), Err(Error::Startup));
        assert_eq!(tampered(&b, |c| c.startup = MIB), Err(Error::Startup));
    });
}

/// The monitor writes the local APIC's registers at the base the
/// block gives, through its identity map of the first 4 GiB. A base above
/// 4 GiB, or one inside memory somebody holds, the start-up page, or memory
/// the map gives to the loader or as usable, is refused: a valid block cannot
/// steer device writes into memory.
#[test]
fn the_local_apic_page_is_below_4_gib_and_is_not_memory() {
    sample(|b| {
        let refused = [
            // Above the identity map, at its edge, and at the top.
            1 << 32,
            (1 << 32) - PAGE / 2,
            !(PAGE - 1),
            // The monitor's memory, its image, a partition's memory.
            BASE,
            47 * MIB,
            64 * MIB,
            128 * MIB + PAGE,
            // The start-up page.
            STARTUP,
            // Usable and loader memory nobody holds.
            0x1000,
            MIB,
            200 * MIB,
        ];
        for base in refused {
            assert_eq!(
                tampered(&b, |c| c.lapic_base = base),
                Err(Error::Processor),
                "{base:#x}"
            );
        }
        // Reserved by the map, or not in the map at all, below 4 GiB.
        for base in [GIB, STARTUP + PAGE, 0xfee0_0000, (1 << 32) - PAGE] {
            assert_eq!(
                tampered(&b, |c| c.lapic_base = base).map(|_| ()),
                Ok(()),
                "{base:#x}"
            );
        }
    });
}

#[test]
fn the_bootstrap_processor_and_local_apic_are_the_monitors() {
    sample(|b| {
        assert_eq!(tampered(&b, |c| c.bsp = 1), Err(Error::Processor));
        assert_eq!(tampered(&b, |c| c.bsp = 9), Err(Error::Processor));
        assert_eq!(tampered(&b, |c| c.lapic_base = 0), Err(Error::Processor));
        assert_eq!(
            tampered(&b, |c| c.lapic_base = 0xfee0_0010),
            Err(Error::Processor)
        );
    });
}

#[test]
fn normalization_merges_kinds_and_refuses_overlap() {
    // Conventional, boot services data and code merge into usable; loader
    // code and data into loader; anything else is reserved.
    let raw = [
        (7, 0, 8),
        (4, 0x8000, 1),
        (3, 0x9000, 7),
        (2, 0x10000, 16),
        (1, 0x20000, 16),
        (0, 0x30000, 16),
        (11, 0x40000, 1),
        (9, 0x41000, 1),
    ];
    assert_eq!(
        normalize(&raw),
        Some(vec![
            (K::Usable, Extent::new(0, 0x10000)),
            (K::Loader, Extent::new(0x10000, 0x30000)),
            (K::Reserved, Extent::new(0x30000, 0x42000)),
        ])
    );
    // Order does not matter.
    let mut reversed = raw;
    reversed.reverse();
    assert_eq!(normalize(&reversed), normalize(&raw));
    assert_eq!(normalize(&[(7, 0, 8), (7, 0x7000, 1)]), None);
    assert_eq!(normalize(&[(7, 0x100, 1)]), None);
    assert_eq!(normalize(&[(7, 0, 0)]), None);
    assert_eq!(normalize(&[(7, u64::MAX - 4095, 2)]), None);
}

#[test]
fn the_map_of_the_successful_attempt_must_equal_the_blocks() {
    let raw = [(7, 0, 16), (2, 0x10000, 16), (0, 0x20000, 1)];
    let block = normalize(&raw).unwrap();
    // Firmware allocated boot services data from free memory meanwhile, as
    // a retry may see: the normalized map is the same.
    let retry = [
        (7, 0, 4),
        (4, 0x4000, 2),
        (7, 0x6000, 10),
        (2, 0x10000, 16),
        (0, 0x20000, 1),
    ];
    assert!(map_consistent(&block, &retry));
    // Loader memory changed (an allocation after the block was prepared).
    let more = [(7, 0, 15), (2, 0xf000, 17), (0, 0x20000, 1)];
    assert!(!map_consistent(&block, &more));
    // Reserved memory changed; an unreadable map.
    assert!(!map_consistent(
        &block,
        &[(7, 0, 16), (2, 0x10000, 16), (0, 0x20000, 2)]
    ));
    assert!(!map_consistent(&block, &[(7, 0, 16), (7, 0, 1)]));
}

#[test]
fn disjointness_is_exact() {
    let e = Extent::new;
    assert!(disjoint(&[]));
    assert!(disjoint(&[e(0, 4), e(4, 8)]));
    assert!(!disjoint(&[e(0, 5), e(4, 8)]));
    assert!(!disjoint(&[e(4, 8), e(0, 5)]));
    assert!(disjoint(&[e(4, 8), e(5, 5), e(0, 4)]));
    assert!(!disjoint(&[e(0, 10), e(2, 3)]));
}
