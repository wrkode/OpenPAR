// SPDX-License-Identifier: Apache-2.0
//! The handover contract. Round trips, corruption, staleness, and each
//! structural refusal, on synthetic plans.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::authorization::{BootId, Part, PlanId};
use openpar_native_model::handover::{Resource as R, *};
use openpar_native_model::scope::{Containment, Parts};

const ID: PlanId = PlanId(0x0a11);
const BOOT: BootId = BootId(0xb007);

fn sample(then: impl FnOnce(Block)) {
    let m = Machine {
        cards: 3,
        core_domains: vec![Some(1), Some(7), Some(7), Some(8), None],
        card_domains: vec![Some(8), Some(7), None],
        ..Machine::simple()
    };
    let a = vec![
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
            &[3, 4],
            &[Extent::new(12 * MIB, 16 * MIB), Extent::new(GIB, 2 * GIB)],
            &[card(1), card(3)],
        ),
    ];
    with_plan(&m, a, |plan| then(prepare(&plan, ID, BOOT)));
}

/// Re-encodes after a change, so that the digest is right and only the
/// structural checks can refuse it.
fn tampered(b: &Block, change: impl FnOnce(&mut Block)) -> Result<Block, HandoverError> {
    let mut c = b.clone();
    change(&mut c);
    decode(&encode(&c), ID, BOOT)
}

#[test]
fn a_prepared_block_survives_the_round_trip() {
    sample(|b| {
        assert_eq!(b.holders.len(), 4);
        assert_eq!(b.holders[0].part, None);
        assert_eq!(decode(&encode(&b), ID, BOOT), Ok(b.clone()));
        // The scope table: shared domain, unknown domain, monitor, absent.
        assert_eq!(
            b.containment(R::Core(1)),
            Containment::Partitions(Parts(0b011))
        );
        assert_eq!(b.containment(R::Device(card(3))), Containment::Unknown);
        assert_eq!(b.containment(R::Core(0)), Containment::MonitorIntegrity);
        assert_eq!(
            b.containment(R::Core(7)),
            Containment::Unknown,
            "not in the table"
        );
    });
}

#[test]
fn any_corrupted_or_shortened_block_is_refused() {
    sample(|b| {
        let bytes = encode(&b);
        for at in 0..bytes.len() {
            for bit in [1u8, 0x80] {
                let mut c = bytes.clone();
                c[at] ^= bit;
                assert!(decode(&c, ID, BOOT).is_err(), "byte {at}");
            }
        }
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len], ID, BOOT).is_err(), "length {len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode(&longer, ID, BOOT).is_err());
        // Extra bytes with a correct digest: refused for the layout.
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body.push(0);
        let digest = openpar_digest::Digest::of(&body);
        body.extend_from_slice(&digest.0);
        assert_eq!(decode(&body, ID, BOOT), Err(HandoverError::Trailing));
    });
}

#[test]
fn a_block_for_another_plan_or_boot_is_stale() {
    sample(|b| {
        let bytes = encode(&b);
        assert_eq!(decode(&bytes, PlanId(1), BOOT), Err(HandoverError::Binding));
        assert_eq!(decode(&bytes, ID, BootId(1)), Err(HandoverError::Binding));
    });
}

#[test]
fn each_structural_fault_has_its_refusal() {
    use HandoverError::*;
    sample(|b| {
        assert_eq!(tampered(&b, |c| c.version = 2), Err(Version));
        // Missing: an entry removed.
        assert_eq!(
            tampered(&b, |c| {
                c.scope.remove(1);
            }),
            Err(ScopeIncomplete)
        );
        // Contradictory: the same resource twice.
        assert_eq!(
            tampered(&b, |c| {
                let e = c.scope[1];
                c.scope.insert(1, (e.0, Containment::Unknown));
            }),
            Err(ScopeContradictory)
        );
        assert_eq!(tampered(&b, |c| c.scope.swap(0, 1)), Err(ScopeOrder));
        // A monitor resource called local; a partition's scope without itself;
        // a partition that does not exist; an entry for nobody's resource.
        assert_eq!(
            tampered(&b, |c| c.scope[0].1 = Containment::Partitions(Parts(1))),
            Err(ScopeInconsistent)
        );
        assert_eq!(
            tampered(&b, |c| c.scope[1].1 = Containment::Partitions(Parts(0b100))),
            Err(ScopeInconsistent)
        );
        assert_eq!(
            tampered(&b, |c| c.scope[1].1 =
                Containment::Partitions(Parts(0b1001))),
            Err(ScopeInconsistent)
        );
        assert_eq!(
            tampered(&b, |c| {
                c.scope.push((R::Core(99), Containment::Unknown));
                c.scope.sort_by_key(|e| e.0);
            }),
            Err(ScopeInconsistent)
        );
        // Holders out of order, a second monitor, a partition without memory.
        assert_eq!(tampered(&b, |c| c.holders.swap(1, 2)), Err(Holders));
        assert_eq!(tampered(&b, |c| c.holders[1].part = None), Err(Holders));
        assert_eq!(
            tampered(&b, |c| {
                c.holders[1].extents = 0;
                c.holders[2].extents += 1;
            }),
            Err(Holders)
        );
        assert_eq!(tampered(&b, |c| c.holders[3].devices += 1), Err(Ranges));
        assert_eq!(tampered(&b, |c| c.map.reverse()), Err(Map));
        // A widening of a local scope that stays consistent is accepted: the
        // monitor checks structure, not the boot stage's judgement.
        assert!(tampered(&b, |c| c.scope[1].1 = Containment::Unknown).is_ok());
    });
}

#[test]
fn random_plans_round_trip() {
    let mut rng = Rng(0x4e31_5000);
    for _ in 0..100 {
        let partitions = 1 + rng.below(4) as u32;
        let (m, a) = random(&mut rng, partitions);
        with_plan(&m, a, |plan| {
            let b = prepare(&plan, ID, BOOT);
            assert_eq!(decode(&encode(&b), ID, BOOT), Ok(b.clone()));
            // Unknown domains everywhere: nothing local in the table.
            assert!(b
                .scope
                .iter()
                .all(|(_, c)| !matches!(c, Containment::Partitions(_))));
        });
    }
}

#[test]
fn resources_move_only_as_the_design_allows() {
    use openpar_native_model::handover::Owner as O;
    use openpar_native_model::handover::Stage as S;
    let (a, b) = (Part(0), Part(1));
    let owners = [
        O::Firmware,
        O::BootStage,
        O::Monitor,
        O::Partition(a),
        O::Partition(b),
        O::Withdrawn(a),
        O::Withdrawn(b),
        O::Unassigned,
    ];
    let stages = [S::BootStage, S::Handover, S::Runtime, S::Reconfiguration];
    let mut allowed = vec![];
    for s in stages {
        for f in owners {
            for t in owners {
                if may_transfer(f, t, s) {
                    allowed.push((s, f, t));
                }
            }
        }
    }
    for &(s, f, t) in &allowed {
        // Nothing ever goes back to firmware or the boot stage after handover.
        assert!(!matches!(t, O::Firmware) && (t != O::BootStage || s == S::BootStage));
        // At run time a partition's resource only ever becomes withdrawn, for
        // that partition; never another partition's, never the monitor's.
        if s == S::Runtime {
            assert!(matches!((f, t), (O::Partition(p), O::Withdrawn(q)) if p == q));
        }
        // Withdrawn resources return only by reconfiguration.
        if matches!(f, O::Withdrawn(_)) {
            assert_eq!(s, S::Reconfiguration);
        }
        // The monitor's resources never change hands after handover.
        assert!(f != O::Monitor && (t != O::Monitor || s == S::Handover));
    }
    assert_eq!(allowed.iter().filter(|(s, ..)| *s == S::Runtime).count(), 2);
}
