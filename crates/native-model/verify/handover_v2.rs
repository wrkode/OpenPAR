// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs for handover contract version 2: the placement's
//! arithmetic for every base and entry, and the disjointness check exact for
//! any three extents.
use crate::handover_v2::*;
use openpar_core::Extent;

/// For every base and entry: the placement exists exactly when its footprint
/// does not overflow, and then its four areas are non-empty, in order,
/// disjoint and inside the footprint.
#[kani::proof]
fn placement_stays_inside_its_footprint() {
    let (base, entry): (u64, u64) = (kani::any(), kani::any());
    match placement(base, entry) {
        None => assert!(base.checked_add(FOOTPRINT).is_none()),
        Some(p) => {
            let end = base.checked_add(FOOTPRINT).unwrap();
            for e in [p.image, p.stack, p.block, p.heap] {
                assert!(base <= e.start && e.start < e.end && e.end <= end);
            }
            assert!(p.image.start == base && p.heap.end == end);
            assert!(p.image.end <= p.stack.start);
            assert!(p.stack.end <= p.block.start);
            assert!(p.block.end <= p.heap.start);
            assert!(p.entry == entry);
        }
    }
}

/// `disjoint` answers exactly whether no two non-empty extents of three
/// share a byte, whatever their order.
#[kani::proof]
#[kani::unwind(6)]
fn disjointness_is_exact_for_three_extents() {
    let e = [
        Extent::new(kani::any(), kani::any()),
        Extent::new(kani::any(), kani::any()),
        Extent::new(kani::any(), kani::any()),
    ];
    let meet = |a: Extent, b: Extent| {
        a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end
    };
    let want = !(meet(e[0], e[1]) || meet(e[0], e[2]) || meet(e[1], e[2]));
    assert!(disjoint(&e) == want);
}
