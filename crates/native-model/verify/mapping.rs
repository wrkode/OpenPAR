// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the mapping invariants for any two sorted, disjoint,
//! aligned host extents below 2^40, and every guest address.
use crate::mapping::*;
use openpar_core::{Extent, Holder};

const GRANULE: u64 = 4096;

fn any_claim() -> [Extent; 2] {
    let a = Extent::new(kani::any(), kani::any());
    let b = Extent::new(kani::any(), kani::any());
    kani::assume(a.is_valid(GRANULE) && b.is_valid(GRANULE));
    kani::assume(a.end <= b.start && b.end <= 1 << 40);
    [a, b]
}

/// M1, M2, M3, M6, M7 for the built mappings; M8 against the definition: the
/// guest address of a claimed byte is the count of claimed bytes below it,
/// moved past the hole.
#[kani::proof]
#[kani::unwind(6)]
fn layout_is_the_definition() {
    let claim = any_claim();
    let mut out = [Mapping::default(); 3];
    let mut n = 0;
    let built = layout(&claim, &mut |m| {
        if n < 3 {
            out[n] = m;
        }
        n += 1;
    });
    assert!(built.is_ok());
    assert!(n <= 3);
    let mut bytes = 0;
    for (i, m) in out[..n].iter().enumerate() {
        assert!(m.access == Access::RAM);
        assert!(m.host.is_valid(GRANULE));
        assert!(claim
            .iter()
            .any(|e| e.start <= m.host.start && m.host.end <= e.end));
        assert!(m.guest_end() <= HOLE.start || m.guest >= HOLE.end);
        if i + 1 < n {
            assert!(m.guest_end() <= out[i + 1].guest && m.host.end <= out[i + 1].host.start);
        }
        bytes += m.host.bytes();
    }
    assert!(bytes == claim[0].bytes() + claim[1].bytes());
    let table = Table {
        holder: Holder::Partition(1),
        maps: &out[..n],
        devices: &[],
    };
    let guest: u64 = kani::any();
    let rank = if guest >= HOLE.end {
        guest - HOLE.bytes()
    } else {
        guest
    };
    let want = if (HOLE.start..HOLE.end).contains(&guest) {
        None
    } else if rank < claim[0].bytes() {
        Some(claim[0].start + rank)
    } else if rank - claim[0].bytes() < claim[1].bytes() {
        Some(claim[1].start + rank - claim[0].bytes())
    } else {
        None
    };
    let got = match table.translate(guest, Access::RAM) {
        Translation::Host(h) => Some(h),
        _ => None,
    };
    assert!(got == want);
    assert!(table.translate(guest, Access(8)) != Translation::Host(0) || want == Some(0));
}
