// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs for `extent.rs` and the merge step of normalization, checked
//! by Kani. Compiled only under `cfg(kani)`, never into a program.
//!
//! Every harness states its bounds. Within them Kani checks all values, and
//! also that no arithmetic overflows and no index is out of range.
use crate::extent::{disjoint, free, nearby, touched};
use crate::{Extent, Memory, NodeId};

fn any_extent() -> Extent {
    Extent::new(kani::any(), kani::any())
}
fn holds(e: Extent, x: u64) -> bool {
    e.start <= x && x < e.end
}

/// An extent holds `start` and not `end`, so `[a, b)` and `[b, c)` share
/// nothing, and an empty or reversed extent holds nothing.
#[kani::proof]
fn half_open() {
    let (e, x) = (any_extent(), kani::any::<u64>());
    if holds(e, x) {
        assert!(e.start < e.end && x != e.end);
    }
    assert_eq!(e.bytes() == 0, e.start >= e.end);
    if e.start < e.end {
        assert!(holds(e, e.start) && !holds(e, e.end));
        assert_eq!(e.bytes(), e.end - e.start);
    }
}

/// `overlap` holds exactly the bytes that both hold, for all 64-bit values.
#[kani::proof]
fn overlap_is_the_intersection() {
    let (a, b, x) = (any_extent(), any_extent(), kani::any::<u64>());
    let both = a.overlap(b);
    assert_eq!(both, b.overlap(a));
    match both {
        Some(o) => {
            assert!(o.start < o.end);
            assert_eq!(holds(o, x), holds(a, x) && holds(b, x));
            assert!(o.bytes() <= a.bytes() && o.bytes() <= b.bytes());
        }
        None => {
            assert!(!(holds(a, x) && holds(b, x)));
        }
    }
}

/// Valid means non-empty and aligned to a granule that is a power of two.
#[kani::proof]
fn valid_extents() {
    let (e, shift) = (any_extent(), kani::any::<u32>());
    kani::assume(shift < 64);
    let granule = 1u64 << shift;
    if e.is_valid(granule) {
        assert!(e.start < e.end);
        assert!(e.start % granule == 0 && e.end % granule == 0);
        assert!(e.bytes() >= granule);
    }
}

const N: usize = 3;

fn sorted_disjoint_memory() -> [Memory; N] {
    let m: [Memory; N] = core::array::from_fn(|_| Memory {
        extent: any_extent(),
        node: NodeId(kani::any::<u8>().into()),
    });
    for i in 0..N {
        kani::assume(m[i].extent.start < m[i].extent.end);
        if i > 0 {
            kani::assume(m[i - 1].extent.end <= m[i].extent.start);
        }
    }
    m
}

/// `touched` returns exactly the pieces of sorted, disjoint memory that share a
/// byte with the extent. Up to three pieces.
#[kani::proof]
#[kani::unwind(5)]
fn touched_is_exact() {
    let memory = sorted_disjoint_memory();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let memory = &memory[..len];
    let e = any_extent();
    kani::assume(e.start < e.end);
    let got = touched(memory, e);
    for m in memory {
        let inside = got.iter().any(|g| g == m);
        assert_eq!(inside, m.extent.overlap(e).is_some());
    }
}

/// `nearby` never leaves out an extent that overlaps, whether or not the list
/// is known to be disjoint. Up to three extents, sorted.
#[kani::proof]
#[kani::unwind(5)]
fn nearby_misses_nothing() {
    let list: [Extent; N] = core::array::from_fn(|_| any_extent());
    let len: usize = kani::any();
    kani::assume(len <= N);
    let list = &list[..len];
    for w in list.windows(2) {
        kani::assume(w[0] <= w[1]);
    }
    let e = any_extent();
    let claimed_disjoint = disjoint(list);
    let got = nearby(list, claimed_disjoint, e);
    for o in list {
        if o.overlap(e).is_some() {
            assert!(got.iter().any(|g| g == o));
        }
    }
}

/// `disjoint` agrees with the definition: every extent non-empty and every
/// pair without a common byte.
#[kani::proof]
#[kani::unwind(5)]
fn disjoint_is_the_definition() {
    let list: [Extent; N] = core::array::from_fn(|_| any_extent());
    for w in list.windows(2) {
        kani::assume(w[0] <= w[1]);
    }
    let mut want = list.iter().all(|e| e.start < e.end);
    for i in 0..N {
        for j in i + 1..N {
            want &= list[i].overlap(list[j]).is_none();
        }
    }
    assert_eq!(disjoint(&list), want);
}

/// `free` visits every byte of memory that no blocker holds, once, in order,
/// with the node of its memory, and nothing else. Two pieces of memory and two
/// blockers, which may overlap, be empty or reach outside memory.
#[kani::proof]
#[kani::unwind(8)]
fn free_keeps_exactly_the_unblocked_bytes() {
    let all = sorted_disjoint_memory();
    let memory = &all[..2];
    let blockers: [Extent; 2] = core::array::from_fn(|_| any_extent());
    let x: u64 = kani::any();
    let mut seen = 0u32;
    let mut last_end = 0u64;
    let mut node = None;
    free(memory, blockers.iter().copied(), &mut |m: Memory| {
        assert!(m.extent.start < m.extent.end);
        assert!(m.extent.start >= last_end);
        last_end = m.extent.end;
        if holds(m.extent, x) {
            seen += 1;
            node = Some(m.node);
        }
    });
    let mine = memory.iter().find(|m| holds(m.extent, x));
    let blocked = blockers.iter().any(|b| holds(*b, x));
    let want = mine.is_some() && !blocked;
    assert_eq!(seen, u32::from(want));
    if want {
        assert_eq!(node, mine.map(|m| m.node));
    }
}

/// `free` does not depend on the order of the blockers.
#[kani::proof]
#[kani::unwind(8)]
fn free_ignores_the_order_of_blockers() {
    let all = sorted_disjoint_memory();
    let memory = &all[..2];
    let b: [Extent; 2] = core::array::from_fn(|_| any_extent());
    let mut one = [Memory::default(); 6];
    let mut other = [Memory::default(); 6];
    let (mut n, mut m) = (0, 0);
    free(memory, b.iter().copied(), &mut |p| {
        one[n] = p;
        n += 1;
    });
    free(memory, b.iter().rev().copied(), &mut |p| {
        other[m] = p;
        m += 1;
    });
    assert_eq!(n, m);
    assert_eq!(one, other);
}

/// Merging adjacent memory of one node, as normalization does, keeps every byte
/// and its node, and leaves no two neighbors that could still be joined. Up to
/// three sorted, disjoint pieces.
#[kani::proof]
#[kani::unwind(5)]
fn merging_memory_keeps_every_byte() {
    let before = sorted_disjoint_memory();
    let mut after = before;
    let kept = crate::inventory::merge_memory(&mut after);
    assert!(kept >= 1 && kept <= N);
    let after = &after[..kept];
    let x: u64 = kani::any();
    let was = before.iter().find(|m| holds(m.extent, x)).map(|m| m.node);
    let now = after.iter().find(|m| holds(m.extent, x)).map(|m| m.node);
    assert_eq!(was, now);
    for w in after.windows(2) {
        assert!(w[0].extent.end <= w[1].extent.start);
        assert!(!(w[0].node == w[1].node && w[0].extent.end == w[1].extent.start));
    }
}
