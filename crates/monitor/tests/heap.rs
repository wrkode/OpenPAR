// SPDX-License-Identifier: Apache-2.0
//! The monitor's heap shared by several processors, and
//! its exception path without the heap. Host tests of the safe logic the
//! privileged allocator and exception handler call.

use openpar_monitor::{exception_line, first, Attempt, Heap, EXCEPTION_LINE};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Barrier};

const START: u64 = 0x0200_0000;
const END: u64 = START + (4 << 20);

#[test]
fn the_heap_refuses_everything_until_it_is_set_up_once() {
    let h = Heap::new();
    assert_eq!(h.take(8, 8), None);
    assert_eq!(h.free(), 0);
    assert!(!h.init(0, END), "a start of 0 is not a heap");
    assert!(!h.init(END, START), "reversed");
    assert_eq!(h.take(8, 8), None);
    assert!(h.init(START, END));
    assert!(!h.init(START + 4096, END), "a second set-up is refused");
    assert_eq!(h.take(8, 8), Some(START));
    assert_eq!(h.free(), END - START - 8);
    assert_eq!(h.refused(), 2);
}

#[test]
fn exhaustion_is_refused_the_same_way_every_time_and_moves_nothing() {
    let h = Heap::new();
    assert!(h.init(START, START + 100));
    assert_eq!(h.take(96, 8), Some(START));
    for _ in 0..3 {
        assert_eq!(h.take(8, 8), None);
    }
    assert_eq!(h.take(4, 4), Some(START + 96), "what still fits is given");
    assert_eq!(h.take(1, 1), None);
    assert_eq!(h.take(0, 1), Some(START + 100), "an empty block at the end");
    assert_eq!(h.take(u64::MAX, 1), None, "no overflow");
    assert_eq!(h.take(1, 1 << 63), None, "no overflow in alignment");
    assert_eq!(h.take(8, 3), None, "alignment not a power of two");
    assert_eq!(h.free(), 0);
    assert_eq!(h.refused(), 7);
}

/// The race of a load-then-store allocator, made deterministic: two callers observe the same
/// start of the free part; one places its block; the other's attempt from
/// the stale observation must not be placed at the same address.
#[test]
fn a_caller_that_saw_a_stale_heap_is_not_given_the_same_block() {
    let h = Heap::new();
    assert!(h.init(START, END));
    let seen = START;
    assert_eq!(h.attempt(seen, 64, 16), Attempt::Placed(START));
    assert_eq!(h.attempt(seen, 64, 16), Attempt::Moved(START + 64));
    assert_eq!(h.attempt(START + 64, 64, 16), Attempt::Placed(START + 64));
}

/// Eight threads allocate at once, with sizes and alignments from a fixed
/// generator; every block is inside the heap, aligned and disjoint from every
/// other. With a separate load and store the same block is given twice.
#[test]
fn blocks_are_disjoint_for_concurrent_callers() {
    const THREADS: usize = 8;
    const EACH: usize = 10_000;
    let heap = Arc::new(Heap::new());
    assert!(heap.init(START, END));
    let gate = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            let (heap, gate) = (heap.clone(), gate.clone());
            std::thread::spawn(move || {
                let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ t as u64;
                let mut got = Vec::with_capacity(EACH);
                gate.wait();
                for _ in 0..EACH {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let size = 1 + (x % 48);
                    let align = 1u64 << ((x >> 8) % 5);
                    if let Some(start) = heap.take(size, align) {
                        got.push((start, size, align));
                    }
                }
                got
            })
        })
        .collect();
    let mut all: Vec<(u64, u64, u64)> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    assert_eq!(
        all.len(),
        THREADS * EACH,
        "the heap is large enough for all"
    );
    all.sort_unstable();
    for &(start, size, align) in &all {
        assert_eq!(start % align, 0);
        assert!(START <= start && start + size <= END);
    }
    for pair in all.windows(2) {
        let ((a, size, _), (b, _, _)) = (pair[0], pair[1]);
        assert!(a + size <= b, "blocks at {a:#x} and {b:#x} overlap");
    }
    assert_eq!(heap.refused(), 0);
}

#[test]
fn concurrent_exhaustion_gives_no_block_twice_and_none_outside() {
    const THREADS: usize = 8;
    let heap = Arc::new(Heap::new());
    assert!(heap.init(START, START + 64 * 1000));
    let gate = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            let (heap, gate) = (heap.clone(), gate.clone());
            std::thread::spawn(move || {
                gate.wait();
                (0..1000)
                    .filter_map(|_| heap.take(64, 64))
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut all: Vec<u64> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    all.sort_unstable();
    assert_eq!(all.len(), 1000, "exactly the blocks that fit");
    all.dedup();
    assert_eq!(all.len(), 1000, "none twice");
    assert_eq!(heap.refused(), 7000);
    assert_eq!(heap.free(), 0);
}

#[test]
fn the_exception_line_is_bounded_and_starts_as_before() {
    let mut buf = [0u8; EXCEPTION_LINE];
    assert_eq!(
        exception_line(6, 0, 0x0200_1234, 0, &mut buf),
        "monitor exception vector=6 error=0x0 rip=0x2001234 cr2=0x0"
    );
    let mut buf = [0u8; EXCEPTION_LINE];
    assert_eq!(
        exception_line(14, 0x2, 0xffff_8000_0000_0010, 0xdead_b000, &mut buf),
        "monitor exception vector=14 error=0x2 rip=0xffff800000000010 cr2=0xdeadb000"
    );
    for v in [0, 31, 255, u64::MAX] {
        let mut buf = [0u8; EXCEPTION_LINE];
        let line = exception_line(v, u64::MAX, u64::MAX, u64::MAX, &mut buf);
        assert!(line.starts_with(&format!("monitor exception vector={v} ")));
        assert!(line.ends_with(" cr2=0xffffffffffffffff"), "{line}");
        assert!(line.len() <= EXCEPTION_LINE);
    }
}

#[test]
fn only_the_first_exception_reports() {
    let flag = AtomicBool::new(false);
    assert!(first(&flag));
    assert!(!first(&flag), "a nested or second exception");
    assert!(!first(&flag));
}
