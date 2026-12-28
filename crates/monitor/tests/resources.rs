// SPDX-License-Identifier: Apache-2.0
//! Late processor initialization, as a host model over interleavings.
//!
//! The bootstrap processor runs a fixed program of memory writes and start
//! signals. Each of three other processors reads its initialization resource
//! (its stack) once, at any point after its own start signal: before the next
//! write, after the next processor was prepared, or after everything, when the
//! bootstrap processor has moved on. Every such schedule is enumerated, and
//! memory is replayed along it, so what a processor reads depends on when it
//! reads. A design passes if, in every schedule, every processor reads its own
//! stack.
//!
//! What this establishes: the *design* of the correction (a table complete
//! before the first signal, never changed, and looked up by the processor's
//! own identity with `bringup::slot`) is correct over every interleaving of
//! this model, and a shared-field design and three plausible mistakes are not.
//! What it does not establish: that the assembly trampoline implements the
//! design (that rests on inspection of `arch/mod.rs`), anything about true
//! parallelism or weak memory ordering, or that the identities processors
//! report are true and unique (assumed).
use openpar_native_model::bringup::slot;
use std::collections::BTreeSet;

/// The stacks of processors 1 to 3. Zero is memory nobody wrote.
const STACKS: [u64; 3] = [10, 20, 30];
const IDS: [u32; 3] = [1, 2, 3];

/// Memory cells the designs use: a shared stack field, a shared target, a
/// table of three entries, and a counter of arrivals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cell {
    Field,
    Table(usize),
    Arrivals,
}
const CELLS: usize = 5;
fn index(c: Cell) -> usize {
    match c {
        Cell::Field => 0,
        Cell::Table(i) => 1 + i,
        Cell::Arrivals => 4,
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Write(Cell, u64),
    /// The start signal of processor `i` (0-based).
    Signal(usize),
}

/// How a started processor finds its stack. It may read and update memory,
/// as one indivisible step.
type Read = fn(processor: usize, memory: &mut [u64; CELLS]) -> u64;

struct Design {
    name: &'static str,
    bootstrap: Vec<Op>,
    read: Read,
}

/// A shared-field design: one shared field,
/// rewritten before each signal; a processor reads whatever is there.
fn shared_field() -> Design {
    let mut bootstrap = vec![];
    for (i, &s) in STACKS.iter().enumerate() {
        bootstrap.push(Op::Write(Cell::Field, s));
        bootstrap.push(Op::Signal(i));
    }
    Design {
        name: "shared field",
        bootstrap,
        read: |_, m| m[index(Cell::Field)],
    }
}

/// The design in use: every entry written before the
/// first signal and never again; each processor looks up its own identity.
fn identity_table() -> Design {
    let mut bootstrap: Vec<Op> = (0..3)
        .map(|i| Op::Write(Cell::Table(i), STACKS[i]))
        .collect();
    bootstrap.extend((0..3).map(Op::Signal));
    Design {
        name: "identity table",
        bootstrap,
        read: |p, m| match slot(&IDS, IDS[p]) {
            Some(at) => m[index(Cell::Table(at))],
            None => 0,
        },
    }
}

/// Mistake: each entry written only after its own signal.
fn entry_after_signal() -> Design {
    let mut bootstrap = vec![];
    for (i, &s) in STACKS.iter().enumerate() {
        bootstrap.push(Op::Signal(i));
        bootstrap.push(Op::Write(Cell::Table(i), s));
    }
    Design {
        name: "entry after its signal",
        bootstrap,
        read: identity_table().read,
    }
}

/// Mistake: the table is complete, but every processor uses one slot.
fn one_slot() -> Design {
    Design {
        name: "one slot",
        read: |_, m| m[index(Cell::Table(0))],
        ..identity_table()
    }
}

/// Mistake: the table is complete, but a processor takes the next entry in
/// the order of arrival instead of looking up its identity.
fn arrival_order() -> Design {
    Design {
        name: "arrival order",
        read: |_, m| {
            let at = m[index(Cell::Arrivals)] as usize;
            m[index(Cell::Arrivals)] += 1;
            m.get(index(Cell::Table(at.min(2)))).copied().unwrap_or(0)
        },
        ..identity_table()
    }
}

/// One schedule: after how many bootstrap operations each processor reads,
/// and the order of the reads that fall at the same point.
type Schedule = Vec<Event>;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Bootstrap(usize),
    Read(usize),
}

/// Every interleaving of the bootstrap program with one read by each
/// processor, where a processor reads only after its own signal.
fn schedules(bootstrap: &[Op]) -> Vec<Schedule> {
    fn go(
        bootstrap: &[Op],
        next: usize,
        signalled: &mut [bool; 3],
        read: &mut [bool; 3],
        now: &mut Schedule,
        all: &mut Vec<Schedule>,
    ) {
        if next == bootstrap.len() && read.iter().all(|&r| r) {
            all.push(now.clone());
            return;
        }
        if next < bootstrap.len() {
            let was = *signalled;
            if let Op::Signal(i) = bootstrap[next] {
                signalled[i] = true;
            }
            now.push(Event::Bootstrap(next));
            go(bootstrap, next + 1, signalled, read, now, all);
            now.pop();
            *signalled = was;
        }
        for p in 0..3 {
            if signalled[p] && !read[p] {
                read[p] = true;
                now.push(Event::Read(p));
                go(bootstrap, next, signalled, read, now, all);
                now.pop();
                read[p] = false;
            }
        }
    }
    let mut all = vec![];
    go(
        bootstrap,
        0,
        &mut [false; 3],
        &mut [false; 3],
        &mut vec![],
        &mut all,
    );
    all
}

/// Replays memory along a schedule; what each processor read.
fn replay(d: &Design, schedule: &Schedule) -> [u64; 3] {
    let mut memory = [0u64; CELLS];
    let mut got = [0; 3];
    for &e in schedule {
        match e {
            Event::Bootstrap(n) => {
                if let Op::Write(c, v) = d.bootstrap[n] {
                    memory[index(c)] = v;
                }
            }
            Event::Read(p) => got[p] = (d.read)(p, &mut memory),
        }
    }
    got
}

fn violations(d: &Design) -> Vec<(Schedule, [u64; 3])> {
    schedules(&d.bootstrap)
        .into_iter()
        .map(|s| {
            let got = replay(d, &s);
            (s, got)
        })
        .filter(|(_, got)| *got != STACKS)
        .collect()
}

/// The model depends on timing: schedules exist in which a processor reads
/// after the bootstrap processor prepared a later processor, and in which the
/// reads come in an order other than the signals'. Without these, the tests
/// below would show nothing about lateness.
#[test]
fn the_schedules_include_late_and_reordered_reads() {
    let d = shared_field();
    let all = schedules(&d.bootstrap);
    // Six operations and three reads, each after its own signal.
    assert_eq!(all.len(), 28);
    let late = all.iter().any(|s| {
        let read0 = s.iter().position(|&e| e == Event::Read(0)).unwrap();
        let prepared1 = s.iter().position(|&e| e == Event::Bootstrap(2)).unwrap();
        read0 > prepared1
    });
    assert!(late);
    let reordered = all.iter().any(|s| {
        let reads: Vec<_> = s.iter().filter(|e| matches!(e, Event::Read(_))).collect();
        reads != [&Event::Read(0), &Event::Read(1), &Event::Read(2)]
    });
    assert!(reordered);
    // Different schedules give different results for the shared field: what
    // a processor reads depends on when it reads.
    let results: BTreeSet<[u64; 3]> = all.iter().map(|s| replay(&d, s)).collect();
    assert!(results.len() > 1, "{results:?}");
}

/// The shared-field design is rejected: a late processor takes another's stack.
#[test]
fn the_shared_field_lets_a_late_processor_take_another_processors_stack() {
    let bad = violations(&shared_field());
    assert!(!bad.is_empty());
    // Processor 1 reads after processor 2 was prepared, and runs on processor
    // 2's stack, as processor 2 does.
    assert!(bad.iter().any(|(_, got)| *got == [20, 20, 30]));
}

/// The design in use gives every processor its own stack in every
/// schedule, and no two processors share one.
#[test]
fn identity_lookup_gives_every_processor_its_own_resources_in_every_interleaving() {
    let d = identity_table();
    assert_eq!(violations(&d), []);
    assert!(!schedules(&d.bootstrap).is_empty());
}

/// Each mistake a correction could make is rejected by the same check, so the
/// check depends on the property and not on the design under test.
#[test]
fn plausible_mistakes_are_rejected() {
    for d in [entry_after_signal(), one_slot(), arrival_order()] {
        assert!(!violations(&d).is_empty(), "{}", d.name);
    }
    // Arrival order is wrong only when processors arrive out of order: a
    // check over one schedule would not find it.
    let d = arrival_order();
    let all = schedules(&d.bootstrap);
    let bad = violations(&d).len();
    assert!(bad > 0 && bad < all.len());
}
