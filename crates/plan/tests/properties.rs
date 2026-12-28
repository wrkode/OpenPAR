// SPDX-License-Identifier: Apache-2.0
//! Systematic checks without extra dependencies. A fixed-seed generator makes
//! small machines and plans, and a deliberately naive model that tracks every
//! core and page decides what the answer should be.
use openpar_core::*;
use openpar_plan::*;
use std::collections::{BTreeMap, BTreeSet};

const PAGE: u64 = 4096;

/// SplitMix64. Failures print the seed, which reproduces the case.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.roll(i as u64 + 1) as usize);
        }
    }
}

#[derive(Clone, Debug)]
struct Given {
    smt: Smt,
    nodes: Vec<NodeId>,
    cpus: Vec<Cpu>,
    memory: Vec<Memory>,
    reserved: Vec<Reserved>,
}

impl Given {
    fn on<R>(&self, then: impl FnOnce(&Inventory) -> R) -> Result<R, Vec<Finding>> {
        let mut g = self.clone();
        let mut core_table = vec![Core::default(); g.cpus.len()];
        let mut findings = vec![];
        let raw = RawInventory {
            platform: "p",
            granule: PAGE,
            smt: g.smt,
            nodes: &mut g.nodes,
            cpus: &mut g.cpus,
            memory: &mut g.memory,
            reserved: &mut g.reserved,
            core_table: &mut core_table,
            ..RawInventory::default()
        };
        let inventory = raw.normalize(&mut |f| findings.push(f));
        inventory.map(|i| then(&i)).ok_or(findings)
    }
    fn shuffled(&self, dice: &mut Dice) -> Self {
        let mut g = self.clone();
        dice.shuffle(&mut g.nodes);
        dice.shuffle(&mut g.cpus);
        dice.shuffle(&mut g.reserved);
        // Splitting an extent must not matter either.
        let mut split = vec![];
        for m in g.memory {
            let pages = m.extent.bytes() / PAGE;
            let at = m.extent.start + dice.roll(pages) * PAGE;
            for (a, b) in [(m.extent.start, at), (at, m.extent.end)] {
                if a < b {
                    let extent = Extent::new(a, b);
                    split.push(Memory { extent, ..m });
                }
            }
        }
        dice.shuffle(&mut split);
        g.memory = split;
        g
    }
}

fn local(locality: Locality) -> Wants {
    Wants {
        locality,
        ..Wants::default()
    }
}
fn pages(e: Extent) -> impl Iterator<Item = u64> {
    e.start / PAGE..e.end / PAGE
}

/// A consistent machine with sparse identifiers, uneven nodes and holes.
fn machine(dice: &mut Dice) -> Given {
    let nodes: Vec<_> = (0..1 + dice.roll(3))
        .map(|n| NodeId(n as u32 * 5))
        .collect();
    let threads = 1 + dice.roll(2);
    let cores = 1 + dice.roll(9);
    let mut cpus = vec![];
    for c in 0..cores {
        let node = nodes[dice.roll(nodes.len() as u64) as usize];
        let core = CoreId(c as u32 * 131 + dice.roll(100) as u32);
        for t in 0..threads {
            cpus.push(Cpu {
                id: CpuId((c + t * 1000) as u32),
                core,
                socket: SocketId(node.0),
                node,
                kind: CoreKind::Uniform,
            });
        }
    }
    let mut memory = vec![];
    let mut at = dice.roll(3);
    for _ in 0..1 + dice.roll(5) {
        let end = at + 1 + dice.roll(9);
        memory.push(Memory {
            extent: Extent::new(at * PAGE, end * PAGE),
            node: nodes[dice.roll(nodes.len() as u64) as usize],
        });
        at = end + dice.roll(3);
    }
    let reserved = (0..dice.roll(4))
        .map(|_| {
            let start = dice.roll(at + 2);
            Reserved {
                extent: Extent::new(start * PAGE, (start + 1 + dice.roll(4)) * PAGE),
                kind: [
                    ReservedKind::Firmware,
                    ReservedKind::DeviceDma,
                    ReservedKind::Device,
                ][dice.roll(3) as usize],
            }
        })
        .collect();
    Given {
        smt: if threads == 1 { Smt::Off } else { Smt::On },
        nodes,
        cpus,
        memory,
        reserved,
    }
}

/// Claims that are often right and often wrong.
fn guesses(dice: &mut Dice, g: &Given) -> Vec<Assignment> {
    let top = g.memory.iter().map(|m| m.extent.end / PAGE).max().unwrap();
    let mut holders = vec![Holder::Monitor, Holder::Partition(1)];
    for extra in [Holder::Partition(2), Holder::Held(0)] {
        if dice.roll(2) == 0 {
            holders.push(extra);
        }
    }
    let wrong = dice.roll(4) == 0;
    let mut free: Vec<CoreId> = g.cpus.iter().map(|c| c.core).collect();
    free.sort_unstable();
    free.dedup();
    let taken: BTreeSet<_> = g.reserved.iter().flat_map(|r| pages(r.extent)).collect();
    let mut open: Vec<u64> = g.memory.iter().flat_map(|m| pages(m.extent)).collect();
    open.retain(|p| !taken.contains(p));
    holders
        .into_iter()
        .map(|holder| {
            let mut cores = vec![];
            for _ in 0..1 + dice.roll(2) {
                let pick = dice.roll(free.len().max(1) as u64) as usize;
                match free.get(pick) {
                    Some(&c) if wrong => cores.push(c),
                    Some(_) => cores.push(free.remove(pick)),
                    None => {}
                }
            }
            if dice.roll(30) == 0 {
                cores.push(CoreId(999_999));
            }
            let mut memory = vec![];
            for _ in 0..1 + dice.roll(2) {
                if wrong || open.is_empty() {
                    let start = dice.roll(top + 1);
                    let end = start + 1 + dice.roll(3);
                    memory.push(Extent::new(start * PAGE, end * PAGE));
                } else {
                    let page = open.remove(dice.roll(open.len() as u64) as usize);
                    memory.push(Extent::new(page * PAGE, (page + 1) * PAGE));
                }
            }
            let locality = match dice.roll(6) {
                0 => Locality::SingleNode,
                1 => Locality::Node(g.nodes[0]),
                _ => Locality::Any,
            };
            Assignment {
                holder,
                cores,
                memory,
                devices: vec![],
                wants: Wants {
                    locality,
                    ..Wants::default()
                },
            }
        })
        .collect()
}

/// What each kind of finding covers, page by page and core by core.
#[derive(Debug, Default, PartialEq)]
struct Verdict {
    core_conflicts: BTreeSet<(CoreId, Holder, Holder)>,
    page_conflicts: BTreeSet<(u64, Holder, Holder)>,
    reserved: BTreeSet<(u64, Holder)>,
    unknown: BTreeSet<(CoreId, Holder)>,
    outside: BTreeSet<Holder>,
    repeated: BTreeSet<Holder>,
    far: BTreeSet<Holder>,
    incomplete: bool,
}

fn naive(g: &Given, plan: &[Assignment]) -> Verdict {
    let node_of_core: BTreeMap<_, _> = g.cpus.iter().map(|c| (c.core, c.node)).collect();
    let node_of_page: BTreeMap<_, _> = g
        .memory
        .iter()
        .flat_map(|m| pages(m.extent).map(|p| (p, m.node)))
        .collect();
    let reserved: BTreeSet<_> = g.reserved.iter().flat_map(|r| pages(r.extent)).collect();
    let mut v = Verdict::default();
    for a in plan {
        let h = a.holder;
        v.incomplete |= a.cores.is_empty() && (h != Holder::Held(0) || a.memory.is_empty());
        let mut seen = BTreeSet::new();
        let mut nodes = BTreeSet::new();
        for &c in &a.cores {
            if !seen.insert(c) {
                v.repeated.insert(h);
            }
            match node_of_core.get(&c) {
                Some(&n) => drop(nodes.insert(n)),
                None => drop(v.unknown.insert((c, h))),
            }
        }
        let mut seen = BTreeSet::new();
        for p in a.memory.iter().flat_map(|&e| pages(e)) {
            if !seen.insert(p) {
                v.repeated.insert(h);
            }
            match node_of_page.get(&p) {
                Some(&n) => drop(nodes.insert(n)),
                None => drop(v.outside.insert(h)),
            }
            if reserved.contains(&p) {
                v.reserved.insert((p, h));
            }
        }
        let far = match a.wants.locality {
            Locality::Any => false,
            Locality::SingleNode => nodes.len() > 1,
            Locality::Node(n) => nodes.iter().any(|&m| m != n),
        };
        if far {
            v.far.insert(h);
        }
        for b in plan.iter().filter(|b| b.holder < h) {
            for &c in a.cores.iter().filter(|c| b.cores.contains(c)) {
                v.core_conflicts.insert((c, b.holder, h));
            }
            let theirs: BTreeSet<_> = b.memory.iter().flat_map(|&e| pages(e)).collect();
            for p in a.memory.iter().flat_map(|&e| pages(e)) {
                if theirs.contains(&p) {
                    v.page_conflicts.insert((p, b.holder, h));
                }
            }
        }
    }
    v
}

fn summarize(findings: &[Finding]) -> Verdict {
    let mut v = Verdict::default();
    for f in findings {
        match *f {
            Finding::CoreConflict {
                core,
                first,
                second,
            } => drop(v.core_conflicts.insert((core, first, second))),
            Finding::MemoryConflict {
                extent,
                first,
                second,
            } => v
                .page_conflicts
                .extend(pages(extent).map(|p| (p, first, second))),
            Finding::MemoryReserved { holder, extent, .. } => {
                v.reserved.extend(pages(extent).map(|p| (p, holder)));
            }
            Finding::CoreUnknown { holder, core } => drop(v.unknown.insert((core, holder))),
            Finding::MemoryOutside { holder, .. } => drop(v.outside.insert(holder)),
            Finding::CoreRepeated { holder, .. } | Finding::MemoryRepeated { holder, .. } => {
                v.repeated.insert(holder);
            }
            Finding::LocalityBroken { holder, .. } => drop(v.far.insert(holder)),
            Finding::CoresNotClaimed { .. } => v.incomplete = true,
            other => panic!("unexpected {other}"),
        }
    }
    v
}

#[test]
fn validator_agrees_with_the_naive_model() {
    let (mut accepted, mut rejected) = (0, 0);
    for seed in 0..40_000 {
        let mut dice = Dice(seed);
        let g = machine(&mut dice);
        let mut plan = guesses(&mut dice, &g);
        let want = naive(&g, &plan);
        let run = |g: &Given, assignments: Vec<Assignment>| {
            let a = Allocation {
                monitor: MonitorCpu::Dedicated,
                assignments,
            };
            g.on(|i| a.validate(i, |v| v.account())).unwrap()
        };
        let first = run(&g, plan.clone());
        let found = first.clone().err().unwrap_or_default();
        assert_eq!(summarize(&found), want, "seed {seed}\n{g:?}\n{plan:?}");
        assert_eq!(first.is_ok(), want == Verdict::default(), "seed {seed}");
        if let Ok(a) = first {
            accepted += 1;
            let owned: BTreeSet<_> = plan.iter().flat_map(|a| &a.cores).collect();
            assert_eq!(a.cores_unassigned, a.cores_total - owned.len() as u64);
        } else {
            rejected += 1;
        }
        // Same findings, in the same order, for any order of the same input.
        dice.shuffle(&mut plan);
        for a in &mut plan {
            dice.shuffle(&mut a.cores);
            dice.shuffle(&mut a.memory);
        }
        let again = run(&g.shuffled(&mut dice), plan);
        assert_eq!(again, first, "seed {seed}");
    }
    // The generator has to exercise both answers for this to mean anything.
    assert!(
        accepted > 2_000 && rejected > 2_000,
        "{accepted} {rejected}"
    );
}

#[test]
fn allocator_keeps_its_promises_for_any_input_order() {
    let (mut placed, mut refused) = (0, 0);
    for seed in 0..40_000 {
        let mut dice = Dice(seed);
        let g = machine(&mut dice);
        let mut requests = vec![];
        for holder in [
            Holder::Monitor,
            Holder::Partition(1),
            Holder::Partition(2),
            Holder::Held(0),
        ] {
            requests.push(Request {
                holder,
                cores: match dice.roll(5) {
                    0 => Cores::Exact(vec![g.cpus[0].core]),
                    n => Cores::Count(1 + n / 3),
                },
                memory: Bytes::Size((1 + dice.roll(6)) * PAGE),
                devices: vec![],
                wants: local(match dice.roll(3) {
                    0 => Locality::Any,
                    1 => Locality::SingleNode,
                    _ => Locality::Node(g.nodes[dice.roll(g.nodes.len() as u64) as usize]),
                }),
            });
        }
        let intent = Intent {
            monitor: MonitorCpu::Dedicated,
            requests,
        };
        let first = g.on(|i| allocate(i, &intent)).unwrap();
        let mut other = intent.clone();
        dice.shuffle(&mut other.requests);
        let again = g.shuffled(&mut dice).on(|i| allocate(i, &other)).unwrap();
        assert_eq!(again, first, "seed {seed}");
        match first {
            Err(findings) => {
                refused += 1;
                assert!(!findings.is_empty());
            }
            Ok(a) => {
                placed += 1;
                // Judged by the naive model, not by the code under test.
                assert_eq!(naive(&g, &a.assignments), Verdict::default(), "seed {seed}");
                for (r, got) in intent.requests.iter().zip(&a.assignments) {
                    assert_eq!(r.holder, got.holder);
                    assert_eq!(r.wants, got.wants);
                    match &r.cores {
                        Cores::Count(n) => assert_eq!(got.cores.len() as u64, *n),
                        Cores::Exact(c) => assert_eq!(&got.cores, c),
                    }
                    let bytes: u64 = got.memory.iter().map(|e| e.bytes()).sum();
                    assert_eq!(r.memory, Bytes::Size(bytes));
                }
            }
        }
    }
    assert!(placed > 2_000 && refused > 2_000, "{placed} {refused}");
}

/// A refusal has to be justified. Without locality wishes the greedy search
/// cannot get stuck, so it may refuse only what does not fit at all. Part of
/// the memory is named exactly, on pages that are known to be free.
#[test]
fn allocator_refuses_only_what_does_not_fit() {
    let (mut placed, mut refused) = (0, 0);
    for seed in 0..40_000 {
        let mut dice = Dice(seed);
        let g = machine(&mut dice);
        let taken: BTreeSet<_> = g.reserved.iter().flat_map(|r| pages(r.extent)).collect();
        let mut open: Vec<u64> = g.memory.iter().flat_map(|m| pages(m.extent)).collect();
        open.retain(|p| !taken.contains(p));
        let cores: BTreeSet<_> = g.cpus.iter().map(|c| c.core).collect();
        let (free_cores, free_pages) = (cores.len() as u64, open.len() as u64);
        let (mut want_cores, mut want_pages) = (0, 0);
        let mut requests = vec![];
        for n in 0..1 + dice.roll(4) {
            let count = 1 + dice.roll(3);
            want_cores += count;
            let memory = if dice.roll(3) == 0 && !open.is_empty() {
                let page = open.remove(dice.roll(open.len() as u64) as usize);
                want_pages += 1;
                Bytes::Exact(vec![Extent::new(page * PAGE, (page + 1) * PAGE)])
            } else {
                let size = 1 + dice.roll(8);
                want_pages += size;
                Bytes::Size(size * PAGE)
            };
            requests.push(Request {
                holder: if n == 0 {
                    Holder::Monitor
                } else {
                    Holder::Partition(n as u32)
                },
                cores: Cores::Count(count),
                memory,
                devices: vec![],
                wants: Wants::default(),
            });
        }
        requests.push(Request {
            holder: Holder::Partition(9),
            cores: Cores::Count(1),
            memory: Bytes::Size(PAGE),
            devices: vec![],
            wants: Wants::default(),
        });
        let fits = want_cores < free_cores && want_pages < free_pages;
        let intent = Intent {
            monitor: MonitorCpu::Dedicated,
            requests,
        };
        let result = g.on(|i| allocate(i, &intent)).unwrap();
        assert_eq!(result.is_ok(), fits, "seed {seed}");
        match result {
            Ok(a) => {
                placed += 1;
                assert_eq!(naive(&g, &a.assignments), Verdict::default(), "seed {seed}");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(placed > 2_000 && refused > 2_000, "{placed} {refused}");
}

/// Damaged machines: accepted exactly when an independent reading finds no
/// contradiction, and never with a panic.
#[test]
fn damaged_inventories_are_refused() {
    let (mut fine, mut bad) = (0, 0);
    for seed in 0..40_000 {
        let mut dice = Dice(seed);
        let mut g = machine(&mut dice);
        let n = dice.roll(g.cpus.len() as u64) as usize;
        let m = dice.roll(g.memory.len() as u64) as usize;
        match dice.roll(9) {
            0 => g.cpus[n].id = g.cpus[0].id,
            1 => g.cpus[n].core = g.cpus[0].core,
            2 => g.cpus[n].node = NodeId(77),
            3 => g.cpus[n].socket = SocketId(88),
            4 => g.memory[m].extent.end += dice.roll(4) * PAGE,
            5 => g.memory[m].extent.start += dice.roll(3) * 2048,
            6 => g.memory[m].node = NodeId(dice.roll(12) as u32),
            7 => g.nodes.push(g.nodes[0]),
            _ => {}
        }
        let ids: BTreeSet<_> = g.cpus.iter().map(|c| c.id).collect();
        let places: BTreeSet<_> = g.cpus.iter().map(|c| (c.core, c.socket, c.node)).collect();
        let cores: BTreeSet<_> = g.cpus.iter().map(|c| c.core).collect();
        let known: BTreeSet<_> = g.nodes.iter().copied().collect();
        let mut owned = BTreeSet::new();
        let sane = ids.len() == g.cpus.len()
            && places.len() == cores.len()
            && known.len() == g.nodes.len()
            && g.cpus.iter().all(|c| known.contains(&c.node))
            && g.memory.iter().all(|m| known.contains(&m.node))
            && (g.smt == Smt::On || cores.len() == g.cpus.len())
            && g.memory.iter().all(|m| {
                m.extent.start < m.extent.end
                    && m.extent.start % PAGE == 0
                    && m.extent.end % PAGE == 0
            })
            && g.memory
                .iter()
                .flat_map(|m| pages(m.extent))
                .all(|p| owned.insert(p));
        let result = g.on(|i| i.cores().len());
        assert_eq!(result.is_ok(), sane, "seed {seed}\n{g:?}");
        if let Ok(n) = result {
            fine += 1;
            assert_eq!(n, cores.len());
        } else {
            bad += 1;
            let mut h = g.clone();
            dice.shuffle(&mut h.cpus);
            dice.shuffle(&mut h.memory);
            dice.shuffle(&mut h.nodes);
            assert_eq!(h.on(|_| 0).unwrap_err(), g.on(|_| 0).unwrap_err());
        }
    }
    assert!(fine > 2_000 && bad > 2_000, "{fine} {bad}");
}
