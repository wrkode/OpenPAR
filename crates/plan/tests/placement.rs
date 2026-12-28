// SPDX-License-Identifier: Apache-2.0
//! Placement rules with known answers, on two nodes with two cores and eight
//! pages each.
use openpar_core::*;
use openpar_plan::*;

const PAGE: u64 = 4096;

fn place(requests: Vec<Request>) -> Result<Allocation, Vec<Finding>> {
    let mut cpus: Vec<_> = (0..4)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            socket: SocketId(0),
            node: NodeId(n / 2),
            kind: CoreKind::Uniform,
        })
        .collect();
    let mut memory = [0, 1].map(|n| Memory {
        extent: Extent::new(u64::from(n) * 8 * PAGE, u64::from(n + 1) * 8 * PAGE),
        node: NodeId(n),
    });
    let mut nodes = [NodeId(0), NodeId(1)];
    let mut core_table = [Core::default(); 4];
    let inventory = RawInventory {
        platform: "p",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut [],
        core_table: &mut core_table,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"))
    .unwrap();
    let intent = Intent {
        monitor: MonitorCpu::Resident,
        requests,
    };
    allocate(&inventory, &intent)
}
fn monitor() -> Request {
    Request {
        holder: Holder::Monitor,
        cores: Cores::Exact(vec![]),
        memory: Bytes::Size(PAGE),
        devices: vec![],
        wants: Wants::default(),
    }
}
fn part(id: u32, cores: Cores, pages: u64, locality: Locality) -> Request {
    Request {
        holder: Holder::Partition(id),
        cores,
        memory: Bytes::Size(pages * PAGE),
        devices: vec![],
        wants: Wants {
            locality,
            ..Wants::default()
        },
    }
}
fn exact(cores: &[u32]) -> Cores {
    Cores::Exact(cores.iter().copied().map(CoreId).collect())
}
fn cores_of(a: &Allocation, id: u32) -> Vec<u32> {
    let of = |x: &&Assignment| x.holder == Holder::Partition(id);
    let found = a.assignments.iter().find(of).unwrap();
    found.cores.iter().map(|c| c.0).collect()
}
fn pages_of(a: &Allocation, id: u32) -> Vec<(u64, u64)> {
    let of = |x: &&Assignment| x.holder == Holder::Partition(id);
    let found = a.assignments.iter().find(of).unwrap();
    let pages = |e: &Extent| (e.start / PAGE, e.end / PAGE);
    found.memory.iter().map(pages).collect()
}

#[test]
fn an_exact_core_fixes_the_node_of_the_rest() {
    let a = place(vec![
        monitor(),
        part(1, exact(&[3]), 4, Locality::SingleNode),
    ])
    .unwrap();
    assert_eq!(pages_of(&a, 1), [(8, 12)]);
}
#[test]
fn requests_with_a_fixed_node_go_first() {
    // Partition 1 fits on either node. Served first, it would take node 0 and
    // leave too little there for partition 2, which cannot go elsewhere.
    let a = place(vec![
        monitor(),
        part(1, Cores::Count(1), 6, Locality::SingleNode),
        part(2, exact(&[0]), 7, Locality::SingleNode),
    ])
    .unwrap();
    assert_eq!(pages_of(&a, 2), [(0, 7)]);
    assert_eq!(pages_of(&a, 1), [(8, 14)]);
    assert_eq!(cores_of(&a, 1), [2]);
}
#[test]
fn counted_cores_avoid_exact_ones() {
    let a = place(vec![
        monitor(),
        part(1, Cores::Count(2), 1, Locality::Any),
        part(2, exact(&[0, 2]), 1, Locality::Any),
    ])
    .unwrap();
    assert_eq!(cores_of(&a, 1), [1, 3]);
}
#[test]
fn one_extent_is_preferred_and_several_are_used_if_needed() {
    let a = place(vec![
        part(1, Cores::Count(1), 5, Locality::Any),
        part(2, Cores::Count(1), 6, Locality::Any),
        monitor(),
    ])
    .unwrap();
    // After the monitor and partition 1, node 0 has two pages left.
    assert_eq!(pages_of(&a, 1), [(1, 6)]);
    assert_eq!(pages_of(&a, 2), [(8, 14)]);
    let a = place(vec![monitor(), part(1, Cores::Count(1), 10, Locality::Any)]).unwrap();
    assert_eq!(pages_of(&a, 1), [(1, 11)], "touching extents are joined");
}
#[test]
fn refusals_name_the_shortage() {
    let holder = Holder::Partition(1);
    let pool = Pool::default();
    let node = Some(NodeId(1));
    let refused = |r| place(vec![monitor(), r]).unwrap_err();
    assert_eq!(
        refused(part(1, Cores::Count(5), 1, Locality::Any)),
        [Finding::CoresExhausted {
            pool,
            wanted: 5,
            available: 4
        }]
    );
    assert_eq!(
        refused(part(1, Cores::Count(1), 9, Locality::Node(NodeId(1)))),
        [Finding::MemoryExhausted {
            pool: Pool { node, ..pool },
            wanted: 9 * PAGE,
            available: 8 * PAGE
        }]
    );
    assert_eq!(
        refused(part(1, Cores::Count(3), 1, Locality::SingleNode)),
        [Finding::NoNodeLargeEnough {
            holder,
            cores: 3,
            bytes: PAGE
        }]
    );
}
#[test]
fn kept_reasons_are_bounded_and_show_that_some_are_missing() {
    let mut kept = vec![];
    for n in 0..MAX_REASONS {
        keep(&mut kept, n);
    }
    assert_eq!(kept.len(), MAX_REASONS);
    for n in 0..5_000 {
        keep(&mut kept, n);
    }
    assert_eq!(kept.len(), MAX_REASONS + 1);
}
/// Cutting claims out of many pieces of free memory costs the square of them.
#[test]
fn the_search_pays_for_free_memory() {
    const PIECES: u64 = 200;
    let mut memory: Vec<_> = (0..PIECES)
        .map(|n| Memory {
            extent: Extent::new(2 * n * PAGE, (2 * n + 1) * PAGE),
            node: NodeId(0),
        })
        .collect();
    let (mut nodes, mut cpus) = ([NodeId(0)], [Cpu::default()]);
    let mut core_table = [Core::default()];
    let inventory = RawInventory {
        platform: "p",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"))
    .unwrap();
    let intent = Intent {
        monitor: MonitorCpu::Resident,
        requests: vec![monitor(), part(1, Cores::Count(1), 1, Locality::Any)],
    };
    let run = |work| {
        let mut budget = Budget { work, reasons: 9 };
        propose(&inventory, &intent, &mut budget).map(|_| work - budget.work)
    };
    let used = run(Budget::DEFAULT.work).unwrap();
    assert!(used >= PIECES * PIECES, "{used}");
    assert_eq!(run(used), Ok(used));
    assert_eq!(run(used - 1), Err(vec![Finding::BudgetExhausted]));
}
