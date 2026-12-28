// SPDX-License-Identifier: Apache-2.0
//! Normalization and consistency of untrusted inventories.
use openpar_core::*;

#[derive(Clone)]
struct Given {
    granule: u64,
    smt: Smt,
    nodes: Vec<u32>,
    /// Processor, core, socket, node.
    cpus: Vec<(u32, u32, u32, u32)>,
    memory: Vec<(u64, u64, u32)>,
    reserved: Vec<(u64, u64, ReservedKind)>,
}

fn base() -> Given {
    Given {
        granule: 4096,
        smt: Smt::On,
        nodes: vec![0, 1],
        cpus: vec![(0, 0, 0, 0), (1, 1, 1, 1), (2, 0, 0, 0), (3, 1, 1, 1)],
        memory: vec![(0, 0x10000, 0), (0x10000, 0x20000, 1)],
        reserved: vec![],
    }
}

fn on<R>(g: Given, then: impl FnOnce(&Inventory) -> R) -> Result<R, Vec<Finding>> {
    let mut nodes: Vec<_> = g.nodes.iter().copied().map(NodeId).collect();
    let mut cpus: Vec<_> = g
        .cpus
        .iter()
        .map(|&(id, core, socket, node)| Cpu {
            id: CpuId(id),
            core: CoreId(core),
            socket: SocketId(socket),
            node: NodeId(node),
            kind: CoreKind::Uniform,
        })
        .collect();
    let mut memory: Vec<_> = g
        .memory
        .iter()
        .map(|&(a, b, node)| Memory {
            extent: Extent::new(a, b),
            node: NodeId(node),
        })
        .collect();
    let mut reserved: Vec<_> = g
        .reserved
        .iter()
        .map(|&(a, b, kind)| Reserved {
            extent: Extent::new(a, b),
            kind,
        })
        .collect();
    let mut core_table = vec![Core::default(); cpus.len()];
    let mut findings = vec![];
    let raw = RawInventory {
        platform: "p",
        granule: g.granule,
        smt: g.smt,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut reserved,
        core_table: &mut core_table,
        ..RawInventory::default()
    };
    let inventory = raw.normalize(&mut |f| findings.push(f));
    assert_eq!(inventory.is_some(), findings.is_empty());
    inventory.map(|i| then(&i)).ok_or(findings)
}
fn refused(change: impl FnOnce(&mut Given)) -> Vec<Finding> {
    let mut g = base();
    change(&mut g);
    on(g, |_| ()).unwrap_err()
}

#[test]
fn siblings_belong_to_their_core() {
    on(base(), |i| {
        assert_eq!(i.cores().len(), 2);
        assert_eq!(i.core(CoreId(0)).unwrap().threads, 2);
        let ids: Vec<_> = i.siblings(CoreId(1)).iter().map(|c| c.id.0).collect();
        assert_eq!(ids, [1, 3]);
        assert!(i.siblings(CoreId(7)).is_empty());
    })
    .unwrap();
}
#[test]
fn more_than_128_cores_and_extreme_identifiers() {
    let mut g = base();
    g.cpus = (0..4096).map(|n| (n, n * 1_000_003, 0, 0)).collect();
    g.cpus.push((u32::MAX, u32::MAX, 0, 0));
    on(g, |i| {
        assert_eq!(i.cores().len(), 4097);
        assert!(i.core(CoreId(u32::MAX)).is_some());
        assert!(i.core(CoreId(128 * 1_000_003)).is_some());
        assert!(i.core(CoreId(128)).is_none());
    })
    .unwrap();
}
#[test]
fn empty_inventory() {
    assert_eq!(refused(|g| g.cpus.clear()), [Finding::CpusMissing]);
    assert_eq!(refused(|g| g.memory.clear()), [Finding::MemoryMissing]);
}
#[test]
fn contradictory_topology() {
    assert_eq!(
        refused(|g| g.cpus[2].2 = 1),
        [Finding::TopologyAmbiguous {
            core: CoreId(0),
            first: CpuId(0),
            second: CpuId(2)
        }]
    );
    assert_eq!(
        refused(|g| g.cpus[2].0 = 0),
        [Finding::CpuDuplicate { cpu: CpuId(0) }]
    );
    assert_eq!(
        refused(|g| g.smt = Smt::Off),
        [
            Finding::SmtContradiction { core: CoreId(0) },
            Finding::SmtContradiction { core: CoreId(1) }
        ]
    );
    assert_eq!(refused(|g| g.smt = Smt::Unknown), [Finding::SmtUnknown]);
}
#[test]
fn unknown_nodes() {
    let found = refused(|g| g.nodes = vec![0, 0]);
    let codes: Vec<_> = found.iter().map(Finding::code).collect();
    assert_eq!(
        codes,
        [
            "E_NODE_DUPLICATE",
            "E_CPU_NODE_UNKNOWN",
            "E_CPU_NODE_UNKNOWN",
            "E_MEMORY_NODE_UNKNOWN"
        ]
    );
}
#[test]
fn overlapping_usable_extents() {
    let pair = |first: (u64, u64), second: (u64, u64)| {
        [Finding::MemoryOverlap {
            first: Extent::new(first.0, first.1),
            second: Extent::new(second.0, second.1),
        }]
    };
    let with = |m: &[(u64, u64, u32)]| refused(|g| g.memory = m.to_vec());
    // Partial, nested, identical, and not between list neighbors.
    let want = pair((0, 0x5000), (0x4000, 0x8000));
    assert_eq!(with(&[(0, 0x5000, 0), (0x4000, 0x8000, 0)]), want);
    assert_eq!(with(&[(0x4000, 0x8000, 0), (0, 0x5000, 0)]), want);
    assert_eq!(
        with(&[(0, 0x8000, 0), (0x1000, 0x2000, 1)]),
        pair((0, 0x8000), (0x1000, 0x2000))
    );
    assert_eq!(
        with(&[(0, 0x8000, 0), (0, 0x8000, 0)]),
        pair((0, 0x8000), (0, 0x8000))
    );
    assert_eq!(
        with(&[(0, 0x9000, 0), (0x1000, 0x2000, 0), (0x8000, 0xa000, 0)]).len(),
        2
    );
}
#[test]
fn invalid_extents_and_granule() {
    for (a, b) in [(1, 0x1000), (0, 0xfff), (0x2000, 0x1000), (0x1000, 0x1000)] {
        let extent = Extent::new(a, b);
        assert_eq!(
            refused(|g| g.memory = vec![(a, b, 0)]),
            [Finding::ExtentInvalid { extent }]
        );
        assert_eq!(
            refused(|g| g.reserved = vec![(a, b, ReservedKind::Other)]),
            [Finding::ExtentInvalid { extent }]
        );
    }
    for granule in [0, 3, 4095] {
        assert_eq!(
            refused(|g| g.granule = granule),
            [Finding::GranuleInvalid { granule }]
        );
    }
}
#[test]
fn short_core_table_is_refused() {
    let mut cpus = [Cpu::default(); 2];
    let mut found = vec![];
    let raw = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::On,
        nodes: &mut [NodeId(0)],
        cpus: &mut cpus,
        memory: &mut [],
        reserved: &mut [],
        core_table: &mut [Core::default(); 1],
        ..RawInventory::default()
    };
    assert!(raw.normalize(&mut |f| found.push(f)).is_none());
    assert_eq!(
        found,
        [Finding::BufferTooSmall {
            needed: 2,
            given: 1
        }]
    );
}
/// Touching extents on one node are now one extent, so two
/// descriptions of the same memory give the same answer.
#[test]
fn equivalent_descriptions_normalize_to_the_same_inventory() {
    let mut whole = base();
    whole.memory = vec![(0, 0x8000, 0), (0x8000, 0x10000, 1)];
    whole.reserved = vec![(0x1000, 0x4000, ReservedKind::Firmware)];
    let mut split = whole.clone();
    split.memory = vec![
        (0x8000, 0x10000, 1),
        (0x3000, 0x8000, 0),
        (0, 0x1000, 0),
        (0x1000, 0x3000, 0),
    ];
    // One pair overlaps and one only touches.
    split.reserved = vec![
        (0x3000, 0x4000, ReservedKind::Firmware),
        (0x2000, 0x3000, ReservedKind::Firmware),
        (0x1000, 0x3000, ReservedKind::Firmware),
    ];
    split.cpus.reverse();
    split.nodes.reverse();
    on(whole, |a| on(split, |b| assert_eq!(a, b)).unwrap()).unwrap();
}
#[test]
fn reservations_may_overlap_and_keep_their_reason() {
    let mut g = base();
    g.reserved = vec![
        (0x2000, 0x5000, ReservedKind::DeviceDma),
        (0x1000, 0x3000, ReservedKind::Firmware),
        (0x90000, 0xa0000, ReservedKind::Device),
    ];
    on(g, |i| {
        assert_eq!(i.reserved().len(), 3);
        let mut free = vec![];
        i.available(&mut |m| free.push((m.extent.start, m.extent.end, m.node.0)));
        assert_eq!(
            free,
            [(0, 0x1000, 0), (0x5000, 0x10000, 0), (0x10000, 0x20000, 1)]
        );
    })
    .unwrap();
}
#[test]
fn kinds_are_given_for_all_cores_or_for_none() {
    let with = |kinds: [CoreKind; 2]| {
        let mut cpus = [0, 1].map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            kind: kinds[n as usize],
            ..Cpu::default()
        });
        let mut found = vec![];
        RawInventory {
            platform: "p",
            granule: 4096,
            smt: Smt::Off,
            nodes: &mut [NodeId(0)],
            cpus: &mut cpus,
            memory: &mut [Memory {
                extent: Extent::new(0, 0x10000),
                node: NodeId(0),
            }],
            core_table: &mut [Core::default(); 2],
            ..RawInventory::default()
        }
        .normalize(&mut |f| found.push(f));
        found
    };
    use CoreKind::{Efficiency, Performance, Uniform};
    assert!(with([Performance, Efficiency]).is_empty());
    assert!(with([Uniform, Uniform]).is_empty());
    for special in [Performance, Efficiency] {
        assert_eq!(with([Uniform, special]), [Finding::CoreKindsMixed]);
    }
}
