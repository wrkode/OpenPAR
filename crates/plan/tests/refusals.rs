// SPDX-License-Identifier: Apache-2.0
//! What a refusal claims. Small machines are searched completely, so it is
//! known whether a placement exists. "Proven" may be said only if none does.
use openpar_core::*;
use openpar_plan::*;
use std::collections::BTreeMap;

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
}

/// Two nodes, up to six cores. Every node has a power domain of its own.
#[derive(Debug)]
struct Small {
    /// Node, kind and power domain.
    cores: Vec<(u32, CoreKind, Option<u64>)>,
    pages: [u64; 2],
    nodes_known: bool,
}

#[derive(Clone, Copy, Debug)]
struct Ask {
    cores: u64,
    pages: u64,
    wants: Wants,
}

fn small(dice: &mut Dice) -> Small {
    let kinds = [CoreKind::Performance, CoreKind::Efficiency];
    let domains = 1 + dice.roll(3);
    let gaps = dice.roll(3) == 0;
    Small {
        cores: (0..2 + dice.roll(5))
            .map(|_| {
                let domain = if gaps && dice.roll(2) == 0 {
                    None
                } else {
                    Some(dice.roll(domains))
                };
                let kind = kinds[dice.roll(2) as usize];
                (dice.roll(2) as u32, kind, domain)
            })
            .collect(),
        pages: [1 + dice.roll(6), 1 + dice.roll(6)],
        nodes_known: dice.roll(8) > 0,
    }
}

fn ask(dice: &mut Dice, separate: bool) -> Ask {
    let kinds = [
        None,
        None,
        Some(CoreKind::Performance),
        Some(CoreKind::Efficiency),
    ];
    let locality = match dice.roll(if separate { 2 } else { 4 }) {
        0 => Locality::SingleNode,
        1 => Locality::Node(NodeId(dice.roll(2) as u32)),
        _ => Locality::Any,
    };
    Ask {
        cores: 1 + dice.roll(3),
        pages: 1 + dice.roll(4),
        wants: Wants {
            locality,
            core_kind: kinds[dice.roll(4) as usize],
            separate_power: separate && dice.roll(2) == 0,
            separate_failure: false,
        },
    }
}

fn resolve(m: &Small, asks: &[Ask]) -> Result<Allocation, Vec<Finding>> {
    let mut cpus: Vec<_> = (0..)
        .zip(&m.cores)
        .map(|(n, &(node, kind, _))| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            socket: SocketId(0),
            node: NodeId(node),
            kind,
        })
        .collect();
    let power = |resource, label| Membership {
        kind: DomainKind::Power,
        resource,
        domain: Domain::Label(label),
        basis: Basis::Reported,
    };
    let of_cores = (0..).zip(&m.cores);
    let mut memberships: Vec<_> = of_cores
        .filter_map(|(n, &(_, _, d))| d.map(|d| power(Resource::Core(CoreId(n)), d)))
        .collect();
    if m.nodes_known {
        memberships.extend([0, 1].map(|n| power(Resource::Node(NodeId(n)), 90 + u64::from(n))));
    }
    let mut by_domain = memberships.clone();
    let mut core_table = vec![Core::default(); cpus.len()];
    let mut nodes = [NodeId(0), NodeId(1)];
    let mut memory = [0, 1].map(|n: u32| Memory {
        extent: Extent::new(
            u64::from(n) * 100 * PAGE,
            (u64::from(n) * 100 + m.pages[n as usize]) * PAGE,
        ),
        node: NodeId(n),
    });
    let inventory = RawInventory {
        platform: "p",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        memberships: &mut memberships,
        by_domain: &mut by_domain,
        core_table: &mut core_table,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"))
    .unwrap();
    let mut requests = vec![Request {
        holder: Holder::Monitor,
        cores: Cores::Exact(vec![]),
        memory: Bytes::Size(PAGE),
        devices: vec![],
        wants: Wants::default(),
    }];
    requests.extend((1..).zip(asks).map(|(n, a)| Request {
        holder: Holder::Partition(n),
        cores: Cores::Count(a.cores),
        memory: Bytes::Size(a.pages * PAGE),
        devices: vec![],
        wants: a.wants,
    }));
    let monitor = MonitorCpu::Resident;
    allocate(&inventory, &Intent { monitor, requests })
}

/// Tries every way to hand out the cores. Memory within a node is all alike,
/// so counting is enough.
fn exists(m: &Small, asks: &[Ask]) -> bool {
    let owners = asks.len() as u64 + 1;
    let ways = owners.pow(m.cores.len() as u32);
    (0..ways).any(|mut way| {
        let mut owned: Vec<Vec<usize>> = vec![vec![]; asks.len()];
        for core in 0..m.cores.len() {
            let owner = (way % owners) as usize;
            way /= owners;
            if owner > 0 {
                owned[owner - 1].push(core);
            }
        }
        let mut tied = [0, 0];
        for (a, cores) in asks.iter().zip(&owned) {
            let node = m.cores[*cores.first().unwrap_or(&0)].0;
            let fits = |&c: &usize| {
                let (n, kind, _) = m.cores[c];
                a.wants.core_kind.is_none_or(|k| k == kind)
                    && match a.wants.locality {
                        Locality::Any => true,
                        Locality::SingleNode => n == node,
                        Locality::Node(wanted) => n == wanted.0,
                    }
            };
            if cores.len() as u64 != a.cores || !cores.iter().all(fits) {
                return false;
            }
            if a.wants.locality != Locality::Any {
                tied[node as usize] += a.pages;
            }
        }
        let total: u64 = 1 + asks.iter().map(|a| a.pages).sum::<u64>();
        if tied[0] > m.pages[0] || tied[1] > m.pages[1] || total > m.pages[0] + m.pages[1] {
            return false;
        }
        // Holders with a wish for separation are always on one node here.
        (0..asks.len()).all(|i| {
            !asks[i].wants.separate_power
                || m.nodes_known
                    && owned[i].iter().all(|&c| m.cores[c].2.is_some())
                    && (0..asks.len()).filter(|&j| j != i).all(|j| {
                        let node = |h: usize| m.cores[owned[h][0]].0;
                        let shared = |&c: &usize| {
                            let mut others = owned[j].iter();
                            let peer = |o: &usize| m.cores[*o].2;
                            others.any(|o| peer(o).is_none() || peer(o) == m.cores[c].2)
                        };
                        node(i) != node(j) && !owned[i].iter().any(shared)
                    })
        })
    })
}

#[test]
fn proven_refusals_are_true_and_failed_searches_say_so() {
    let mut seen: BTreeMap<(Category, bool), u32> = BTreeMap::new();
    let mut placed = 0;
    for seed in 0..30_000 {
        let mut dice = Dice(seed);
        let m = small(&mut dice);
        let separate = dice.roll(2) == 0;
        let asks: Vec<_> = (0..1 + dice.roll(3))
            .map(|_| ask(&mut dice, separate))
            .collect();
        let possible = exists(&m, &asks);
        match resolve(&m, &asks) {
            Ok(_) => {
                placed += 1;
                assert!(possible, "seed {seed} {m:?} {asks:?}");
            }
            Err(findings) => {
                for f in findings {
                    let category = f.category().unwrap();
                    *seen.entry((category, possible)).or_default() += 1;
                    if category != Category::NoPlacementFound {
                        assert!(!possible, "seed {seed} {f} {m:?} {asks:?}");
                    }
                }
            }
        }
    }
    println!("placed {placed} {seen:?}");
    assert!(placed > 1_000);
    for proven in [
        Category::InsufficientResources,
        Category::UnsatisfiableConstraints,
        Category::InsufficientEvidence,
    ] {
        assert!(seen[&(proven, false)] > 100, "{seen:?}");
    }
    // The search does miss placements, and then it must not claim otherwise.
    assert!(seen[&(Category::NoPlacementFound, true)] > 100);
    assert!(seen[&(Category::NoPlacementFound, false)] > 100);
}

#[test]
fn cores_of_unknown_kind_prove_nothing() {
    let wants = Wants {
        core_kind: Some(CoreKind::Performance),
        ..Wants::default()
    };
    let m = |kind| Small {
        cores: vec![(0, CoreKind::Performance, None), (0, kind, None)],
        pages: [9, 9],
        nodes_known: false,
    };
    let two = [Ask {
        cores: 2,
        pages: 1,
        wants,
    }];
    let category = |kind| {
        let found = resolve(&m(kind), &two).unwrap_err();
        found[0].category().unwrap()
    };
    assert_eq!(category(CoreKind::Unknown), Category::NoPlacementFound);
    assert_eq!(
        category(CoreKind::Efficiency),
        Category::InsufficientResources
    );
}
