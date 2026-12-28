// SPDX-License-Identifier: Apache-2.0
//! Synthetic machines and plans for the model's tests. Nothing here describes
//! a real machine.
#![allow(dead_code)]
use openpar_core::*;
use openpar_plan::{Allocation, Assignment};

pub const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1 << 30;
/// A core domain label that stands for a domain known to have no boundary.
pub const LABEL_UNISOLATED: u64 = u64::MAX - 1;

/// Deterministic numbers, so every failure can be replayed from its seed.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

pub fn card(n: u8) -> PciAddress {
    PciAddress::new(0, n, 0, 0)
}
fn port(n: u8) -> PciAddress {
    PciAddress::new(0, 0, n, 0)
}

/// A machine: cores on one node, usable memory, reservations, and `cards`
/// network cards, each on a root port of its own with separate DMA, interrupt
/// and reset domains. Power and failure domains are given by label, per core
/// and per card, or left unknown.
#[derive(Clone, Default)]
pub struct Machine {
    pub cores: u32,
    pub memory: Vec<Extent>,
    pub reserved: Vec<Extent>,
    pub cards: u8,
    /// Failure and power domain label of each core, if known.
    pub core_domains: Vec<Option<u64>>,
    /// Failure and power domain label of each card, if known.
    pub card_domains: Vec<Option<u64>>,
}

impl Machine {
    /// Eight cores, 8 GiB from 1 MiB, the first MiB reserved, no cards.
    pub fn simple() -> Self {
        Self {
            cores: 8,
            memory: vec![Extent::new(0, 8 * GIB + MIB)],
            reserved: vec![Extent::new(0, MIB)],
            ..Self::default()
        }
    }
}

pub fn holders(partitions: u32) -> impl Iterator<Item = Holder> {
    std::iter::once(Holder::Monitor).chain((1..=partitions).map(Holder::Partition))
}

/// Normalizes the machine and validates the assignments, then hands over the
/// plan. Panics with the findings if either is refused: the tests build only
/// plans that `openpar-core` accepts.
pub fn with_plan<R>(
    m: &Machine,
    assignments: Vec<Assignment>,
    then: impl FnOnce(ValidatedPlan) -> R,
) -> R {
    let mut cpus: Vec<_> = (0..m.cores)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            ..Cpu::default()
        })
        .collect();
    let mut table = vec![Core::default(); cpus.len()];
    let mut nodes = [NodeId(0)];
    let mut memory: Vec<_> = m
        .memory
        .iter()
        .map(|&extent| Memory {
            extent,
            node: NodeId(0),
        })
        .collect();
    let mut reserved: Vec<_> = m
        .reserved
        .iter()
        .map(|&extent| Reserved {
            extent,
            kind: ReservedKind::Firmware,
        })
        .collect();
    let mut devices = vec![];
    let mut memberships = vec![];
    for n in 0..m.cards {
        let (c, p) = (card(n + 1), port(n + 1));
        devices.push(Device {
            address: p,
            class: 0x06_0400,
            role: Role::Bridge {
                secondary: n + 1,
                subordinate: n + 1,
            },
            parent: Parent::Root,
            firmware_dma: Known::No,
            remapped: Known::Yes,
            ..Device::default()
        });
        devices.push(Device {
            address: c,
            class: 0x02_0000,
            role: Role::Endpoint,
            parent: Parent::Bridge(p),
            firmware_dma: Known::No,
            remapped: Known::Yes,
            ..Device::default()
        });
        for kind in DomainKind::ISOLATION {
            memberships.push(Membership {
                kind,
                resource: Resource::Device(c),
                domain: Domain::Label(100 + u64::from(n)),
                basis: Basis::Reported,
            });
        }
        if let Some(Some(label)) = m.card_domains.get(usize::from(n)) {
            for kind in [DomainKind::Power, DomainKind::Failure] {
                memberships.push(Membership {
                    kind,
                    resource: Resource::Device(c),
                    domain: Domain::Label(*label),
                    basis: Basis::Reported,
                });
            }
        }
    }
    for (n, label) in m.core_domains.iter().enumerate() {
        if let Some(label) = label {
            for kind in [DomainKind::Power, DomainKind::Failure] {
                memberships.push(Membership {
                    kind,
                    resource: Resource::Core(CoreId(n as u32)),
                    // The largest label stands for a domain known to exist but
                    // not known.
                    domain: match *label {
                        u64::MAX => Domain::Unknown,
                        // Known to have no boundary at all.
                        LABEL_UNISOLATED => Domain::Unisolated,
                        _ => Domain::Label(*label),
                    },
                    basis: Basis::Reported,
                });
            }
        }
    }
    let mut by_domain = vec![Membership::default(); memberships.len()];
    let inventory = RawInventory {
        platform: "synthetic",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut reserved,
        core_table: &mut table,
        pci: Completeness::Complete,
        devices: &mut devices,
        memberships: &mut memberships,
        by_domain: &mut by_domain,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("inventory refused: {f}"))
    .expect("inventory");
    let allocation = Allocation {
        monitor: MonitorCpu::Dedicated,
        assignments,
    };
    match allocation.validate(&inventory, then) {
        Ok(r) => r,
        Err(findings) => panic!("plan refused: {findings:?}"),
    }
}

pub fn assignment(
    holder: Holder,
    cores: &[u32],
    memory: &[Extent],
    devices: &[PciAddress],
) -> Assignment {
    Assignment {
        holder,
        cores: cores.iter().map(|&c| CoreId(c)).collect(),
        memory: memory.to_vec(),
        devices: devices.to_vec(),
        wants: Wants::default(),
    }
}

/// The monitor on core 0 with 16 MiB; partition `k` on core `k` with `k` times
/// 64 MiB, one extent each.
pub fn plain(partitions: u32) -> (Machine, Vec<Assignment>) {
    let m = Machine::simple();
    let mut out = vec![assignment(
        Holder::Monitor,
        &[0],
        &[Extent::new(MIB, 17 * MIB)],
        &[],
    )];
    let mut at = 32 * MIB;
    for k in 1..=partitions {
        let size = u64::from(k) * 64 * MIB;
        out.push(assignment(
            Holder::Partition(k),
            &[k],
            &[Extent::new(at, at + size)],
            &[],
        ));
        at += size;
    }
    (m, out)
}

/// A random plan: memory from 1 MiB to 8 GiB cut into pieces of random size,
/// each given to the monitor, to a partition or to nobody. Every holder gets a
/// core and at least one piece.
pub fn random(rng: &mut Rng, partitions: u32) -> (Machine, Vec<Assignment>) {
    let m = Machine::simple();
    let mut pieces = vec![];
    let mut at = MIB;
    let end = 8 * GIB + MIB;
    while at < end {
        let large = rng.chance(20);
        let pages = 1 + rng.below(if large { 1 << 19 } else { 1 << 12 });
        let next = (at + pages * 4096).min(end);
        pieces.push(Extent::new(at, next));
        at = next;
    }
    let n = partitions as usize + 1;
    let mut memory: Vec<Vec<Extent>> = vec![vec![]; n];
    for (i, piece) in pieces.into_iter().enumerate() {
        if i < n {
            memory[i].push(piece);
        } else if !rng.chance(25) {
            memory[rng.below(n as u64) as usize].push(piece);
        }
    }
    let out = holders(partitions)
        .zip(memory)
        .enumerate()
        .map(|(i, (holder, extents))| assignment(holder, &[i as u32], &merge(extents), &[]))
        .collect();
    (m, out)
}

/// Joins touching extents, as a planner would.
fn merge(mut extents: Vec<Extent>) -> Vec<Extent> {
    extents.sort();
    let mut out: Vec<Extent> = vec![];
    for e in extents {
        match out.last_mut() {
            Some(last) if last.end == e.start => last.end = e.end,
            _ => out.push(e),
        }
    }
    out
}
