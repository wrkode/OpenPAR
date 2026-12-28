// SPDX-License-Identifier: Apache-2.0
//! One synthetic machine shared by the tests and the UEFI probe.
use openpar_core::*;

pub struct Parts {
    pub granule: u64,
    pub smt: Smt,
    pub nodes: [NodeId; 1],
    pub cpus: [Cpu; 4],
    pub memory: [Memory; 1],
    pub reserved: [Reserved; 1],
    pub cores: [Core; 4],
}

pub const fn cpu(id: u32, core: u32, node: u32) -> Cpu {
    Cpu {
        id: CpuId(id),
        core: CoreId(core),
        socket: SocketId(0),
        node: NodeId(node),
        kind: CoreKind::Uniform,
    }
}

/// Four cores and 2 GiB, the first 2 MiB reserved. The same as `server.inv`.
pub const MACHINE: Parts = Parts {
    granule: 4096,
    smt: Smt::Off,
    nodes: [NodeId(0)],
    cpus: [cpu(0, 0, 0), cpu(1, 1, 0), cpu(2, 2, 0), cpu(3, 3, 0)],
    memory: [Memory {
        extent: Extent::new(0, 0x8000_0000),
        node: NodeId(0),
    }],
    reserved: [Reserved {
        extent: Extent::new(0, 0x20_0000),
        kind: ReservedKind::Firmware,
    }],
    cores: [Core {
        id: CoreId(0),
        socket: SocketId(0),
        node: NodeId(0),
        kind: CoreKind::Unknown,
        threads: 0,
    }; 4],
};

impl Parts {
    pub fn raw(&mut self) -> RawInventory<'_> {
        RawInventory {
            platform: "p",
            granule: self.granule,
            smt: self.smt,
            nodes: &mut self.nodes,
            cpus: &mut self.cpus,
            memory: &mut self.memory,
            reserved: &mut self.reserved,
            core_table: &mut self.cores,
            pci: Completeness::Complete,
            ..RawInventory::default()
        }
    }
}

pub struct Example {
    pub monitor: ([CoreId; 1], [Extent; 1]),
    pub first: ([CoreId; 1], [Extent; 1]),
    pub second: ([CoreId; 2], [Extent; 1]),
}

/// The same as `two.plan`.
pub const EXAMPLE: Example = Example {
    monitor: ([CoreId(0)], [Extent::new(0x20_0000, 0x400_0000)]),
    first: ([CoreId(1)], [Extent::new(0x400_0000, 0x4000_0000)]),
    second: (
        [CoreId(2), CoreId(3)],
        [Extent::new(0x4000_0000, 0x8000_0000)],
    ),
};

impl Example {
    pub fn claims(&mut self) -> [Claim<'_>; 3] {
        let claim =
            |holder, cores, memory| Claim::new(holder, cores, memory, &mut [], Wants::default());
        [
            claim(
                Holder::Monitor,
                &mut self.monitor.0[..],
                &mut self.monitor.1[..],
            ),
            claim(
                Holder::Partition(1),
                &mut self.first.0[..],
                &mut self.first.1[..],
            ),
            claim(
                Holder::Partition(2),
                &mut self.second.0[..],
                &mut self.second.1[..],
            ),
        ]
    }
}
