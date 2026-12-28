// SPDX-License-Identifier: Apache-2.0
//! Synthetic boot-stage inputs: an inventory of a QEMU machine with `n` processors
//! (APIC identifiers 0 to n - 1, one node, no devices), a plan that gives the
//! monitor processor 0 and each partition one processor, and the manifest that
//! names them with the inert monitor. Nothing here describes a real machine.
//! Shared by the tests and by examples/boot-inputs.rs, which writes the files
//! for the emulated experiments.
#![allow(dead_code)]
use openpar_core::*;
use openpar_native_model::bootstrap::{self, Digest, Manifest, MonitorKind};
use openpar_native_model::bundle::*;

pub const MIB: u64 = 1 << 20;

pub struct Inputs {
    pub manifest: Vec<u8>,
    pub inventory: Vec<u8>,
    pub plan: Vec<u8>,
    pub monitor: Vec<u8>,
}

pub fn inventory(n: u32, memory: Extent) -> InventoryBundle {
    InventoryBundle {
        platform: "qemu-ovmf-synthetic".into(),
        granule: 4096,
        smt: Smt::Off,
        nodes: vec![0],
        cpus: (0..n)
            .map(|i| Cpu {
                id: CpuId(i),
                core: CoreId(i),
                socket: SocketId(0),
                node: NodeId(0),
                kind: CoreKind::Uniform,
            })
            .collect(),
        memory: vec![Memory {
            extent: memory,
            node: NodeId(0),
        }],
        reserved: vec![],
    }
}

/// The monitor on processor 0 with 16 MiB; partition k on processor k with
/// 64 MiB each, from 64 MiB up.
pub fn plan(n: u32) -> PlanBundle {
    let mut claims = vec![ClaimBundle {
        holder: Holder::Monitor,
        cores: vec![CoreId(0)],
        memory: vec![Extent::new(32 * MIB, 48 * MIB)],
    }];
    for k in 1..n {
        let start = u64::from(k) * 64 * MIB;
        claims.push(ClaimBundle {
            holder: Holder::Partition(k),
            cores: vec![CoreId(k)],
            memory: vec![Extent::new(start, start + 64 * MIB)],
        });
    }
    PlanBundle {
        monitor: MonitorCpu::Dedicated,
        claims,
    }
}

pub fn manifest_for(inventory: &[u8], plan: &[u8], monitor: &[u8], kind: MonitorKind) -> Vec<u8> {
    bootstrap::encode(&Manifest {
        plan: Digest::of(plan),
        inventory: Digest::of(inventory),
        sequencer: 1,
        monitor: Digest::of(monitor),
        monitor_kind: kind,
    })
    .into_bytes()
}

/// The good inputs for a machine of `n` processors with RAM covering
/// 32 MiB to 512 MiB.
pub fn good(n: u32) -> Inputs {
    let inventory = encode_inventory(&inventory(n, Extent::new(32 * MIB, 512 * MIB)));
    let plan = encode_plan(&plan(n));
    let monitor = bootstrap::inert_monitor();
    let manifest = manifest_for(&inventory, &plan, &monitor, MonitorKind::Inert);
    Inputs {
        manifest,
        inventory,
        plan,
        monitor,
    }
}

/// The monitor entry inputs: the same inventory and plan, an executable monitor
/// image, and a bootstrap version 2 manifest naming it.
pub fn good_n1c(n: u32, monitor: &[u8]) -> Inputs {
    let mut i = good(n);
    i.monitor = monitor.to_vec();
    i.manifest = bootstrap::encode_n1c(&Manifest {
        plan: Digest::of(&i.plan),
        inventory: Digest::of(&i.inventory),
        sequencer: 1,
        monitor: Digest::of(monitor),
        monitor_kind: MonitorKind::Executable,
    })
    .into_bytes();
    i
}

/// A QEMU topology. QEMU numbers processors socket by socket, core by
/// core, thread by thread, and gives each the APIC ID socket, core and thread
/// packed in as many bits as each needs. Only the first `present` exist;
/// the rest up to the total are listed in the MADT as not enabled.
#[derive(Clone, Copy, Debug)]
pub struct Topology {
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
    pub present: u32,
}

fn bits(n: u32) -> u32 {
    32 - (n.max(1) - 1).leading_zeros()
}

impl Topology {
    pub fn total(&self) -> u32 {
        self.sockets * self.cores * self.threads
    }
    /// (APIC ID, socket, global core) of processor `i`, in QEMU's order.
    pub fn cpu(&self, i: u32) -> (u32, u32, u32) {
        let thread = i % self.threads;
        let core = (i / self.threads) % self.cores;
        let socket = i / (self.threads * self.cores);
        let apic =
            socket << (bits(self.cores) + bits(self.threads)) | core << bits(self.threads) | thread;
        (apic, socket, socket * self.cores + core)
    }
    pub fn qemu(&self) -> String {
        let mut s = format!(
            "smp={},sockets={},cores={},threads={}",
            self.present, self.sockets, self.cores, self.threads
        );
        if self.present < self.total() {
            s.push_str(&format!(",maxcpus={}", self.total()));
        }
        s
    }
    pub fn inventory(&self) -> InventoryBundle {
        let mut inv = inventory(0, Extent::new(32 * MIB, 512 * MIB));
        inv.smt = if self.threads > 1 { Smt::On } else { Smt::Off };
        inv.cpus = (0..self.present)
            .map(|i| {
                let (apic, socket, core) = self.cpu(i);
                Cpu {
                    id: CpuId(apic),
                    core: CoreId(core),
                    socket: SocketId(socket),
                    node: NodeId(0),
                    kind: CoreKind::Uniform,
                }
            })
            .collect();
        inv
    }
}

/// A plan: the monitor on core 0, partition k (from 1) on the cores of
/// `partitions[k - 1]`, 64 MiB each from 64 MiB up.
pub fn plan_with(partitions: &[&[u32]]) -> PlanBundle {
    let mut claims = vec![ClaimBundle {
        holder: Holder::Monitor,
        cores: vec![CoreId(0)],
        memory: vec![Extent::new(32 * MIB, 48 * MIB)],
    }];
    for (k, cores) in partitions.iter().enumerate() {
        let start = (k as u64 + 1) * 64 * MIB;
        claims.push(ClaimBundle {
            holder: Holder::Partition(k as u32 + 1),
            cores: cores.iter().map(|&c| CoreId(c)).collect(),
            memory: vec![Extent::new(start, start + 64 * MIB)],
        });
    }
    PlanBundle {
        monitor: MonitorCpu::Dedicated,
        claims,
    }
}

/// Monitor entry inputs for a topology and plan.
pub fn inputs_n1c(t: &Topology, plan: &PlanBundle, monitor: &[u8]) -> Inputs {
    let inventory = encode_inventory(&t.inventory());
    let plan = encode_plan(plan);
    let manifest = bootstrap::encode_n1c(&Manifest {
        plan: Digest::of(&plan),
        inventory: Digest::of(&inventory),
        sequencer: 1,
        monitor: Digest::of(monitor),
        monitor_kind: MonitorKind::Executable,
    })
    .into_bytes();
    Inputs {
        manifest,
        inventory,
        plan,
        monitor: monitor.to_vec(),
    }
}
