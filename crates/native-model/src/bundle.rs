// SPDX-License-Identifier: Apache-2.0
//! The experimental inventory and plan as the boot stage reads them.
//!
//! The management layer's canonical texts are parsed by `openparctl`, which
//! needs the standard library; a UEFI program has none. The boot stage
//! therefore reads a **binary encoding of exactly the structures
//! `openpar-core` validates**, prepared on the host from a synthetic machine.
//! The experimental bootstrap manifest names each encoding by its digest.
//!
//! The encoding covers only what the boot stage needs: processors,
//! memory, reservations and claims of cores and memory. **It has no devices,
//! domains, caches or features**: boot-stage plans are device-free
//! (boot-stage specification, section 4). Nothing here is admission: [`validate`] runs
//! `openpar-core`'s plan validation, the one validator, and returns the
//! validated plan or the findings.
use alloc::string::String;
use alloc::vec::Vec;
use openpar_core::{
    Claim, Completeness, Core, CoreId, CoreKind, Cpu, CpuId, Extent, Holder, Inventory, Memory,
    MonitorCpu, NodeId, Plan, RawInventory, Reserved, ReservedKind, Smt, SocketId, ValidatedPlan,
    Wants,
};

const INVENTORY_MAGIC: &[u8; 8] = b"OPARINV1";
const PLAN_MAGIC: &[u8; 8] = b"OPARPLN1";
/// No list longer than this is read.
pub const LIMIT: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryBundle {
    pub platform: String,
    pub granule: u64,
    pub smt: Smt,
    pub nodes: Vec<u32>,
    pub cpus: Vec<Cpu>,
    pub memory: Vec<Memory>,
    pub reserved: Vec<Reserved>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimBundle {
    pub holder: Holder,
    pub cores: Vec<CoreId>,
    pub memory: Vec<Extent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanBundle {
    pub monitor: MonitorCpu,
    pub claims: Vec<ClaimBundle>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    Magic,
    Truncated,
    Trailing,
    /// A value the encoding does not define.
    Value,
    /// A list longer than [`LIMIT`].
    TooLong,
}

struct W(Vec<u8>);
impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn count(&mut self, n: usize) {
        self.u32(n as u32);
    }
}

struct R<'b> {
    b: &'b [u8],
    at: usize,
}
impl R<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], BundleError> {
        let end = self.at.checked_add(n).ok_or(BundleError::Truncated)?;
        let s = self.b.get(self.at..end).ok_or(BundleError::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, BundleError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, BundleError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, BundleError> {
        let s = self.take(8)?;
        let mut a = [0; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
    fn count(&mut self) -> Result<usize, BundleError> {
        let n = self.u32()? as usize;
        if n > LIMIT {
            return Err(BundleError::TooLong);
        }
        Ok(n)
    }
    fn end(&self) -> Result<(), BundleError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(BundleError::Trailing)
        }
    }
}

fn smt_code(s: Smt) -> u8 {
    match s {
        Smt::Off => 0,
        Smt::On => 1,
        Smt::Unknown => 2,
    }
}
fn kind_code(k: CoreKind) -> u8 {
    match k {
        CoreKind::Uniform => 0,
        CoreKind::Performance => 1,
        CoreKind::Efficiency => 2,
        CoreKind::Unknown => 3,
    }
}
fn reserved_code(k: ReservedKind) -> u8 {
    match k {
        ReservedKind::Firmware => 0,
        ReservedKind::DeviceDma => 1,
        ReservedKind::Device => 2,
        ReservedKind::Other => 3,
    }
}

pub fn encode_inventory(i: &InventoryBundle) -> Vec<u8> {
    let mut w = W(Vec::new());
    w.0.extend_from_slice(INVENTORY_MAGIC);
    w.count(i.platform.len());
    w.0.extend_from_slice(i.platform.as_bytes());
    w.u64(i.granule);
    w.u8(smt_code(i.smt));
    w.count(i.nodes.len());
    for n in &i.nodes {
        w.u32(*n);
    }
    w.count(i.cpus.len());
    for c in &i.cpus {
        w.u32(c.id.0);
        w.u32(c.core.0);
        w.u32(c.socket.0);
        w.u32(c.node.0);
        w.u8(kind_code(c.kind));
    }
    w.count(i.memory.len());
    for m in &i.memory {
        w.u64(m.extent.start);
        w.u64(m.extent.end);
        w.u32(m.node.0);
    }
    w.count(i.reserved.len());
    for r in &i.reserved {
        w.u64(r.extent.start);
        w.u64(r.extent.end);
        w.u8(reserved_code(r.kind));
    }
    w.0
}

pub fn decode_inventory(bytes: &[u8]) -> Result<InventoryBundle, BundleError> {
    use BundleError::*;
    let mut r = R { b: bytes, at: 0 };
    if r.take(8)? != INVENTORY_MAGIC {
        return Err(Magic);
    }
    let n = r.count()?;
    let platform = core::str::from_utf8(r.take(n)?).map_err(|_| Value)?.into();
    let granule = r.u64()?;
    let smt = match r.u8()? {
        0 => Smt::Off,
        1 => Smt::On,
        2 => Smt::Unknown,
        _ => return Err(Value),
    };
    let mut nodes = Vec::new();
    for _ in 0..r.count()? {
        nodes.push(r.u32()?);
    }
    let mut cpus = Vec::new();
    for _ in 0..r.count()? {
        let (id, core, socket, node) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let kind = match r.u8()? {
            0 => CoreKind::Uniform,
            1 => CoreKind::Performance,
            2 => CoreKind::Efficiency,
            3 => CoreKind::Unknown,
            _ => return Err(Value),
        };
        cpus.push(Cpu {
            id: CpuId(id),
            core: CoreId(core),
            socket: SocketId(socket),
            node: NodeId(node),
            kind,
        });
    }
    let mut memory = Vec::new();
    for _ in 0..r.count()? {
        let extent = Extent::new(r.u64()?, r.u64()?);
        memory.push(Memory {
            extent,
            node: NodeId(r.u32()?),
        });
    }
    let mut reserved = Vec::new();
    for _ in 0..r.count()? {
        let extent = Extent::new(r.u64()?, r.u64()?);
        let kind = match r.u8()? {
            0 => ReservedKind::Firmware,
            1 => ReservedKind::DeviceDma,
            2 => ReservedKind::Device,
            3 => ReservedKind::Other,
            _ => return Err(Value),
        };
        reserved.push(Reserved { extent, kind });
    }
    r.end()?;
    Ok(InventoryBundle {
        platform,
        granule,
        smt,
        nodes,
        cpus,
        memory,
        reserved,
    })
}

pub fn encode_plan(p: &PlanBundle) -> Vec<u8> {
    let mut w = W(Vec::new());
    w.0.extend_from_slice(PLAN_MAGIC);
    w.u8(match p.monitor {
        MonitorCpu::Dedicated => 0,
        MonitorCpu::Resident => 1,
    });
    w.count(p.claims.len());
    for c in &p.claims {
        let (kind, n) = match c.holder {
            Holder::Monitor => (0, 0),
            Holder::Partition(n) => (1, n),
            Holder::Held(n) => (2, n),
        };
        w.u8(kind);
        w.u32(n);
        w.count(c.cores.len());
        for core in &c.cores {
            w.u32(core.0);
        }
        w.count(c.memory.len());
        for e in &c.memory {
            w.u64(e.start);
            w.u64(e.end);
        }
    }
    w.0
}

pub fn decode_plan(bytes: &[u8]) -> Result<PlanBundle, BundleError> {
    use BundleError::*;
    let mut r = R { b: bytes, at: 0 };
    if r.take(8)? != PLAN_MAGIC {
        return Err(Magic);
    }
    let monitor = match r.u8()? {
        0 => MonitorCpu::Dedicated,
        1 => MonitorCpu::Resident,
        _ => return Err(Value),
    };
    let mut claims = Vec::new();
    for _ in 0..r.count()? {
        let holder = match (r.u8()?, r.u32()?) {
            (0, 0) => Holder::Monitor,
            (1, n) => Holder::Partition(n),
            (2, n) => Holder::Held(n),
            _ => return Err(Value),
        };
        let mut cores = Vec::new();
        for _ in 0..r.count()? {
            cores.push(CoreId(r.u32()?));
        }
        let mut memory = Vec::new();
        for _ in 0..r.count()? {
            memory.push(Extent::new(r.u64()?, r.u64()?));
        }
        claims.push(ClaimBundle {
            holder,
            cores,
            memory,
        });
    }
    r.end()?;
    Ok(PlanBundle { monitor, claims })
}

/// Why validation refused: the codes of the first findings, and how many
/// there were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Findings {
    pub codes: Vec<&'static str>,
    pub count: usize,
}

/// At most this many finding codes are kept for the report.
pub const KEPT: usize = 8;

/// Normalizes the inventory and validates the plan with `openpar-core`, then
/// hands the validated plan to `then`. Nothing here decides admission.
///
/// The bundle's inventory has no layers and no devices (`pci complete` with
/// none listed), so the validated plan rests on [`openpar_core::Grounds::Legacy`]:
/// a declared description, never evidence that anything was observed.
/// Its guarantees are ownership and placement against
/// that declaration.
pub fn validate<R>(
    inventory: &InventoryBundle,
    plan: &PlanBundle,
    then: impl FnOnce(ValidatedPlan) -> R,
) -> Result<R, Findings> {
    let mut findings = Findings {
        codes: Vec::new(),
        count: 0,
    };
    let mut note = |code: &'static str| {
        findings.count += 1;
        if findings.codes.len() < KEPT {
            findings.codes.push(code);
        }
    };
    let mut nodes: Vec<NodeId> = inventory.nodes.iter().map(|&n| NodeId(n)).collect();
    let mut cpus = inventory.cpus.clone();
    let mut memory = inventory.memory.clone();
    let mut reserved = inventory.reserved.clone();
    let mut table = alloc::vec![Core::default(); cpus.len()];
    let raw = RawInventory {
        platform: &inventory.platform,
        granule: inventory.granule,
        smt: inventory.smt,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut reserved,
        core_table: &mut table,
        pci: Completeness::Complete,
        ..RawInventory::default()
    };
    let Some(inv): Option<Inventory> = raw.normalize(&mut |f| note(f.code())) else {
        return Err(findings);
    };
    let mut storage: Vec<(Vec<CoreId>, Vec<Extent>, Vec<openpar_core::PciAddress>)> = plan
        .claims
        .iter()
        .map(|c| (c.cores.clone(), c.memory.clone(), Vec::new()))
        .collect();
    let mut claims: Vec<Claim> = plan
        .claims
        .iter()
        .zip(storage.iter_mut())
        .map(|(c, (cores, memory, devices))| {
            Claim::new(c.holder, cores, memory, devices, Wants::default())
        })
        .collect();
    let p = Plan::new(plan.monitor, &mut claims);
    let mut scratch = alloc::vec![None; inv.origins_needed()];
    match p.validate(&inv, &mut scratch, &mut |f| note(f.code())) {
        Some(valid) => Ok(then(valid)),
        None => Err(findings),
    }
}
