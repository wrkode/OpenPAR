// SPDX-License-Identifier: Apache-2.0
//! The handover contract between the boot stage and the monitor
//! (docs/specifications/boot-stage.md, section 7), as safe Rust that both link. Nothing here is a boot
//! stage or a monitor; it fixes what one hands the other and what the other
//! checks, so that both are tested against the same definition.
//!
//! The boot stage **prepares** a [`Block`] from a plan that `openpar-core` has
//! validated ([`prepare`]): the ownership of every core, extent and device,
//! the failure-scope table, the memory map, and the plan and boot
//! identities. It **encodes** it in a fixed little-endian layout ending in a
//! SHA-256 digest of everything before it ([`encode`]).
//!
//! The monitor **decodes** and **checks structure** ([`decode`]): layout,
//! version, digest, the identities it was told to expect, and the shape of
//! the holder list and the scope table. These checks do not decide whether the
//! ownership is acceptable; that was decided once, by `openpar-core`, in the
//! boot stage (docs/architecture/native-runtime.md). A block that fails any check is refused
//! whole, and nothing starts: bootstrap rollback (docs/specifications/partition-operations.md).
//!
//! The scope table maps each core and device that a holder owns to the
//! [`Containment`] of a failure there. A lookup for a resource the table does
//! not name answers [`Containment::Unknown`], never a local scope.
use crate::authorization::{BootId, Part, PlanId};
use crate::scope::{self, Affected, Containment, Parts};
use alloc::vec::Vec;
use openpar_core::{Extent, Holder, PciAddress, ValidatedPlan};
use openpar_digest::Digest;

/// Layout version this contract defines.
pub const VERSION: u16 = 1;
const MAGIC: &[u8; 8] = b"OPARHND1";
/// At most this many entries of any kind: the block is bounded.
pub const LIMIT: u32 = 1 << 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    Core(u32),
    Device(PciAddress),
}

/// Who holds a range of the block's lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderEntry {
    /// `None` for the monitor, the partition index otherwise.
    pub part: Option<Part>,
    pub cores: u32,
    pub extents: u32,
    pub devices: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    Usable,
    Reserved,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub version: u16,
    pub plan: PlanId,
    pub boot: BootId,
    /// The monitor first, then partitions 0, 1, ... Each takes the next
    /// `cores`, `extents` and `devices` entries of the lists below.
    pub holders: Vec<HolderEntry>,
    pub cores: Vec<u32>,
    pub memory: Vec<Extent>,
    pub devices: Vec<PciAddress>,
    /// Sorted by resource, one entry each.
    pub scope: Vec<(Resource, Containment)>,
    /// The memory map, sorted. [`prepare`] takes it from the inventory.
    pub map: Vec<(MapKind, Extent)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverError {
    BadMagic,
    Version,
    /// The bytes end before the layout does, or a count passes [`LIMIT`].
    Truncated,
    Trailing,
    Digest,
    /// Another plan or another boot than the monitor expects: stale.
    Binding,
    /// Not exactly one monitor first and partitions numbered 0, 1, ... in
    /// order, or a partition without cores or memory.
    Holders,
    /// The holders' entries do not add up to the lists.
    Ranges,
    /// Two entries for one resource: contradictory.
    ScopeContradictory,
    /// Not sorted.
    ScopeOrder,
    /// A held core or device without an entry: incomplete.
    ScopeIncomplete,
    /// An entry for a resource nobody holds, or naming a partition that does
    /// not exist, or not including its own holder, or calling a monitor
    /// resource local.
    ScopeInconsistent,
    /// The memory map is not in order, or has an empty extent.
    Map,
    /// A value that the layout does not define.
    Value,
}

/// Prepares the block from a validated plan, as the boot stage would. The
/// plan's holders are taken in their canonical order.
pub fn prepare(plan: &ValidatedPlan, id: PlanId, boot: BootId) -> Block {
    let mut b = Block {
        version: VERSION,
        plan: id,
        boot,
        holders: Vec::new(),
        cores: Vec::new(),
        memory: Vec::new(),
        devices: Vec::new(),
        scope: Vec::new(),
        map: Vec::new(),
    };
    let monitor = plan.claim(Holder::Monitor);
    let partitions = plan.partitions();
    for (i, claim) in monitor.into_iter().chain(partitions).enumerate() {
        let part = (i > 0).then(|| Part(i as u8 - 1));
        b.holders.push(HolderEntry {
            part,
            cores: claim.cores().len() as u32,
            extents: claim.memory().len() as u32,
            devices: claim.devices().len() as u32,
        });
        b.cores.extend(claim.cores().iter().map(|c| c.0));
        b.memory.extend_from_slice(claim.memory());
        b.devices.extend_from_slice(claim.devices());
        for c in claim.cores() {
            b.scope.push((
                Resource::Core(c.0),
                scope::classify(plan, Affected::Core(*c)),
            ));
        }
        for d in claim.devices() {
            b.scope.push((
                Resource::Device(*d),
                scope::classify(plan, Affected::Device(*d)),
            ));
        }
    }
    b.scope.sort_by_key(|e| e.0);
    let inventory = plan.inventory();
    for m in inventory.memory() {
        b.map.push((MapKind::Usable, m.extent));
    }
    for r in inventory.reserved() {
        b.map.push((MapKind::Reserved, r.extent));
    }
    b.map.sort_by_key(|e| (e.1, e.0 as u8));
    b
}

struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn device(&mut self, d: PciAddress) {
        self.u16(d.segment);
        self.u8(d.bus);
        self.u8(d.device);
        self.u8(d.function);
    }
}

/// The fixed layout: magic, version, identities, counts, lists, digest.
pub fn encode(b: &Block) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    w.0.extend_from_slice(MAGIC);
    w.u16(b.version);
    w.u64(b.plan.0);
    w.u64(b.boot.0);
    for count in [
        b.holders.len(),
        b.cores.len(),
        b.memory.len(),
        b.devices.len(),
        b.scope.len(),
        b.map.len(),
    ] {
        w.u32(count as u32);
    }
    for h in &b.holders {
        match h.part {
            None => {
                w.u8(0);
                w.u8(0);
            }
            Some(p) => {
                w.u8(1);
                w.u8(p.0);
            }
        }
        w.u32(h.cores);
        w.u32(h.extents);
        w.u32(h.devices);
    }
    for c in &b.cores {
        w.u32(*c);
    }
    for e in &b.memory {
        w.u64(e.start);
        w.u64(e.end);
    }
    for d in &b.devices {
        w.device(*d);
    }
    for (r, c) in &b.scope {
        match r {
            Resource::Core(id) => {
                w.u8(0);
                w.u32(*id);
                w.0.extend_from_slice(&[0; 1]);
            }
            Resource::Device(d) => {
                w.u8(1);
                w.device(*d);
            }
        }
        let (class, parts) = match c {
            Containment::Partitions(p) => (0, p.0),
            Containment::MonitorIntegrity => (1, 0),
            Containment::Platform => (2, 0),
            Containment::Unknown => (3, 0),
        };
        w.u8(class);
        w.u16(parts);
    }
    for (k, e) in &b.map {
        w.u8(match k {
            MapKind::Usable => 0,
            MapKind::Reserved => 1,
        });
        w.u64(e.start);
        w.u64(e.end);
    }
    let digest = Digest::of(&w.0);
    w.0.extend_from_slice(&digest.0);
    w.0
}

struct Reader<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], HandoverError> {
        let end = self.at.checked_add(n).ok_or(HandoverError::Truncated)?;
        let s = self
            .bytes
            .get(self.at..end)
            .ok_or(HandoverError::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, HandoverError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, HandoverError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, HandoverError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, HandoverError> {
        let s = self.take(8)?;
        let mut a = [0; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
    fn device(&mut self) -> Result<PciAddress, HandoverError> {
        Ok(PciAddress::new(
            self.u16()?,
            self.u8()?,
            self.u8()?,
            self.u8()?,
        ))
    }
    fn count(&mut self) -> Result<usize, HandoverError> {
        let n = self.u32()?;
        if n > LIMIT {
            return Err(HandoverError::Truncated);
        }
        Ok(n as usize)
    }
}

/// Decodes and checks structure, as the monitor would. Bounded: every count
/// is limited, every read checked against the length.
pub fn decode(bytes: &[u8], plan: PlanId, boot: BootId) -> Result<Block, HandoverError> {
    use HandoverError::*;
    let body = bytes.len().checked_sub(32).ok_or(Truncated)?;
    let mut r = Reader { bytes, at: 0 };
    if r.take(8)? != MAGIC {
        return Err(BadMagic);
    }
    let version = r.u16()?;
    if version != VERSION {
        return Err(Version);
    }
    if openpar_digest::Digest::of(&bytes[..body]).0[..] != bytes[body..] {
        return Err(Digest);
    }
    let r = &mut Reader {
        bytes: &bytes[..body],
        at: r.at,
    };
    let (id, at_boot) = (PlanId(r.u64()?), BootId(r.u64()?));
    let counts = [
        r.count()?,
        r.count()?,
        r.count()?,
        r.count()?,
        r.count()?,
        r.count()?,
    ];
    let mut b = Block {
        version,
        plan: id,
        boot: at_boot,
        holders: Vec::new(),
        cores: Vec::new(),
        memory: Vec::new(),
        devices: Vec::new(),
        scope: Vec::new(),
        map: Vec::new(),
    };
    for _ in 0..counts[0] {
        let part = match (r.u8()?, r.u8()?) {
            (0, 0) => None,
            (1, p) => Some(Part(p)),
            _ => return Err(Value),
        };
        b.holders.push(HolderEntry {
            part,
            cores: r.u32()?,
            extents: r.u32()?,
            devices: r.u32()?,
        });
    }
    for _ in 0..counts[1] {
        b.cores.push(r.u32()?);
    }
    for _ in 0..counts[2] {
        b.memory.push(Extent::new(r.u64()?, r.u64()?));
    }
    for _ in 0..counts[3] {
        b.devices.push(r.device()?);
    }
    for _ in 0..counts[4] {
        let resource = match r.u8()? {
            0 => {
                let id = r.u32()?;
                if r.take(1)? != [0] {
                    return Err(Value);
                }
                Resource::Core(id)
            }
            1 => Resource::Device(r.device()?),
            _ => return Err(Value),
        };
        let containment = match (r.u8()?, r.u16()?) {
            (0, p) => Containment::Partitions(Parts(p)),
            (1, 0) => Containment::MonitorIntegrity,
            (2, 0) => Containment::Platform,
            (3, 0) => Containment::Unknown,
            _ => return Err(Value),
        };
        b.scope.push((resource, containment));
    }
    for _ in 0..counts[5] {
        let kind = match r.u8()? {
            0 => MapKind::Usable,
            1 => MapKind::Reserved,
            _ => return Err(Value),
        };
        b.map.push((kind, Extent::new(r.u64()?, r.u64()?)));
    }
    if r.at != body {
        return Err(Trailing);
    }
    if (b.plan, b.boot) != (plan, boot) {
        return Err(Binding);
    }
    check(&b)?;
    Ok(b)
}

/// The structural checks of a decoded block.
pub fn check(b: &Block) -> Result<(), HandoverError> {
    use HandoverError::*;
    // Holders: the monitor, then partitions 0, 1, ... with cores and memory.
    let Some((first, rest)) = b.holders.split_first() else {
        return Err(Holders);
    };
    if first.part.is_some() || rest.len() > 16 {
        return Err(Holders);
    }
    for (i, h) in rest.iter().enumerate() {
        if h.part != Some(Part(i as u8)) || h.cores == 0 || h.extents == 0 {
            return Err(Holders);
        }
    }
    let sum = |f: fn(&HolderEntry) -> u32| b.holders.iter().map(|h| u64::from(f(h))).sum::<u64>();
    if sum(|h| h.cores) != b.cores.len() as u64
        || sum(|h| h.extents) != b.memory.len() as u64
        || sum(|h| h.devices) != b.devices.len() as u64
    {
        return Err(Ranges);
    }
    // The memory map: sorted, each extent non-empty.
    if b.map.iter().any(|(_, e)| e.start >= e.end)
        || b.map
            .windows(2)
            .any(|w| (w[0].1, w[0].0 as u8) > (w[1].1, w[1].0 as u8))
    {
        return Err(Map);
    }
    // The scope table: sorted, one entry per resource, every held resource.
    for w in b.scope.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(ScopeContradictory);
        }
        if w[0].0 > w[1].0 {
            return Err(ScopeOrder);
        }
    }
    let partitions = rest.len() as u32;
    let (mut core_at, mut device_at) = (0usize, 0usize);
    let mut held = 0usize;
    for h in &b.holders {
        let cores = b.cores[core_at..core_at + h.cores as usize]
            .iter()
            .map(|c| Resource::Core(*c));
        let devices = b.devices[device_at..device_at + h.devices as usize]
            .iter()
            .map(|d| Resource::Device(*d));
        core_at += h.cores as usize;
        device_at += h.devices as usize;
        for resource in cores.chain(devices) {
            held += 1;
            let Ok(at) = b.scope.binary_search_by_key(&resource, |e| e.0) else {
                return Err(ScopeIncomplete);
            };
            let fits = match (h.part, b.scope[at].1) {
                // A monitor resource can never be local to partitions.
                (None, Containment::Partitions(_)) => false,
                (None, _) => true,
                (Some(p), Containment::Partitions(parts)) => {
                    parts.has(p) && u32::from(parts.0) >> partitions == 0
                }
                (Some(_), _) => true,
            };
            if !fits {
                return Err(ScopeInconsistent);
            }
        }
    }
    if held != b.scope.len() {
        return Err(ScopeInconsistent);
    }
    Ok(())
}

impl Block {
    /// The containment of a failure at a resource. A resource the table does
    /// not name is unknown, never local.
    pub fn containment(&self, resource: Resource) -> Containment {
        match self.scope.binary_search_by_key(&resource, |e| e.0) {
            Ok(at) => self.scope[at].1,
            Err(_) => Containment::Unknown,
        }
    }
}

/// Who may hold a resource, over its lifetime (boot-stage specification, section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Firmware,
    BootStage,
    Monitor,
    Partition(Part),
    /// Withdrawn after a failure with uncertain state: held by nobody, used by
    /// nobody, until a reconfiguration.
    Withdrawn(Part),
    /// In the plan, held by nobody, kept from doing anything.
    Unassigned,
}

/// Which stage of the system makes a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Before `ExitBootServices`.
    BootStage,
    /// At handover, from the block.
    Handover,
    /// While partitions run.
    Runtime,
    /// A new admitted plan; not modelled further.
    Reconfiguration,
}

/// The transfers the design allows. Everything else is refused, and the
/// contract tests list them all.
pub fn may_transfer(from: Owner, to: Owner, stage: Stage) -> bool {
    use Owner::*;
    match (stage, from, to) {
        (Stage::BootStage, Firmware, BootStage) => true,
        (Stage::Handover, BootStage | Firmware, Monitor | Partition(_) | Unassigned) => true,
        (Stage::Runtime, Partition(p), Withdrawn(q)) => p == q,
        (
            Stage::Reconfiguration,
            Withdrawn(_) | Unassigned | Partition(_),
            Partition(_) | Unassigned,
        ) => true,
        _ => false,
    }
}
