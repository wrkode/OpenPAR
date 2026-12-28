// SPDX-License-Identifier: Apache-2.0
//! Handover contract **version 2** between the boot stage and the
//! monitor (docs/specifications/monitor.md, section 4). Safe Rust that both link, like version 1
//! ([`crate::handover`]), which stays unchanged for its regression tests.
//!
//! Version 2 adds what the transfer itself needs, so that the monitor never
//! reads firmware tables or boot-stage memory after handover:
//!
//! - three **separate identities**: the plan ([`PlanId`], the same for
//!   every boot of the same plan), the artifacts (the SHA-256 digests of the
//!   manifest and of the monitor image, the same for every boot of the same
//!   media), and the **boot instance** ([`BootId`], drawn anew for every
//!   boot, never derived from the media);
//! - the monitor's **placement**: its image, entry, stack, block area and
//!   heap, all inside the monitor's own memory, at offsets this contract fixes
//!   ([`placement`]);
//! - the **start-up page** below 1 MiB, the bootstrap processor's APIC ID and
//!   the local APIC's base and whether the processor supports x2APIC, discovered before the exit;
//! - the firmware memory map **normalized** into three kinds
//!   ([`MapKind::from_uefi`]), read after the boot stage's last allocation,
//!   so that the map of the successful exit attempt must equal it
//!   ([`map_consistent`]).
//!
//! The contract version (2) is independent of the inventory and plan encoding
//! versions ([`crate::bundle`]). A version 1 block, or any other version, is
//! refused (`Version`). [`check`] refuses contradictory or incomplete blocks:
//! ownership, bounds, overlap, arithmetic, identities, mandatory fields,
//! placement and consistency with the memory map.
use crate::authorization::{BootId, Part, PlanId};
use crate::handover::{self, HolderEntry, Resource};
use crate::scope::{self, Affected, Containment, Parts};
use alloc::vec::Vec;
use openpar_core::{Extent, Holder, PciAddress, ValidatedPlan};
use openpar_digest::Digest;

/// The contract version this module defines.
pub const VERSION: u16 = 2;
/// Version 2's magic. A version 1 block starts with `OPARHND1` and is refused
/// as an unsupported version, not as garbage.
pub const MAGIC: &[u8; 8] = b"OPARHAND";
const V1_MAGIC: &[u8; 8] = b"OPARHND1";
/// At most this many entries of any list.
pub const LIMIT: u32 = 1 << 12;
/// The page size of every address and extent of the placement and the map.
pub const PAGE: u64 = 4096;
/// The start-up page lies wholly below this address.
pub const STARTUP_LIMIT: u64 = 1 << 20;
/// The local APIC's page ends at or below this address: the monitor reaches it
/// through its identity map of the first 4 GiB.
pub const LAPIC_LIMIT: u64 = 1 << 32;

/// The monitor's layout, relative to its base, fixed by this contract and
/// asserted by the monitor's linker script. Everything is in the monitor's
/// own memory.
pub const IMAGE_SIZE: u64 = 2 << 20;
pub const STACK_OFFSET: u64 = 2 << 20;
pub const STACK_SIZE: u64 = 64 << 10;
pub const BLOCK_OFFSET: u64 = 3 << 20;
pub const BLOCK_SIZE: u64 = 256 << 10;
pub const HEAP_OFFSET: u64 = 4 << 20;
pub const HEAP_SIZE: u64 = 4 << 20;
/// Everything the monitor occupies from its base.
pub const FOOTPRINT: u64 = HEAP_OFFSET + HEAP_SIZE;

/// Where the monitor lives. `image` holds its code and data (and its own
/// descriptor and page tables), `entry` is inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub image: Extent,
    pub entry: u64,
    pub stack: Extent,
    pub block: Extent,
    pub heap: Extent,
}

/// The placement for a monitor whose image starts at `base`. `None` if the
/// arithmetic overflows.
pub fn placement(base: u64, entry: u64) -> Option<Placement> {
    let at = |offset: u64, size: u64| {
        let start = base.checked_add(offset)?;
        Some(Extent::new(start, start.checked_add(size)?))
    };
    Some(Placement {
        image: at(0, IMAGE_SIZE)?,
        entry,
        stack: at(STACK_OFFSET, STACK_SIZE)?,
        block: at(BLOCK_OFFSET, BLOCK_SIZE)?,
        heap: at(HEAP_OFFSET, HEAP_SIZE)?,
    })
}

/// The firmware memory map, normalized for the monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MapKind {
    /// Free for the loader after the exit: conventional memory and boot
    /// services code and data (UEFI types 3, 4, 7).
    Usable,
    /// Allocated to the boot stage: loader code and data (types 1, 2): its
    /// image, its heap, the monitor's memory, the start-up page.
    Loader,
    /// Everything else: runtime services, ACPI, reserved, MMIO, unusable.
    Reserved,
}

impl MapKind {
    pub const fn from_uefi(kind: u32) -> Self {
        match kind {
            3 | 4 | 7 => MapKind::Usable,
            1 | 2 => MapKind::Loader,
            _ => MapKind::Reserved,
        }
    }
}

/// The normalized map of raw `(UEFI type, start, pages)` descriptors: sorted,
/// adjacent entries of one kind merged. `None` if entries overlap, are empty,
/// unaligned, or their arithmetic overflows: such a map cannot be trusted.
pub fn normalize(raw: &[(u32, u64, u64)]) -> Option<Vec<(MapKind, Extent)>> {
    let mut v: Vec<(MapKind, Extent)> = Vec::with_capacity(raw.len());
    for &(kind, start, pages) in raw {
        let end = start.checked_add(pages.checked_mul(PAGE)?)?;
        if pages == 0 || start % PAGE != 0 {
            return None;
        }
        v.push((MapKind::from_uefi(kind), Extent::new(start, end)));
    }
    v.sort_by_key(|e| (e.1.start, e.1.end));
    let mut out: Vec<(MapKind, Extent)> = Vec::with_capacity(v.len());
    for (kind, e) in v {
        match out.last_mut() {
            Some(last) if e.start < last.1.end => return None,
            Some(last) if e.start == last.1.end && last.0 == kind => last.1.end = e.end,
            _ => out.push((kind, e)),
        }
    }
    Some(out)
}

/// Whether the map of the successful exit attempt agrees with the block's:
/// equal after normalization. Allocations of boot services memory inside free
/// memory do not change the normalized map; any change of the boot stage's
/// allocations or of reserved memory does.
pub fn map_consistent(block: &[(MapKind, Extent)], last: &[(u32, u64, u64)]) -> bool {
    normalize(last).is_some_and(|m| m == block)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub version: u16,
    pub plan: PlanId,
    /// The boot instance: drawn anew for every boot.
    pub boot: BootId,
    /// SHA-256 of the manifest: the configuration's identity.
    pub manifest: [u8; 32],
    /// SHA-256 of the monitor image: the artifact's identity.
    pub image: [u8; 32],
    pub placement: Placement,
    pub startup: u64,
    /// The bootstrap processor, as the inventory's core identifier of the
    /// processor whose APIC ID it reported before the exit.
    pub bsp: u32,
    pub lapic_base: u64,
    pub x2apic: bool,
    pub holders: Vec<HolderEntry>,
    pub cores: Vec<u32>,
    pub memory: Vec<Extent>,
    pub devices: Vec<PciAddress>,
    pub scope: Vec<(Resource, Containment)>,
    pub map: Vec<(MapKind, Extent)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    /// Version 1 or any version but 2.
    Version,
    Truncated,
    Trailing,
    Digest,
    /// A value the layout does not define.
    Value,
    /// A mandatory identity missing (zero) or not acceptable.
    Identity,
    /// The boot instance the monitor was handed differs from the block's.
    Binding,
    /// The holders, their ranges or the scope table: as version 1.
    Structure(handover::HandoverError),
    /// An extent empty, unaligned or overflowing.
    Bounds,
    /// One core, device or byte of memory held twice.
    Overlap,
    /// The memory map not sorted, not disjoint or not normalized.
    Map,
    /// The placement not the contract's, not inside the monitor's memory, or
    /// not the one the monitor was built for.
    Placement,
    /// The monitor's memory or the start-up page not loader memory, or a
    /// partition's memory not free memory, in the map.
    MapInconsistent,
    /// The start-up page unaligned, not below 1 MiB, or held by a holder.
    Startup,
    /// The bootstrap processor not a monitor core, or no local APIC base.
    Processor,
}

/// Prepares the block from a validated plan, as the boot stage does after
/// its last allocation and its last reading of the memory map.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    plan: &ValidatedPlan,
    id: PlanId,
    boot: BootId,
    manifest: [u8; 32],
    image: [u8; 32],
    placement: Placement,
    startup: u64,
    bsp: u32,
    lapic_base: u64,
    x2apic: bool,
    map: Vec<(MapKind, Extent)>,
) -> Block {
    let mut b = Block {
        version: VERSION,
        plan: id,
        boot,
        manifest,
        image,
        placement,
        startup,
        bsp,
        lapic_base,
        x2apic,
        holders: Vec::new(),
        cores: Vec::new(),
        memory: Vec::new(),
        devices: Vec::new(),
        scope: Vec::new(),
        map,
    };
    let monitor = plan.claim(Holder::Monitor);
    for (i, claim) in monitor.into_iter().chain(plan.partitions()).enumerate() {
        b.holders.push(HolderEntry {
            part: (i > 0).then(|| Part(i as u8 - 1)),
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
    fn extent(&mut self, e: Extent) {
        self.u64(e.start);
        self.u64(e.end);
    }
    fn device(&mut self, d: PciAddress) {
        self.u16(d.segment);
        self.u8(d.bus);
        self.u8(d.device);
        self.u8(d.function);
    }
}

/// The fixed little-endian layout: magic, version, identities, placement,
/// processors, counts, lists, then the SHA-256 of everything before it.
pub fn encode(b: &Block) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    w.0.extend_from_slice(MAGIC);
    w.u16(b.version);
    w.u64(b.plan.0);
    w.u64(b.boot.0);
    w.0.extend_from_slice(&b.manifest);
    w.0.extend_from_slice(&b.image);
    let p = b.placement;
    w.extent(p.image);
    w.u64(p.entry);
    w.extent(p.stack);
    w.extent(p.block);
    w.extent(p.heap);
    w.u64(b.startup);
    w.u32(b.bsp);
    w.u64(b.lapic_base);
    w.u8(u8::from(b.x2apic));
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
            None => w.0.extend_from_slice(&[0, 0]),
            Some(p) => w.0.extend_from_slice(&[1, p.0]),
        }
        w.u32(h.cores);
        w.u32(h.extents);
        w.u32(h.devices);
    }
    for c in &b.cores {
        w.u32(*c);
    }
    for e in &b.memory {
        w.extent(*e);
    }
    for d in &b.devices {
        w.device(*d);
    }
    for (r, c) in &b.scope {
        match r {
            Resource::Core(id) => {
                w.u8(0);
                w.u32(*id);
                w.u8(0);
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
        w.u8(*k as u8);
        w.extent(*e);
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
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.bytes.get(self.at..end).ok_or(Error::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let mut a = [0; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }
    fn digest(&mut self) -> Result<[u8; 32], Error> {
        let mut a = [0; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
    fn extent(&mut self) -> Result<Extent, Error> {
        Ok(Extent::new(self.u64()?, self.u64()?))
    }
    fn device(&mut self) -> Result<PciAddress, Error> {
        Ok(PciAddress::new(
            self.u16()?,
            self.u8()?,
            self.u8()?,
            self.u8()?,
        ))
    }
    fn count(&mut self) -> Result<usize, Error> {
        let n = self.u32()?;
        if n > LIMIT {
            return Err(Error::Truncated);
        }
        Ok(n as usize)
    }
}

/// What the monitor knows independently of the block: the boot instance it
/// was handed in a register, and the placement it was linked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    pub boot: BootId,
    pub placement: Placement,
}

/// Decodes and checks, as the monitor does: layout, version, digest, then
/// [`check`], then the binding to what the monitor knows ([`Expect`]).
/// Bounded: every count is limited and every read checked.
pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Block, Error> {
    let mut r = Reader { bytes, at: 0 };
    let magic = r.take(8)?;
    if magic == V1_MAGIC {
        return Err(Error::Version);
    }
    if magic != MAGIC {
        return Err(Error::BadMagic);
    }
    let version = r.u16()?;
    if version != VERSION {
        return Err(Error::Version);
    }
    let body = bytes.len().checked_sub(32).ok_or(Error::Truncated)?;
    if body < r.at {
        return Err(Error::Truncated);
    }
    if Digest::of(&bytes[..body]).0[..] != bytes[body..] {
        return Err(Error::Digest);
    }
    let r = &mut Reader {
        bytes: &bytes[..body],
        at: r.at,
    };
    let plan = PlanId(r.u64()?);
    let boot = BootId(r.u64()?);
    let manifest = r.digest()?;
    let image = r.digest()?;
    let placement = Placement {
        image: r.extent()?,
        entry: r.u64()?,
        stack: r.extent()?,
        block: r.extent()?,
        heap: r.extent()?,
    };
    let startup = r.u64()?;
    let bsp = r.u32()?;
    let lapic_base = r.u64()?;
    let x2apic = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Value),
    };
    let mut counts = [0usize; 6];
    for c in counts.iter_mut() {
        *c = r.count()?;
    }
    let mut b = Block {
        version,
        plan,
        boot,
        manifest,
        image,
        placement,
        startup,
        bsp,
        lapic_base,
        x2apic,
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
            _ => return Err(Error::Value),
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
        b.memory.push(r.extent()?);
    }
    for _ in 0..counts[3] {
        b.devices.push(r.device()?);
    }
    for _ in 0..counts[4] {
        let resource = match r.u8()? {
            0 => {
                let id = r.u32()?;
                if r.u8()? != 0 {
                    return Err(Error::Value);
                }
                Resource::Core(id)
            }
            1 => Resource::Device(r.device()?),
            _ => return Err(Error::Value),
        };
        let containment = match (r.u8()?, r.u16()?) {
            (0, p) => Containment::Partitions(Parts(p)),
            (1, 0) => Containment::MonitorIntegrity,
            (2, 0) => Containment::Platform,
            (3, 0) => Containment::Unknown,
            _ => return Err(Error::Value),
        };
        b.scope.push((resource, containment));
    }
    for _ in 0..counts[5] {
        let kind = match r.u8()? {
            0 => MapKind::Usable,
            1 => MapKind::Loader,
            2 => MapKind::Reserved,
            _ => return Err(Error::Value),
        };
        b.map.push((kind, r.extent()?));
    }
    if r.at != body {
        return Err(Error::Trailing);
    }
    check(&b)?;
    if b.boot != expect.boot {
        return Err(Error::Binding);
    }
    if b.placement != expect.placement {
        return Err(Error::Placement);
    }
    Ok(b)
}

fn page_extent(e: Extent) -> bool {
    e.start < e.end && e.start % PAGE == 0 && e.end % PAGE == 0
}

fn within(inner: Extent, outer: Extent) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Whether the extents are pairwise disjoint (empty ones count as nothing).
/// Pairwise, without allocating: at most [`LIMIT`] extents, once at entry.
pub fn disjoint(extents: &[Extent]) -> bool {
    let meet = |a: &Extent, b: &Extent| {
        a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end
    };
    extents
        .iter()
        .enumerate()
        .all(|(i, a)| extents[i + 1..].iter().all(|b| !meet(a, b)))
}

/// Whether `e` lies wholly inside one map entry of kind `kind`. The map is
/// normalized, so a range that spans two entries spans two kinds.
fn mapped(map: &[(MapKind, Extent)], e: Extent, kind: MapKind) -> bool {
    map.iter().any(|&(k, m)| k == kind && within(e, m))
}

/// The checks of a decoded block, in their order.
pub fn check(b: &Block) -> Result<(), Error> {
    use Error::*;
    // Identities: all mandatory. The boot instance excludes the two values a
    // failed or absent source of randomness would most likely produce.
    if b.plan.0 == 0 || b.boot.0 == 0 || b.boot.0 == u64::MAX {
        return Err(Identity);
    }
    if b.manifest == [0; 32] || b.image == [0; 32] {
        return Err(Identity);
    }
    // Holders, ranges and the scope table, exactly as version 1 checks them.
    let view = handover::Block {
        version: handover::VERSION,
        plan: b.plan,
        boot: b.boot,
        holders: b.holders.clone(),
        cores: b.cores.clone(),
        memory: b.memory.clone(),
        devices: b.devices.clone(),
        scope: b.scope.clone(),
        map: Vec::new(),
    };
    handover::check(&view).map_err(Structure)?;
    let monitor = &b.holders[0];
    if monitor.cores == 0 || monitor.extents == 0 {
        return Err(Structure(handover::HandoverError::Holders));
    }
    // Ownership: every extent a page range; nothing held twice.
    if !b.memory.iter().all(|e| page_extent(*e)) {
        return Err(Bounds);
    }
    if !disjoint(&b.memory) {
        return Err(Overlap);
    }
    let mut cores = b.cores.clone();
    cores.sort_unstable();
    let mut devices = b.devices.clone();
    devices.sort_unstable();
    if cores.windows(2).any(|w| w[0] == w[1]) || devices.windows(2).any(|w| w[0] == w[1]) {
        return Err(Overlap);
    }
    // The map: page ranges, sorted, disjoint, adjacent entries of one kind
    // merged.
    if !b.map.iter().all(|(_, e)| page_extent(*e)) {
        return Err(Map);
    }
    for w in b.map.windows(2) {
        let ((k0, e0), (k1, e1)) = (w[0], w[1]);
        if e0.end > e1.start || (e0.end == e1.start && k0 == k1) {
            return Err(Map);
        }
    }
    // Placement: the contract's layout, inside one of the monitor's extents.
    let p = b.placement;
    let Some(want) = placement(p.image.start, p.entry) else {
        return Err(Placement);
    };
    if p != want || !page_extent(p.image) {
        return Err(Placement);
    }
    let Some(footprint) = p.image.start.checked_add(FOOTPRINT) else {
        return Err(Placement);
    };
    let footprint = Extent::new(p.image.start, footprint);
    let own = &b.memory[..monitor.extents as usize];
    if !own.iter().any(|m| within(footprint, *m)) {
        return Err(Placement);
    }
    if !(p.image.start <= p.entry && p.entry < p.image.end) {
        return Err(Placement);
    }
    // Consistency with the map: the monitor's memory and the start-up page
    // were allocated by the boot stage; partitions' memory is free memory.
    // The end is computed without wrapping: a page at the top of the address
    // space has no end below the limit.
    let Some(end) = b.startup.checked_add(PAGE) else {
        return Err(Startup);
    };
    let startup = Extent::new(b.startup, end);
    if b.startup % PAGE != 0 || b.startup == 0 || startup.end > STARTUP_LIMIT {
        return Err(Startup);
    }
    if b.memory.iter().any(|m| !disjoint(&[*m, startup])) {
        return Err(Startup);
    }
    if !own.iter().all(|m| mapped(&b.map, *m, MapKind::Loader))
        || !mapped(&b.map, startup, MapKind::Loader)
        || !b.memory[monitor.extents as usize..]
            .iter()
            .all(|m| mapped(&b.map, *m, MapKind::Usable))
    {
        return Err(MapInconsistent);
    }
    // Processors: the bootstrap processor is the monitor's.
    if !b.cores[..monitor.cores as usize].contains(&b.bsp) {
        return Err(Processor);
    }
    if b.lapic_base == 0 || b.lapic_base % PAGE != 0 {
        return Err(Processor);
    }
    // The monitor writes the local APIC's registers at this base in xAPIC
    // mode, through its identity map of the first 4 GiB. So the
    // page has to lie below 4 GiB, and it must not overlap memory the map
    // gives to the loader or as usable: a valid block must not steer device
    // writes into memory. That covers every holder's memory and the start-up
    // page, which the map check above has already placed inside loader or
    // usable entries. This does not show that the page is the local APIC;
    // only the processor can say that.
    let Some(end) = b.lapic_base.checked_add(PAGE) else {
        return Err(Processor);
    };
    let lapic = Extent::new(b.lapic_base, end);
    if lapic.end > LAPIC_LIMIT
        || b.map
            .iter()
            .any(|&(k, m)| k != MapKind::Reserved && !disjoint(&[m, lapic]))
    {
        return Err(Processor);
    }
    Ok(())
}
