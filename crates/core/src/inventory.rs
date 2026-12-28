// SPDX-License-Identifier: Apache-2.0
use crate::cache;
use crate::domain::{self, check_devices};
use crate::extent::{free, touched};
use crate::layers::{Aspect, Construction, Coverage, Layers, RawLayers};
use crate::{
    is_label, CacheKind, CacheUse, Device, Domain, DomainKind, Extent, Finding, Known, Membership,
    Memory, Parent, PciAddress, Reserved, Resource, Role, Sink,
};

macro_rules! id {
    ($($(#[$doc:meta])* $name:ident),*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u32);
    )*};
}
id!(
    /// Logical processor as the platform names it. Opaque and possibly sparse.
    CpuId,
    /// Physical core, unique across the whole machine. Collectors that see
    /// socket-local numbers must combine them with the socket first.
    CoreId,
    SocketId,
    NodeId
);

/// Processors with more than one kind of core are common in laptops.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoreKind {
    /// All cores of this machine are of one kind.
    Uniform,
    Performance,
    Efficiency,
    #[default]
    Unknown,
}

/// Whether the list of PCI functions is known to be complete. An absent device
/// in an incomplete list proves nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    #[default]
    Unknown,
}

/// A named platform property that a runtime may need.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Feature<'a> {
    pub name: &'a str,
    pub state: Known,
}

/// One logical processor and its place in the topology.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cpu {
    pub id: CpuId,
    pub core: CoreId,
    pub socket: SocketId,
    pub node: NodeId,
    pub kind: CoreKind,
}

/// One physical core. `threads` counts the logical processors that were listed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Core {
    pub id: CoreId,
    pub socket: SocketId,
    pub node: NodeId,
    pub kind: CoreKind,
    pub threads: u32,
}

/// Disabled SMT hides siblings, so the collector has to state what it saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Smt {
    Off,
    On,
    #[default]
    Unknown,
}

/// Untrusted inventory in any order, in buffers lent by the caller. The
/// default is empty and knows nothing.
#[derive(Default)]
pub struct RawInventory<'a> {
    /// Names the machine that this describes. Capability claims apply to one
    /// platform, so admission compares it.
    pub platform: &'a str,
    /// Allocation granule in bytes. A property of the target, not of the host
    /// that runs this code.
    pub granule: u64,
    pub smt: Smt,
    pub nodes: &'a mut [NodeId],
    pub cpus: &'a mut [Cpu],
    pub memory: &'a mut [Memory],
    pub reserved: &'a mut [Reserved],
    pub pci: Completeness,
    pub devices: &'a mut [Device],
    pub memberships: &'a mut [Membership],
    /// Scratch space, at least as long as `memberships`.
    pub by_domain: &'a mut [Membership],
    /// Which core uses which cache.
    pub caches: &'a mut [CacheUse],
    pub features: &'a mut [Feature<'a>],
    /// Scratch space for the derived core table, at least as long as `cpus`.
    pub core_table: &'a mut [Core],
}

/// Consistent inventory in canonical form. Equivalent inputs compare equal.
#[derive(Debug, PartialEq, Eq)]
pub struct Inventory<'a> {
    platform: &'a str,
    granule: u64,
    smt: Smt,
    nodes: &'a [NodeId],
    cpus: &'a [Cpu],
    cores: &'a [Core],
    memory: &'a [Memory],
    reserved: &'a [Reserved],
    pci: Completeness,
    devices: &'a [Device],
    memberships: &'a [Membership],
    by_domain: &'a [Membership],
    caches: &'a [CacheUse],
    features: &'a [Feature<'a>],
    /// The capability layers, checked against this inventory and only
    /// against it: [`Inventory::layered`] is the only way to attach
    /// them, so no layers of another inventory can be read as this one's.
    layers: Option<Layers<'a>>,
    /// Set only by [`Inventory::under_legacy_completeness`].
    legacy_completeness: bool,
}

/// What placement on an inventory rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grounds {
    /// Completeness as the inventory states it: placement needs processor
    /// enumeration, core topology, SMT topology and memory stated as
    /// observed, and an aspect not stated counts as unknown.
    Stated,
    /// Legacy semantics, identified as such: an inventory of format 2, or of
    /// format 3 that states no completeness at all, is a description of a
    /// format from before completeness was recorded; so is one of format 4
    /// that states none, when its user asked for that explicitly
    /// ([`Inventory::under_legacy_completeness`]), to reproduce a result made
    /// before completeness was recorded. It is placed as declared. It is
    /// never evidence that anything was observed.
    Legacy,
}

impl<'a> RawInventory<'a> {
    /// Sorts, merges and cross-checks. Reports each kind of inconsistency and
    /// returns nothing if there was one. One mistake can cause several reports.
    pub fn normalize(self, sink: &mut Sink) -> Option<Inventory<'a>> {
        let Self {
            platform,
            granule,
            smt,
            nodes,
            cpus,
            memory,
            reserved,
            pci,
            devices,
            memberships,
            by_domain,
            caches,
            features,
            core_table,
        } = self;
        let mut ok = true;
        let mut report = |f| {
            ok = false;
            sink(f);
        };
        if !granule.is_power_of_two() {
            report(Finding::GranuleInvalid { granule });
            return None;
        }
        for (needed, given) in [
            (cpus.len(), core_table.len()),
            (memberships.len(), by_domain.len()),
        ] {
            if given < needed {
                report(Finding::BufferTooSmall { needed, given });
                return None;
            }
        }
        // Names become part of the canonical text, so they must not be able to
        // look like other rows.
        if !is_label(platform) || features.iter().any(|f| !is_label(f.name)) {
            report(Finding::LabelInvalid);
            return None;
        }
        if smt == Smt::Unknown {
            report(Finding::SmtUnknown);
        }

        nodes.sort_unstable();
        for pair in nodes.windows(2).filter(|p| p[0] == p[1]) {
            report(Finding::NodeDuplicate { node: pair[0] });
        }

        if cpus.is_empty() {
            report(Finding::CpusMissing);
        }
        cpus.sort_unstable();
        for pair in cpus.windows(2).filter(|p| p[0].id == p[1].id) {
            report(Finding::CpuDuplicate { cpu: pair[0].id });
        }
        for cpu in cpus.iter() {
            if nodes.binary_search(&cpu.node).is_err() {
                report(Finding::CpuNodeUnknown {
                    cpu: cpu.id,
                    node: cpu.node,
                });
            }
        }
        // Siblings become neighbors. The full key keeps the order total.
        cpus.sort_unstable_by_key(|c| (c.core, *c));
        let mut cores = 0;
        let mut first = CpuId(0);
        for cpu in cpus.iter() {
            if cores > 0 && core_table[cores - 1].id == cpu.core {
                let core = &mut core_table[cores - 1];
                core.threads += 1;
                if (core.socket, core.node, core.kind) != (cpu.socket, cpu.node, cpu.kind) {
                    report(Finding::TopologyAmbiguous {
                        core: cpu.core,
                        first,
                        second: cpu.id,
                    });
                }
            } else {
                first = cpu.id;
                core_table[cores] = Core {
                    id: cpu.core,
                    socket: cpu.socket,
                    node: cpu.node,
                    kind: cpu.kind,
                    threads: 1,
                };
                cores += 1;
            }
        }
        if smt == Smt::Off {
            for core in core_table[..cores].iter().filter(|c| c.threads > 1) {
                report(Finding::SmtContradiction { core: core.id });
            }
        }

        let cores = &core_table[..cores];
        let count = |kind| cores.iter().filter(|c| c.kind == kind).count();
        let special = count(CoreKind::Performance) + count(CoreKind::Efficiency);
        if count(CoreKind::Uniform) > 0 && special > 0 {
            report(Finding::CoreKindsMixed);
        }
        check_devices(devices, pci, &mut report);
        let listed = |id| cores.binary_search_by_key(&id, |c| c.id).is_ok();
        let used = cache::normalize(caches, &listed, &mut report);
        let exists = |r| match r {
            Resource::Core(id) => cores.binary_search_by_key(&id, |c| c.id).is_ok(),
            Resource::Node(id) => nodes.binary_search(&id).is_ok(),
            Resource::Device(a) => devices.binary_search_by_key(&a, |d| d.address).is_ok(),
        };
        let known = domain::normalize(memberships, by_domain, &exists, &mut report);
        // Saying that a feature is unknown is the same as not naming it.
        features.sort_unstable_by_key(|f| (f.state == Known::Unknown, *f));
        let stated = features.partition_point(|f| f.state != Known::Unknown);
        let features = &features[..stated];
        if features.windows(2).any(|p| p[0].name == p[1].name) {
            report(Finding::FeatureDuplicate);
        }

        if memory.is_empty() {
            report(Finding::MemoryMissing);
        }
        memory.sort_unstable();
        let mut extents_ok = true;
        for m in memory.iter() {
            if !m.extent.is_valid(granule) {
                extents_ok = false;
                report(Finding::ExtentInvalid { extent: m.extent });
            }
            if nodes.binary_search(&m.node).is_err() {
                report(Finding::MemoryNodeUnknown {
                    extent: m.extent,
                    node: m.node,
                });
            }
        }
        reserved.sort_unstable_by_key(|r| (r.kind, r.extent));
        for r in reserved.iter() {
            if !r.extent.is_valid(granule) {
                extents_ok = false;
                report(Finding::ExtentInvalid { extent: r.extent });
            }
        }
        if extents_ok {
            // Sorted by start, so comparing with the furthest end so far finds
            // overlaps that are not between neighbors.
            let mut widest: Option<Extent> = None;
            for m in memory.iter() {
                if let Some(w) = widest {
                    if w.overlap(m.extent).is_some() {
                        report(Finding::MemoryOverlap {
                            first: w,
                            second: m.extent,
                        });
                    }
                }
                widest = Some(match widest {
                    Some(w) if w.end >= m.extent.end => w,
                    _ => m.extent,
                });
            }
        }
        if !ok {
            return None;
        }

        let kept = merge_memory(memory);
        let memory = &memory[..kept];
        let kept = merge(reserved, |a, b| {
            (a.kind == b.kind && b.extent.start <= a.extent.end).then_some(Reserved {
                extent: Extent::new(a.extent.start, a.extent.end.max(b.extent.end)),
                kind: a.kind,
            })
        });
        reserved[..kept].sort_unstable();
        Some(Inventory {
            platform,
            granule,
            smt,
            nodes,
            cpus,
            cores,
            memory,
            reserved: &reserved[..kept],
            pci,
            devices,
            memberships: &memberships[..known],
            by_domain: &by_domain[..known],
            caches: &caches[..used],
            features,
            layers: None,
            legacy_completeness: false,
        })
    }
}

/// Joins sorted memory pieces of one node that touch.
pub(crate) fn merge_memory(memory: &mut [Memory]) -> usize {
    merge(memory, |a, b| {
        (a.node == b.node && a.extent.end == b.extent.start).then_some(Memory {
            extent: Extent::new(a.extent.start, b.extent.end),
            node: a.node,
        })
    })
}

/// Folds neighbors in place and returns how many items remain.
fn merge<T: Copy>(items: &mut [T], join: impl Fn(T, T) -> Option<T>) -> usize {
    let mut kept = 0usize;
    for i in 0..items.len() {
        let item = items[i];
        match kept.checked_sub(1).and_then(|last| {
            let joined = join(items[last], item)?;
            Some((last, joined))
        }) {
            Some((last, joined)) => items[last] = joined,
            None => {
                items[kept] = item;
                kept += 1;
            }
        }
    }
    kept
}

impl<'a> Inventory<'a> {
    pub fn platform(&self) -> &str {
        self.platform
    }
    pub fn granule(&self) -> u64 {
        self.granule
    }
    pub fn smt(&self) -> Smt {
        self.smt
    }
    /// Sorted by identifier. A node may have no processors or no memory.
    pub fn nodes(&self) -> &[NodeId] {
        self.nodes
    }
    /// Sorted by core, then by processor, so siblings are adjacent.
    pub fn cpus(&self) -> &[Cpu] {
        self.cpus
    }
    /// Sorted by identifier.
    pub fn cores(&self) -> &[Core] {
        self.cores
    }
    /// Sorted, disjoint and merged within a node.
    pub fn memory(&self) -> &[Memory] {
        self.memory
    }
    pub fn reserved(&self) -> &[Reserved] {
        self.reserved
    }
    pub fn pci(&self) -> Completeness {
        self.pci
    }
    /// Sorted by address, bridges included.
    pub fn devices(&self) -> &[Device] {
        self.devices
    }
    pub fn device(&self, address: PciAddress) -> Option<&Device> {
        let at = self.devices.binary_search_by_key(&address, |d| d.address);
        self.devices.get(at.ok()?)
    }
    /// Where the path from a function reaches the root bus. Nothing if the path
    /// is not known. Functions of one device on the root bus count as one place.
    pub fn origin(&self, function: &Device) -> Option<PciAddress> {
        let mut at = function;
        // Bus numbers rise along a checked path, so this ends.
        loop {
            match at.parent {
                Parent::Unknown => return None,
                Parent::Bridge(up) => at = self.device(up)?,
                Parent::Root if at.role == Role::Endpoint => {
                    return Some(PciAddress {
                        function: 0,
                        ..at.address
                    });
                }
                Parent::Root => return Some(at.address),
            }
        }
    }
    /// Attaches capability layers, checked against this inventory. Nothing if
    /// they do not fit it, or if it has layers already.
    pub fn layered(mut self, raw: RawLayers<'a>, sink: &mut Sink) -> Option<Self> {
        if self.layers.is_some() {
            return None;
        }
        self.layers = Some(raw.normalize(&self, sink)?);
        Some(self)
    }
    /// The capability layers of this inventory, if it has any (format 3 and
    /// later).
    pub fn layers(&self) -> Option<&Layers<'a>> {
        self.layers.as_ref()
    }
    /// Reads a format 4 inventory that states no completeness at all as its
    /// formats before completeness was recorded did: to reproduce results
    /// made then, never by default. Changes nothing for an inventory that
    /// states completeness for any aspect.
    pub fn under_legacy_completeness(mut self) -> Self {
        self.legacy_completeness = true;
        self
    }
    /// What placement rests on: see [`Grounds`] and [`Self::placeable`].
    pub fn grounds(&self) -> Grounds {
        match &self.layers {
            None => Grounds::Legacy,
            Some(l) if l.coverage().is_empty() => match l.construction() {
                Construction::Three => Grounds::Legacy,
                Construction::Four if self.legacy_completeness => Grounds::Legacy,
                Construction::Four => Grounds::Stated,
            },
            Some(_) => Grounds::Stated,
        }
    }
    /// Whether anything may be placed on this inventory at all.
    /// Reports why not. Unknown never counts as observed:
    ///
    /// - a processor that is not listed could be the sibling of any core, so
    ///   `processors unknown` refuses (`E_PROCESSORS_INCOMPLETE`);
    /// - otherwise every one of processor enumeration, core topology, SMT
    ///   topology and memory has to be stated as observed; an aspect that is
    ///   stated otherwise, stated as unknown or not stated at all refuses
    ///   (`E_COVERAGE_INSUFFICIENT`), except under [`Grounds::Legacy`].
    ///
    /// The layers have no value for "stated as unknown": a reader that drops
    /// such a statement leaves an inventory of format 3 without any statement
    /// under legacy semantics.
    ///
    /// Plan validation applies this first; front ends may ask it earlier.
    pub fn placeable(&self, sink: &mut Sink) -> bool {
        let Some(layers) = &self.layers else {
            return true;
        };
        if layers.processors() == Completeness::Unknown {
            sink(Finding::ProcessorsIncomplete);
            return false;
        }
        if self.grounds() == Grounds::Legacy {
            return true;
        }
        let mut placeable = true;
        for aspect in Aspect::PLACEMENT {
            if layers.covered(aspect) != Some(Coverage::Observed) {
                sink(Finding::CoverageInsufficient {
                    aspect: aspect.name(),
                });
                placeable = false;
            }
        }
        placeable
    }
    /// Where the device at `index` of [`Self::devices`] sits in the list.
    pub(crate) fn index(&self, address: PciAddress) -> Option<usize> {
        self.devices
            .binary_search_by(|d| d.address.cmp(&address))
            .ok()
    }
    /// Scratch that plan validation needs for this inventory: one entry for
    /// each device. The caller lends it and owns it; validation
    /// writes every entry before it reads one and keeps nothing.
    pub fn origins_needed(&self) -> usize {
        self.devices.len()
    }
    /// The [`Self::origin`] of every device, in the order of
    /// [`Self::devices`], into `out`, asking `take` for one step before each
    /// device. False, with `out` partly written, if `take` refuses or `out`
    /// is shorter than [`Self::origins_needed`].
    ///
    /// One lookup per device: in a normalized inventory a bridge sits on a
    /// lower bus than the buses it forwards, on the same segment, so it sorts
    /// before every function behind it and its origin is already known. Were
    /// that ever not so, the origin would count as not known, which makes
    /// the device a neighbor of every other: never fewer findings.
    pub(crate) fn origins_into(
        &self,
        out: &mut [Option<PciAddress>],
        mut take: impl FnMut() -> bool,
    ) -> bool {
        if out.len() < self.devices.len() {
            return false;
        }
        for (i, d) in self.devices.iter().enumerate() {
            if !take() {
                return false;
            }
            out[i] = match d.parent {
                Parent::Unknown => None,
                Parent::Bridge(up) => match self.index(up) {
                    Some(j) if j < i => out[j],
                    _ => None,
                },
                Parent::Root if d.role == Role::Endpoint => Some(PciAddress {
                    function: 0,
                    ..d.address
                }),
                Parent::Root => Some(d.address),
            };
        }
        true
    }
    /// Endpoints that may share something with this one by their place, for
    /// example a bridge that could reset both. Never misses one, so a path that
    /// is not known counts as shared.
    pub fn neighbors<'s>(&'s self, of: &'s Device) -> impl Iterator<Item = &'s Device> {
        let here = self.origin(of);
        self.endpoints()
            .filter(move |d| near(of, here, d, self.origin(d)))
    }
    /// Functions that a holder can own.
    pub fn endpoints(&self) -> impl Iterator<Item = &Device> + Clone {
        self.devices.iter().filter(|d| d.role == Role::Endpoint)
    }
    /// Number of PCI segments with a device.
    pub fn segments(&self) -> usize {
        let new = |p: &&[Device]| p[0].address.segment != p[1].address.segment;
        let more = self.devices.windows(2).filter(new).count();
        usize::from(!self.devices.is_empty()) + more
    }
    /// Known memberships, sorted by kind and resource.
    pub fn memberships(&self) -> &[Membership] {
        self.memberships
    }
    /// What is known about one dependency. Nothing means unknown.
    pub fn membership(&self, kind: DomainKind, resource: Resource) -> Option<&Membership> {
        let rows = self.memberships;
        let at = rows.binary_search_by_key(&(kind, resource), |m| (m.kind, m.resource));
        rows.get(at.ok()?)
    }
    /// Everything in one domain, sorted by resource.
    pub fn members(&self, kind: DomainKind, domain: Domain) -> &[Membership] {
        let rows = self.by_domain;
        let from = rows.partition_point(|m| (m.kind, m.domain) < (kind, domain));
        let to = rows.partition_point(|m| (m.kind, m.domain) <= (kind, domain));
        &rows[from..to]
    }
    /// Sorted by level, kind and core. A core that is missing at a level has an
    /// unknown cache there, or none.
    pub fn caches(&self) -> &[CacheUse] {
        self.caches
    }
    pub fn cache(&self, level: u8, kind: CacheKind, core: CoreId) -> Option<&CacheUse> {
        cache::find(self.caches, level, kind, core)
    }
    /// Sorted by name.
    pub fn features(&self) -> &[Feature<'_>] {
        self.features
    }
    pub fn feature(&self, name: &str) -> Known {
        let at = self.features.binary_search_by_key(&name, |f| f.name);
        at.map_or(Known::Unknown, |at| self.features[at].state)
    }
    pub fn core(&self, id: CoreId) -> Option<&Core> {
        let at = self.cores.binary_search_by_key(&id, |c| c.id).ok()?;
        self.cores.get(at)
    }
    /// Every logical processor of a core. A core is always owned whole.
    pub fn siblings(&self, id: CoreId) -> &[Cpu] {
        let from = self.cpus.partition_point(|c| c.core < id);
        let to = self.cpus.partition_point(|c| c.core <= id);
        &self.cpus[from..to]
    }
    /// Usable memory that no reservation touches, in address order.
    pub fn available(&self, visit: &mut dyn FnMut(Memory)) {
        free(self.memory, self.reserved.iter().map(|r| r.extent), visit);
    }
    /// Whether usable memory covers the extent without a gap. Nodes may differ.
    pub(crate) fn covers(&self, extent: Extent) -> bool {
        let mut at = extent.start;
        for m in touched(self.memory, extent) {
            if m.extent.start <= at && at < m.extent.end {
                at = m.extent.end;
            }
        }
        at >= extent.end
    }
}

/// Whether endpoint `d`, whose origin is `there`, may share something with
/// `of`, whose origin is `here`, by their place: the rule of
/// [`Inventory::neighbors`] and of plan validation, in one place. A path
/// that is not known counts as shared.
pub(crate) fn near(
    of: &Device,
    here: Option<PciAddress>,
    d: &Device,
    there: Option<PciAddress>,
) -> bool {
    d.address != of.address
        && d.address.segment == of.address.segment
        && (here.is_none() || there.is_none() || here == there)
}
