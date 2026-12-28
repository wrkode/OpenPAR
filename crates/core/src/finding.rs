// SPDX-License-Identifier: Apache-2.0
use crate::capability::Capability;
use crate::{
    CoreId, CoreKind, CpuId, DomainKind, Extent, Holder, NodeId, PciAddress, ReservedKind,
    Resource, SocketId,
};
use core::fmt;

/// Receives findings in a deterministic order.
pub type Sink<'s> = dyn FnMut(Finding) + 's;

/// Who owns the other side of a shared domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Holder(Holder),
    Nobody,
}

/// What kind of answer a rejection is. The names are stable. Whoever asked can
/// tell from them what would help: another request, another machine, another
/// placement, another runtime or more evidence.
///
/// Reasons about a description of a machine have no category, because they do
/// not answer a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// Wrong in itself, or names something that cannot be claimed here.
    InvalidRequest,
    /// Proven: more was asked of the machine, a node or a kind of core than it
    /// has.
    InsufficientResources,
    /// Proven: no placement meets the constraints, although every total would
    /// suffice.
    UnsatisfiableConstraints,
    /// The planner gave up. A placement may exist.
    NoPlacementFound,
    /// Known not to be provided, or to fail.
    UnsupportedCapability,
    /// Something that has to be known is not known well enough.
    InsufficientEvidence,
    /// The check did not finish. It says nothing about the request.
    BudgetExhausted,
}

impl Category {
    pub const ALL: [Self; 7] = [
        Self::InvalidRequest,
        Self::InsufficientResources,
        Self::UnsatisfiableConstraints,
        Self::NoPlacementFound,
        Self::UnsupportedCapability,
        Self::InsufficientEvidence,
        Self::BudgetExhausted,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidRequest => "InvalidRequest",
            Self::InsufficientResources => "InsufficientResources",
            Self::UnsatisfiableConstraints => "UnsatisfiableConstraints",
            Self::NoPlacementFound => "NoPlacementFound",
            Self::UnsupportedCapability => "UnsupportedCapability",
            Self::InsufficientEvidence => "InsufficientEvidence",
            Self::BudgetExhausted => "BudgetExhausted",
        }
    }
}

/// The part of a machine that a request may draw from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pool {
    pub node: Option<NodeId>,
    pub kind: Option<CoreKind>,
}

impl fmt::Display for Pool {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.node {
            None => f.write_str("machine")?,
            Some(n) => write!(f, "node:{n}")?,
        }
        match self.kind {
            None => Ok(()),
            Some(k) => write!(f, "/{k}"),
        }
    }
}

/// What a reason is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thing {
    Cpu(CpuId),
    Extent(Extent),
    Resource(Resource),
}

/// The parts of a reason that a program can act on. Parts that do not apply
/// are absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Details {
    pub code: &'static str,
    pub category: Option<Category>,
    pub holder: Option<Holder>,
    pub thing: Option<Thing>,
    /// The other owner in a conflict.
    pub conflict: Option<Owner>,
    /// The member that ties the two owners together.
    pub through: Option<Resource>,
    pub dependency: Option<DomainKind>,
    pub capability: Option<Capability>,
    /// What is wrong with the evidence.
    pub evidence: Option<&'static str>,
    pub explanation: &'static str,
}

macro_rules! findings {
    ($($(#[$doc:meta])* $name:ident $({ $($field:ident: $ty:ty),* })? = $code:literal, $text:literal;)*) => {
        /// A reason to reject, with the resource and the holders involved.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Finding {
            $($(#[$doc])* $name $({ $($field: $ty),* })?,)*
        }
        impl Finding {
            /// Every identifier. They are stable: never reuse or repurpose one.
            pub const CODES: &'static [&'static str] = &[$($code),*];
            pub const fn code(&self) -> &'static str {
                match self {
                    $(Self::$name $({ $($field: _),* })? => $code,)*
                }
            }
            /// What it means, in words.
            pub const fn explanation(&self) -> &'static str {
                match self {
                    $(Self::$name $({ $($field: _),* })? => $text,)*
                }
            }
        }
        impl fmt::Display for Finding {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(self.code())?;
                match self {
                    $(Self::$name $({ $($field),* })? => {
                        $($(write!(f, " {}={}", stringify!($field), $field)?;)*)?
                    })*
                }
                Ok(())
            }
        }
    };
}

findings! {
    LabelInvalid = "E_LABEL_INVALID", "A name is empty, too long or has characters other than letters, digits, dot, underscore and hyphen.";
    GranuleInvalid { granule: u64 } = "E_GRANULE_INVALID", "The allocation granule is not a power of two.";
    BufferTooSmall { needed: usize, given: usize } = "E_BUFFER_TOO_SMALL", "The caller lent too little scratch space.";
    CpusMissing = "E_CPUS_MISSING", "The inventory lists no processor.";
    MemoryMissing = "E_MEMORY_MISSING", "The inventory lists no usable memory.";
    SmtUnknown = "E_SMT_UNKNOWN", "It is not known whether SMT is on, so a hidden sibling cannot be ruled out.";
    SmtContradiction { core: CoreId } = "E_SMT_CONTRADICTION", "SMT is reported off, yet this core has more than one processor.";
    NodeDuplicate { node: NodeId } = "E_NODE_DUPLICATE", "The node is listed twice.";
    CpuDuplicate { cpu: CpuId } = "E_CPU_DUPLICATE", "The processor is listed twice.";
    CpuNodeUnknown { cpu: CpuId, node: NodeId } = "E_CPU_NODE_UNKNOWN", "The processor is on a node that is not listed.";
    MemoryNodeUnknown { extent: Extent, node: NodeId } = "E_MEMORY_NODE_UNKNOWN", "The memory is on a node that is not listed.";
    TopologyAmbiguous { core: CoreId, first: CpuId, second: CpuId } = "E_TOPOLOGY_AMBIGUOUS", "Two processors describe the same core differently.";
    ExtentInvalid { extent: Extent } = "E_EXTENT_INVALID", "An extent of the inventory is empty, reversed or not aligned.";
    MemoryOverlap { first: Extent, second: Extent } = "E_MEMORY_OVERLAP", "Two usable extents overlap.";
    DeviceInvalid { device: PciAddress } = "E_DEVICE_INVALID", "The device address or class is out of range.";
    DeviceDuplicate { device: PciAddress } = "E_DEVICE_DUPLICATE", "The device is listed twice.";
    BridgeInvalid { device: PciAddress } = "E_BRIDGE_INVALID", "The bridge forwards buses that are not above its own.";
    ParentContradictory { device: PciAddress, parent: PciAddress } = "E_PARENT_CONTRADICTORY", "Bus numbers do not agree with the bridge that is said to be above this device.";
    DomainResourceUnknown { kind: DomainKind, resource: Resource } = "E_DOMAIN_RESOURCE_UNKNOWN", "A dependency domain names a resource that is not listed.";
    DomainMisplaced { kind: DomainKind, resource: Resource } = "E_DOMAIN_MISPLACED", "This kind of dependency does not apply to this kind of resource.";
    DomainContradictory { kind: DomainKind, resource: Resource } = "E_DOMAIN_CONTRADICTORY", "Two sources put the resource in different domains.";
    FeatureDuplicate = "E_FEATURE_DUPLICATE", "A platform feature is listed twice.";
    FactContradictory = "E_FACT_CONTRADICTORY", "A fact or a setting of the discovery environment is stated twice, differently.";
    FactUnqualifiable = "E_FACT_UNQUALIFIABLE", "Physically qualified behavior needs an authenticated record of a trial, and no file can be one.";
    FactMismatch = "E_FACT_MISMATCH", "The platform features are not exactly the facts that were observed or derived.";
    OfflineListed { cpu: CpuId } = "E_OFFLINE_LISTED", "The processor is listed, and also said to be switched off.";
    EnvironmentUnknown = "E_ENVIRONMENT_UNKNOWN", "The discovery environment is neither linux nor uefi.";
    TopologyNotCanonical { cpu: CpuId } = "E_TOPOLOGY_NOT_CANONICAL", "Under construction 4 each core, die and socket is named by the smallest processor identifier in it, each processor is in exactly one die, a core in one die and a die in one socket.";
    NumberingContradictory { cpu: CpuId } = "E_NUMBERING_CONTRADICTORY", "The discovery environment's own numbers do not group the processors as the topology does, or name two processors alike.";
    CoverageInsufficient { aspect: &'static str } = "E_COVERAGE_INSUFFICIENT", "Part of the machine that placement depends on was not observed in full: derived, incomplete, declared or not observed.";
    OfflineComplete = "E_OFFLINE_COMPLETE", "Some processors are switched off, so the list of processors cannot be complete.";
    ProcessorsIncomplete = "E_PROCESSORS_INCOMPLETE", "The list of processors may be incomplete, so a hidden sibling of a claimed core cannot be ruled out.";
    CoreKindsMixed = "E_CORE_KINDS_MIXED", "Some cores are said to be of the only kind, and some of another.";
    CacheInvalid { core: CoreId } = "E_CACHE_INVALID", "A cache has no level or size, or is used by a core that is not listed.";
    CacheContradictory { core: CoreId } = "E_CACHE_CONTRADICTORY", "The caches do not form a hierarchy, or two rows describe one cache differently.";
    VirtualContradictory { device: PciAddress, physical: PciAddress } = "E_VIRTUAL_CONTRADICTORY", "A virtual function needs a physical function on its segment that is listed, has virtual functions and is not virtual itself.";
    VirtualCount { device: PciAddress, enabled: u32, listed: u32 } = "E_VIRTUAL_COUNT", "The physical function does not have as many virtual functions as it says.";
    MonitorMissing = "E_MONITOR_MISSING", "The plan has no claim for the monitor.";
    PartitionMissing = "E_PARTITION_MISSING", "The plan has no partition.";
    HolderDuplicate { holder: Holder } = "E_HOLDER_DUPLICATE", "Two claims have the same holder.";
    CoresNotClaimed { holder: Holder } = "E_CORES_NOT_CLAIMED", "The holder needs at least one core.";
    MemoryNotClaimed { holder: Holder } = "E_MEMORY_NOT_CLAIMED", "The holder needs memory.";
    ResidentMonitorClaimsCores = "E_RESIDENT_MONITOR_CORES", "A resident monitor runs on partition cores and cannot claim its own.";
    SeparationNotApplicable { holder: Holder } = "E_SEPARATION_NOT_APPLICABLE", "Only partitions can ask for separate power or failure domains.";
    ResidentMonitorLocality = "E_RESIDENT_MONITOR_LOCALITY", "A resident monitor runs wherever partitions run, so it cannot promise a node or a kind of core.";
    ClaimExtentInvalid { holder: Holder, extent: Extent } = "E_CLAIM_EXTENT_INVALID", "A claimed extent is empty, reversed or not aligned.";
    CoreUnknown { holder: Holder, core: CoreId } = "E_CORE_UNKNOWN", "The claimed core does not exist.";
    CoreRepeated { holder: Holder, core: CoreId } = "E_CORE_REPEATED", "The holder names the core twice.";
    CoreConflict { core: CoreId, first: Holder, second: Holder } = "E_CORE_CONFLICT", "Two holders claim the same core.";
    MemoryOutside { holder: Holder, extent: Extent } = "E_MEMORY_OUTSIDE", "Part of the claimed memory is not usable memory.";
    MemoryReserved { holder: Holder, extent: Extent, kind: ReservedKind } = "E_MEMORY_RESERVED", "The claimed memory is reserved.";
    MemoryRepeated { holder: Holder, extent: Extent } = "E_MEMORY_REPEATED", "The holder names the memory twice.";
    MemoryConflict { extent: Extent, first: Holder, second: Holder } = "E_MEMORY_CONFLICT", "Two holders claim the same memory.";
    LocalityBroken { holder: Holder, wanted: NodeId, found: NodeId } = "E_LOCALITY_BROKEN", "The claim is not on one node, or not on the wanted one.";
    CoreKindBroken { holder: Holder, core: CoreId, wanted: CoreKind, found: CoreKind } = "E_CORE_KIND_BROKEN", "The core is not of the wanted kind.";
    DeviceListUnknown { holder: Holder } = "E_DEVICE_LIST_UNKNOWN", "The list of devices may be incomplete, so a device that shares a dependency with a claimed one could be missing from it.";
    DeviceUnknown { holder: Holder, device: PciAddress } = "E_DEVICE_UNKNOWN", "The claimed device does not exist in the inventory.";
    DeviceRepeated { holder: Holder, device: PciAddress } = "E_DEVICE_REPEATED", "The holder names the device twice.";
    DeviceConflict { device: PciAddress, first: Holder, second: Holder } = "E_DEVICE_CONFLICT", "Two holders claim the same device.";
    DeviceNotAssignable { holder: Holder, device: PciAddress } = "E_DEVICE_NOT_ASSIGNABLE", "Bridges belong to the platform and cannot be claimed.";
    /// `other` is the physical function or one of its virtual ones.
    VirtualSplit { holder: Holder, device: PciAddress, other: PciAddress, owner: Owner } = "E_VIRTUAL_SPLIT", "A physical function controls its virtual functions and resets them with itself. So they need one owner.";
    DeviceFirmwareDma { holder: Holder, device: PciAddress } = "E_DEVICE_FIRMWARE_DMA", "Firmware relies on memory traffic of this device, which isolation would break.";
    DeviceFirmwareDmaUnknown { holder: Holder, device: PciAddress } = "E_DEVICE_FIRMWARE_DMA_UNKNOWN", "It is not known whether firmware relies on memory traffic of this device.";
    DomainUnknown { holder: Holder, resource: Resource, kind: DomainKind } = "E_DOMAIN_UNKNOWN", "It is not known what else shares this dependency, so separation cannot be shown.";
    DomainUnisolated { holder: Holder, resource: Resource, kind: DomainKind } = "E_DOMAIN_UNISOLATED", "This resource is known to have no boundary of this kind.";
    /// `other` is the member that this holder does not own.
    DomainSplit { holder: Holder, resource: Resource, kind: DomainKind, other: Resource, owner: Owner } = "E_DOMAIN_SPLIT", "The two resources depend on each other but do not have the same owner.";
    SizeInvalid { holder: Holder, bytes: u64 } = "E_SIZE_INVALID", "The requested size is zero or not a multiple of the granule.";
    /// Proven by adding up. Counts every holder that can draw only from this
    /// part of the machine, after exact claims are taken out.
    CoresExhausted { pool: Pool, wanted: u64, available: u64 } = "E_CORES_EXHAUSTED", "All requests together need more cores than this part of the machine has.";
    MemoryExhausted { pool: Pool, wanted: u64, available: u64 } = "E_MEMORY_EXHAUSTED", "All requests together need more memory than this part of the machine has.";
    /// Proven: not even without the other requests that can still move.
    NoNodeLargeEnough { holder: Holder, cores: u64, bytes: u64 } = "E_NO_NODE_LARGE_ENOUGH", "No single node has what this holder needs, even if the other movable requests were absent.";
    NoNodeFits { holder: Holder, cores: u64, bytes: u64 } = "E_NO_NODE_FITS", "The planner found no single node with enough left. Another placement may exist. Exact requests can state it.";
    PlacementNotFound { holder: Holder, cores: u64, bytes: u64 } = "E_PLACEMENT_NOT_FOUND", "The planner found too little left for this holder. Another placement may exist. Exact requests can state it.";
    /// Says nothing about the plan, neither good nor bad.
    BudgetExhausted = "E_BUDGET_EXHAUSTED", "The check used up the work that it was allowed and stopped. The request may be fine or not.";
    /// Comes last. There were more reasons, and some parts were not checked.
    ReasonsTruncated = "E_REASONS_TRUNCATED", "Enough reasons were found. The check stopped, so there may be others.";
    SeparationNotFound { holder: Holder, resource: Resource, kind: DomainKind } = "E_SEPARATION_NOT_FOUND", "The planner does not search for separate domains, and the place that it picked is not separate. Another placement may exist. Exact requests can state it.";
}

impl Finding {
    /// Nothing for reasons about the description of a machine.
    pub const fn category(&self) -> Option<Category> {
        Some(match self {
            Self::LabelInvalid
            | Self::GranuleInvalid { .. }
            | Self::BufferTooSmall { .. }
            | Self::CpusMissing
            | Self::MemoryMissing
            | Self::SmtUnknown
            | Self::SmtContradiction { .. }
            | Self::NodeDuplicate { .. }
            | Self::CpuDuplicate { .. }
            | Self::CpuNodeUnknown { .. }
            | Self::MemoryNodeUnknown { .. }
            | Self::TopologyAmbiguous { .. }
            | Self::ExtentInvalid { .. }
            | Self::MemoryOverlap { .. }
            | Self::DeviceInvalid { .. }
            | Self::DeviceDuplicate { .. }
            | Self::BridgeInvalid { .. }
            | Self::ParentContradictory { .. }
            | Self::DomainResourceUnknown { .. }
            | Self::DomainMisplaced { .. }
            | Self::DomainContradictory { .. }
            | Self::ReasonsTruncated
            | Self::CoreKindsMixed
            | Self::CacheInvalid { .. }
            | Self::CacheContradictory { .. }
            | Self::VirtualContradictory { .. }
            | Self::VirtualCount { .. }
            | Self::FeatureDuplicate
            | Self::FactContradictory
            | Self::FactUnqualifiable
            | Self::FactMismatch
            | Self::OfflineListed { .. }
            | Self::OfflineComplete
            | Self::TopologyNotCanonical { .. }
            | Self::NumberingContradictory { .. }
            | Self::EnvironmentUnknown => return None,
            Self::ProcessorsIncomplete | Self::CoverageInsufficient { .. } => {
                Category::InsufficientEvidence
            }
            Self::BudgetExhausted => Category::BudgetExhausted,
            Self::MonitorMissing
            | Self::PartitionMissing
            | Self::HolderDuplicate { .. }
            | Self::CoresNotClaimed { .. }
            | Self::MemoryNotClaimed { .. }
            | Self::ResidentMonitorClaimsCores
            | Self::ResidentMonitorLocality
            | Self::SeparationNotApplicable { .. }
            | Self::ClaimExtentInvalid { .. }
            | Self::CoreUnknown { .. }
            | Self::CoreRepeated { .. }
            | Self::CoreConflict { .. }
            | Self::MemoryOutside { .. }
            | Self::MemoryReserved { .. }
            | Self::MemoryRepeated { .. }
            | Self::MemoryConflict { .. }
            | Self::DeviceUnknown { .. }
            | Self::DeviceRepeated { .. }
            | Self::DeviceConflict { .. }
            | Self::DeviceNotAssignable { .. }
            | Self::SizeInvalid { .. } => Category::InvalidRequest,
            Self::CoresExhausted { .. } | Self::MemoryExhausted { .. } => {
                Category::InsufficientResources
            }
            Self::CoreKindBroken {
                found: CoreKind::Unknown,
                ..
            } => Category::InsufficientEvidence,
            // These are about exact claims, so nothing is left to move.
            Self::LocalityBroken { .. }
            | Self::CoreKindBroken { .. }
            | Self::DeviceFirmwareDma { .. }
            | Self::VirtualSplit { .. }
            | Self::DomainUnisolated { .. }
            | Self::DomainSplit { .. }
            | Self::NoNodeLargeEnough { .. } => Category::UnsatisfiableConstraints,
            Self::NoNodeFits { .. }
            | Self::PlacementNotFound { .. }
            | Self::SeparationNotFound { .. } => Category::NoPlacementFound,
            Self::DeviceListUnknown { .. }
            | Self::DeviceFirmwareDmaUnknown { .. }
            | Self::DomainUnknown { .. } => Category::InsufficientEvidence,
        })
    }
    pub fn details(&self) -> Details {
        let mut d = Details {
            code: self.code(),
            category: self.category(),
            explanation: self.explanation(),
            ..Details::default()
        };
        let core = |id| Some(Thing::Resource(Resource::Core(id)));
        let node = |id| Some(Thing::Resource(Resource::Node(id)));
        let pci = |a| Some(Thing::Resource(Resource::Device(a)));
        match *self {
            Self::LabelInvalid
            | Self::GranuleInvalid { .. }
            | Self::BufferTooSmall { .. }
            | Self::CpusMissing
            | Self::MemoryMissing
            | Self::SmtUnknown
            | Self::FeatureDuplicate
            | Self::FactContradictory
            | Self::FactUnqualifiable
            | Self::FactMismatch
            | Self::OfflineComplete
            | Self::EnvironmentUnknown
            | Self::CoverageInsufficient { .. }
            | Self::ProcessorsIncomplete
            | Self::CoreKindsMixed
            | Self::BudgetExhausted
            | Self::ReasonsTruncated
            | Self::CoresExhausted { .. }
            | Self::MemoryExhausted { .. }
            | Self::MonitorMissing
            | Self::PartitionMissing => {}
            Self::ResidentMonitorClaimsCores | Self::ResidentMonitorLocality => {
                d.holder = Some(Holder::Monitor);
            }
            Self::SmtContradiction { core: id } | Self::TopologyAmbiguous { core: id, .. } => {
                d.thing = core(id);
            }
            Self::CacheInvalid { core: id } | Self::CacheContradictory { core: id } => {
                d.thing = core(id);
            }
            Self::VirtualContradictory { device, physical } => {
                d.thing = pci(device);
                d.through = Some(Resource::Device(physical));
            }
            Self::VirtualSplit {
                holder,
                device,
                other,
                owner,
            } => {
                d.holder = Some(holder);
                d.thing = pci(device);
                d.through = Some(Resource::Device(other));
                d.conflict = Some(owner);
            }
            Self::NodeDuplicate { node: id } => d.thing = node(id),
            Self::CpuDuplicate { cpu }
            | Self::CpuNodeUnknown { cpu, .. }
            | Self::OfflineListed { cpu }
            | Self::TopologyNotCanonical { cpu }
            | Self::NumberingContradictory { cpu } => {
                d.thing = Some(Thing::Cpu(cpu));
            }
            Self::MemoryNodeUnknown { extent, .. } | Self::ExtentInvalid { extent } => {
                d.thing = Some(Thing::Extent(extent));
            }
            Self::MemoryOverlap { second, .. } => d.thing = Some(Thing::Extent(second)),
            Self::DeviceInvalid { device }
            | Self::DeviceDuplicate { device }
            | Self::VirtualCount { device, .. }
            | Self::BridgeInvalid { device } => d.thing = pci(device),
            Self::ParentContradictory { device, parent } => {
                d.thing = pci(device);
                d.through = Some(Resource::Device(parent));
            }
            Self::DomainResourceUnknown { kind, resource }
            | Self::DomainMisplaced { kind, resource }
            | Self::DomainContradictory { kind, resource } => {
                d.thing = Some(Thing::Resource(resource));
                d.dependency = Some(kind);
            }
            Self::HolderDuplicate { holder }
            | Self::CoresNotClaimed { holder }
            | Self::DeviceListUnknown { holder }
            | Self::MemoryNotClaimed { holder }
            | Self::SeparationNotApplicable { holder }
            | Self::SizeInvalid { holder, .. }
            | Self::NoNodeLargeEnough { holder, .. }
            | Self::PlacementNotFound { holder, .. }
            | Self::NoNodeFits { holder, .. } => d.holder = Some(holder),
            Self::LocalityBroken { holder, found, .. } => {
                d.holder = Some(holder);
                d.thing = node(found);
            }
            Self::CoreUnknown { holder, core: id }
            | Self::CoreRepeated { holder, core: id }
            | Self::CoreKindBroken {
                holder, core: id, ..
            } => {
                d.holder = Some(holder);
                d.thing = core(id);
            }
            Self::ClaimExtentInvalid { holder, extent }
            | Self::MemoryOutside { holder, extent }
            | Self::MemoryReserved { holder, extent, .. }
            | Self::MemoryRepeated { holder, extent } => {
                d.holder = Some(holder);
                d.thing = Some(Thing::Extent(extent));
            }
            Self::DeviceUnknown { holder, device }
            | Self::DeviceRepeated { holder, device }
            | Self::DeviceNotAssignable { holder, device }
            | Self::DeviceFirmwareDma { holder, device }
            | Self::DeviceFirmwareDmaUnknown { holder, device } => {
                d.holder = Some(holder);
                d.thing = pci(device);
            }
            Self::CoreConflict {
                core: id,
                first,
                second,
            } => {
                d.holder = Some(second);
                d.conflict = Some(Owner::Holder(first));
                d.thing = core(id);
            }
            Self::MemoryConflict {
                extent,
                first,
                second,
            } => {
                d.holder = Some(second);
                d.conflict = Some(Owner::Holder(first));
                d.thing = Some(Thing::Extent(extent));
            }
            Self::DeviceConflict {
                device,
                first,
                second,
            } => {
                d.holder = Some(second);
                d.conflict = Some(Owner::Holder(first));
                d.thing = pci(device);
            }
            Self::SeparationNotFound {
                holder,
                resource,
                kind,
            }
            | Self::DomainUnknown {
                holder,
                resource,
                kind,
            }
            | Self::DomainUnisolated {
                holder,
                resource,
                kind,
            } => {
                d.holder = Some(holder);
                d.thing = Some(Thing::Resource(resource));
                d.dependency = Some(kind);
            }
            Self::DomainSplit {
                holder,
                resource,
                kind,
                other,
                owner,
            } => {
                d.holder = Some(holder);
                d.thing = Some(Thing::Resource(resource));
                d.dependency = Some(kind);
                d.through = Some(other);
                d.conflict = Some(owner);
            }
        }
        d
    }
}

impl fmt::Display for Thing {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Cpu(id) => write!(f, "cpu:{id}"),
            Self::Extent(e) => write!(f, "memory:{e}"),
            Self::Resource(r) => r.fmt(f),
        }
    }
}
impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Holder(h) => h.fmt(f),
            Self::Nobody => f.write_str("unassigned"),
        }
    }
}
impl fmt::Display for CoreKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Uniform => "uniform",
            Self::Performance => "performance",
            Self::Efficiency => "efficiency",
            Self::Unknown => "unknown",
        })
    }
}
impl fmt::Display for Extent {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[{:#x},{:#x})", self.start, self.end)
    }
}
impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Monitor => f.write_str("monitor"),
            Self::Partition(id) => write!(f, "partition:{id}"),
            Self::Held(id) => write!(f, "held:{id}"),
        }
    }
}
impl fmt::Display for ReservedKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Firmware => "firmware",
            Self::DeviceDma => "device-dma",
            Self::Device => "device",
            Self::Other => "other",
        })
    }
}
macro_rules! plain {
    ($($name:ident),*) => {$(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    )*};
}
plain!(CpuId, CoreId, NodeId, SocketId);
