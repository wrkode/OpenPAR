// SPDX-License-Identifier: Apache-2.0
use crate::{Completeness, CoreId, Finding, NodeId, Sink};
use core::fmt;

/// Address of a PCI function. The segment is part of the identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciAddress {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciAddress {
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self {
            segment,
            bus,
            device,
            function,
        }
    }
    pub const fn is_valid(self) -> bool {
        self.device < 32 && self.function < 8
    }
}

/// An answer that may be missing. Missing is never read as "no".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Known {
    Yes,
    No,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Parent {
    /// Directly on a root bus.
    Root,
    Bridge(PciAddress),
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    #[default]
    Endpoint,
    /// Forwards buses `secondary` to `subordinate`. Belongs to the platform and
    /// cannot be assigned.
    Bridge { secondary: u8, subordinate: u8 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Device {
    pub address: PciAddress,
    /// PCI class code, 24 bits.
    pub class: u32,
    pub role: Role,
    pub parent: Parent,
    /// Firmware set up memory traffic for this device before the monitor runs.
    pub firmware_dma: Known,
    /// Whether hardware that can filter its interrupt messages stands between
    /// this device and the processors. Any device that writes to memory can
    /// send such messages, whether or not somebody owns it.
    pub remapped: Known,
    /// For a virtual function, the physical function that it belongs to.
    pub physical: Option<PciAddress>,
    /// For a physical function, how many virtual ones are enabled.
    pub virtuals: u16,
}

/// Something that can belong to a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    Core(CoreId),
    Node(NodeId),
    Device(PciAddress),
}

/// Ways in which resources depend on each other. They are recorded one by one.
/// None is ever derived from another: devices that the DMA hardware can tell
/// apart may still be reset together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DomainKind {
    /// Members can reach each other, or cannot be told apart, by DMA.
    Dma,
    /// Members share interrupt delivery or the means to restrict it.
    Interrupt,
    /// Resetting one member resets or disturbs the others.
    Reset,
    /// Members lose or change power together.
    Power,
    /// Members fail together.
    Failure,
}

impl DomainKind {
    pub const ALL: [Self; 5] = [
        Self::Dma,
        Self::Interrupt,
        Self::Reset,
        Self::Power,
        Self::Failure,
    ];
    /// Needed for every device that a holder owns.
    pub const ISOLATION: [Self; 3] = [Self::Dma, Self::Interrupt, Self::Reset];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Dma => "dma",
            Self::Interrupt => "interrupt",
            Self::Reset => "reset",
            Self::Power => "power",
            Self::Failure => "failure",
        }
    }
    const fn applies_to(self, resource: Resource) -> bool {
        matches!(resource, Resource::Device(_)) || matches!(self, Self::Power | Self::Failure)
    }
}

/// How a membership came to be known, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Basis {
    /// Concluded from something else, for example from an advertised feature.
    Inferred,
    /// Stated by firmware or the operating system.
    Reported,
    /// Seen to happen in a controlled trial.
    Observed,
}

impl Basis {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inferred => "inferred",
            Self::Reported => "reported",
            Self::Observed => "observed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    Unknown,
    /// Known to have no boundary at all.
    Unisolated,
    /// Input only. The number groups members and means nothing else, since
    /// platforms renumber their groups from boot to boot.
    Label(u64),
    /// Named by its lowest member. Normalized inventories use only this form.
    Led(Resource),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Membership {
    pub kind: DomainKind,
    pub resource: Resource,
    pub domain: Domain,
    pub basis: Basis,
}

impl Default for Membership {
    fn default() -> Self {
        Self {
            kind: DomainKind::Dma,
            resource: Resource::Core(CoreId(0)),
            domain: Domain::Unknown,
            basis: Basis::Inferred,
        }
    }
}

/// Checks the devices and their places. Sorted on return.
pub(crate) fn check_devices(devices: &mut [Device], pci: Completeness, report: &mut Sink) {
    devices.sort_unstable();
    for pair in devices.windows(2) {
        if pair[0].address == pair[1].address {
            report(Finding::DeviceDuplicate {
                device: pair[0].address,
            });
        }
    }
    let find = |address| {
        let at = devices.binary_search_by_key(&address, |d: &Device| d.address);
        at.ok().map(|at| devices[at])
    };
    for d in devices.iter() {
        let device = d.address;
        if !device.is_valid() || d.class >= 1 << 24 {
            report(Finding::DeviceInvalid { device });
        }
        if let Some(physical) = d.physical {
            let fits = |p: Device| {
                p.address.segment == device.segment
                    && p.role == Role::Endpoint
                    && d.role == Role::Endpoint
                    && p.physical.is_none()
                    && p.virtuals > 0
                    && d.virtuals == 0
            };
            if !find(physical).is_some_and(fits) {
                report(Finding::VirtualContradictory { device, physical });
            }
        }
        if d.virtuals > 0 {
            let own = devices.iter().filter(|o| o.physical == Some(device));
            let (enabled, listed) = (u32::from(d.virtuals), own.count() as u32);
            // An incomplete list may lack some, but never has too many.
            if listed > enabled || listed < enabled && pci == Completeness::Complete {
                report(Finding::VirtualCount {
                    device,
                    enabled,
                    listed,
                });
            }
        }
        if let Role::Bridge {
            secondary,
            subordinate,
        } = d.role
        {
            if !(device.bus < secondary && secondary <= subordinate) {
                report(Finding::BridgeInvalid { device });
            }
            // Two bridges forward separate buses, or one is below the other.
            let tangled = |o: &&Device| {
                let Role::Bridge {
                    secondary: s,
                    subordinate: t,
                } = o.role
                else {
                    return false;
                };
                let inside = |bus: u8, first: u8, last: u8| first <= bus && bus <= last;
                let below = inside(device.bus, s, t) && subordinate <= t;
                let above = inside(o.address.bus, secondary, subordinate) && t <= subordinate;
                o.address.segment == device.segment
                    && o.address < device
                    && s <= subordinate
                    && secondary <= t
                    && !(below && s < secondary || above && secondary < s)
            };
            if let Some(other) = devices.iter().find(tangled) {
                report(Finding::ParentContradictory {
                    device,
                    parent: other.address,
                });
            }
        }
        match d.parent {
            Parent::Unknown => {}
            // A root bus has no bridge above it.
            Parent::Root => {
                let above = |o: &&Device| {
                    o.address.segment == device.segment
                        && matches!(o.role, Role::Bridge { secondary, subordinate }
                            if secondary <= device.bus && device.bus <= subordinate)
                };
                if let Some(bridge) = devices.iter().find(above) {
                    report(Finding::ParentContradictory {
                        device,
                        parent: bridge.address,
                    });
                }
            }
            Parent::Bridge(parent) => {
                // The bus numbers also rule out cycles, because every bridge
                // sits on a lower bus than the ones it forwards.
                let fits = match find(parent).map(|p| (p.address, p.role)) {
                    Some((
                        at,
                        Role::Bridge {
                            secondary,
                            subordinate,
                        },
                    )) => {
                        at.segment == device.segment
                            // Virtual functions may use further bus numbers.
                            && (device.bus == secondary
                                || d.physical.is_some()
                                    && secondary <= device.bus
                                    && device.bus <= subordinate)
                            && match d.role {
                                Role::Bridge { subordinate: s, .. } => s <= subordinate,
                                Role::Endpoint => true,
                            }
                    }
                    _ => false,
                };
                if !fits {
                    report(Finding::ParentContradictory { device, parent });
                }
            }
        }
    }
}

/// Merges reports about the same membership, names each domain after its lowest
/// member and fills both orders. Returns how many rows remain. A resource that
/// is missing from a kind is unknown, and so are rows that say unknown.
pub(crate) fn normalize(
    rows: &mut [Membership],
    by_domain: &mut [Membership],
    exists: &dyn Fn(Resource) -> bool,
    report: &mut Sink,
) -> usize {
    rows.sort_unstable();
    for m in rows.iter() {
        let (kind, resource) = (m.kind, m.resource);
        if !kind.applies_to(resource) || matches!(m.domain, Domain::Led(_)) {
            report(Finding::DomainMisplaced { kind, resource });
        } else if !exists(resource) {
            report(Finding::DomainResourceUnknown { kind, resource });
        }
    }
    let mut kept: usize = 0;
    for i in 0..rows.len() {
        let row = rows[i];
        if row.domain == Domain::Unknown {
            continue;
        }
        match kept.checked_sub(1).map(|last| (last, rows[last])) {
            Some((last, seen)) if (seen.kind, seen.resource) == (row.kind, row.resource) => {
                if seen.domain == row.domain {
                    rows[last].basis = seen.basis.max(row.basis);
                } else {
                    report(Finding::DomainContradictory {
                        kind: row.kind,
                        resource: row.resource,
                    });
                }
            }
            _ => {
                rows[kept] = row;
                kept += 1;
            }
        }
    }
    let by_domain = &mut by_domain[..kept];
    by_domain.copy_from_slice(&rows[..kept]);
    by_domain.sort_unstable_by_key(|m| (m.kind, m.domain, m.resource));
    let mut leader = None;
    for m in by_domain.iter_mut() {
        if let Domain::Label(label) = m.domain {
            let first = match leader {
                Some((kind, known, first)) if (kind, known) == (m.kind, label) => first,
                _ => m.resource,
            };
            leader = Some((m.kind, label, first));
            m.domain = Domain::Led(first);
        }
    }
    by_domain.sort_unstable_by_key(|m| (m.kind, m.domain, m.resource));
    rows[..kept].copy_from_slice(by_domain);
    rows[..kept].sort_unstable();
    kept
}

impl fmt::Display for PciAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let Self {
            segment,
            bus,
            device,
            function,
        } = self;
        write!(f, "{segment:04x}:{bus:02x}:{device:02x}.{function:x}")
    }
}
impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Core(id) => write!(f, "core:{id}"),
            Self::Node(id) => write!(f, "node:{id}"),
            Self::Device(address) => write!(f, "device:{address}"),
        }
    }
}
impl fmt::Display for DomainKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}
impl fmt::Display for Basis {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}
impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown"),
            Self::Unisolated => f.write_str("unisolated"),
            Self::Label(n) => write!(f, "label:{n}"),
            Self::Led(first) => first.fmt(f),
        }
    }
}
impl fmt::Display for Known {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Unknown => "unknown",
        })
    }
}
