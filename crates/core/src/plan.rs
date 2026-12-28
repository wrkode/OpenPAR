// SPDX-License-Identifier: Apache-2.0
use crate::budget::Meter;
use crate::extent::{disjoint, free, nearby, touched};
use crate::{
    Budget, Completeness, CoreId, CoreKind, Device, Domain, DomainKind, Extent, Finding, Inventory,
    Known, Memory, NodeId, Owner, PciAddress, Resource, Role, Sink,
};

/// Who holds a resource. The order is the canonical reporting order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    Monitor,
    Partition(u32),
    /// Deliberately kept out of use, for example as a spare.
    Held(u32),
}

/// Where the monitor executes. The plan must say so, because a dedicated core
/// is a choice and not a given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorCpu {
    /// The monitor claim lists cores that nothing else uses.
    Dedicated,
    /// The monitor runs only on partition cores and claims none.
    Resident,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Locality {
    /// No locality was asked for and none is promised.
    #[default]
    Any,
    /// All cores and memory on one node.
    SingleNode,
    Node(NodeId),
}

/// Properties that a holder asked for. They travel with the claim, so that the
/// check does not depend on whoever placed the resources.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Wants {
    pub locality: Locality,
    /// Nothing means that a mix of kinds is acceptable.
    pub core_kind: Option<CoreKind>,
    /// Share no power domain with another partition.
    pub separate_power: bool,
    /// Share no failure domain with another partition.
    pub separate_failure: bool,
}

/// Exact resources for one holder, in buffers lent by the caller.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim<'a> {
    holder: Holder,
    cores: &'a mut [CoreId],
    memory: &'a mut [Extent],
    devices: &'a mut [PciAddress],
    wants: Wants,
}

impl<'a> Claim<'a> {
    pub fn new(
        holder: Holder,
        cores: &'a mut [CoreId],
        memory: &'a mut [Extent],
        devices: &'a mut [PciAddress],
        wants: Wants,
    ) -> Self {
        cores.sort_unstable();
        memory.sort_unstable();
        devices.sort_unstable();
        Self {
            holder,
            cores,
            memory,
            devices,
            wants,
        }
    }
    pub fn holder(&self) -> Holder {
        self.holder
    }
    pub fn cores(&self) -> &[CoreId] {
        self.cores
    }
    pub fn memory(&self) -> &[Extent] {
        self.memory
    }
    pub fn devices(&self) -> &[PciAddress] {
        self.devices
    }
    pub fn wants(&self) -> &Wants {
        &self.wants
    }
    /// Whether any part of the claim lies in this resource.
    fn touches(&self, inventory: &Inventory, resource: Resource) -> bool {
        match resource {
            Resource::Core(id) => self.cores.binary_search(&id).is_ok(),
            Resource::Device(a) => self.devices.binary_search(&a).is_ok(),
            Resource::Node(id) => {
                let on = |e: &Extent| touched(inventory.memory(), *e).iter().any(|m| m.node == id);
                // Whoever runs on a node depends on it, wherever the memory is.
                let runs = |c: &CoreId| inventory.core(*c).is_some_and(|c| c.node == id);
                self.memory.iter().any(on) || self.cores.iter().any(runs)
            }
        }
    }
    /// Steps that [`Self::touches`] may take.
    fn reach(&self, resource: Resource) -> usize {
        match resource {
            Resource::Node(_) => 1 + self.memory.len() + self.cores.len(),
            _ => 1,
        }
    }
}

/// A proposal in canonical order. Nothing has been checked yet.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan<'p, 'a> {
    monitor: MonitorCpu,
    claims: &'p [Claim<'a>],
}

impl<'p, 'a> Plan<'p, 'a> {
    pub fn new(monitor: MonitorCpu, claims: &'p mut [Claim<'a>]) -> Self {
        claims.sort_unstable();
        Self { monitor, claims }
    }
    pub fn monitor(&self) -> MonitorCpu {
        self.monitor
    }
    pub fn claims(&self) -> &[Claim<'a>] {
        self.claims
    }

    /// Checks the plan with the default budget.
    pub fn validate<'i>(
        &'i self,
        inventory: &'i Inventory<'i>,
        scratch: &mut [Option<PciAddress>],
        sink: &mut Sink,
    ) -> Option<ValidatedPlan<'i>>
    where
        'a: 'i,
    {
        self.validate_within(inventory, &mut Budget::default(), scratch, sink)
    }

    /// Checks the plan against an inventory. Reports every conflict, in an order
    /// that does not depend on the order of the inputs. Broken locality is
    /// reported once for each holder.
    ///
    /// Stops when the budget is used up, for work or for reasons, and says so
    /// last. A check that stopped never gives a validated plan.
    ///
    /// `scratch` is the caller's, at least [`Inventory::origins_needed`]
    /// entries; with less the check refuses at once with
    /// [`Finding::BufferTooSmall`] and checks nothing. Validation
    /// fills it with the origin of every device, charged to the budget, the
    /// first time a device check needs them, and keeps nothing afterwards.
    pub fn validate_within<'i>(
        &'i self,
        inventory: &'i Inventory<'i>,
        budget: &mut Budget,
        scratch: &mut [Option<PciAddress>],
        sink: &mut Sink,
    ) -> Option<ValidatedPlan<'i>>
    where
        'a: 'i,
    {
        let mut meter = Meter::new(budget, sink);
        // Nothing is placed on an inventory whose layers say that what
        // placement rests on is not observed.
        if !inventory.placeable(&mut |f| meter.report(f)) {
            return None;
        }
        let mut origins = Origins::lent(inventory, scratch, &mut meter)?;
        self.check_structure(&mut meter);
        ownership(inventory, self.claims, &mut origins, &mut meter);
        meter.passed().then_some(ValidatedPlan {
            inventory,
            monitor: self.monitor,
            claims: self.claims,
        })
    }

    fn check_structure(&self, meter: &mut Meter) {
        for pair in self.claims.windows(2) {
            if pair[0].holder == pair[1].holder {
                meter.report(Finding::HolderDuplicate {
                    holder: pair[0].holder,
                });
            }
        }
        if !self.claims.iter().any(|c| c.holder == Holder::Monitor) {
            meter.report(Finding::MonitorMissing);
        }
        if !self
            .claims
            .iter()
            .any(|c| matches!(c.holder, Holder::Partition(_)))
        {
            meter.report(Finding::PartitionMissing);
        }
        for c in self.claims {
            let holder = c.holder;
            let (needs_cores, needs_memory) = match holder {
                Holder::Monitor => (self.monitor == MonitorCpu::Dedicated, true),
                Holder::Partition(_) => (true, true),
                Holder::Held(_) => (c.memory.is_empty() && c.devices.is_empty(), false),
            };
            if needs_cores && c.cores.is_empty() {
                meter.report(Finding::CoresNotClaimed { holder });
            }
            if needs_memory && c.memory.is_empty() {
                meter.report(Finding::MemoryNotClaimed { holder });
            }
            if holder == Holder::Monitor
                && self.monitor == MonitorCpu::Resident
                && !c.cores.is_empty()
            {
                meter.report(Finding::ResidentMonitorClaimsCores);
            }
            let separate = c.wants.separate_power || c.wants.separate_failure;
            if separate && !matches!(holder, Holder::Partition(_)) {
                meter.report(Finding::SeparationNotApplicable { holder });
            }
            // It runs wherever partitions run, so locality cannot be kept.
            if holder == Holder::Monitor
                && self.monitor == MonitorCpu::Resident
                && (c.wants.locality != Locality::Any || c.wants.core_kind.is_some())
            {
                meter.report(Finding::ResidentMonitorLocality);
            }
        }
    }
}

/// Checks that claims refer to existing, unreserved resources and that nothing
/// is claimed twice. Does not ask whether the set of holders is complete.
/// Returns whether the check ran to its end and found nothing.
/// `scratch` as for [`Plan::validate_within`]. Checks ownership only, not
/// whether the inventory is placeable, and gives no proof type.
pub fn check_ownership(
    inventory: &Inventory,
    claims: &[Claim],
    budget: &mut Budget,
    scratch: &mut [Option<PciAddress>],
    sink: &mut Sink,
) -> bool {
    let mut meter = Meter::new(budget, sink);
    let Some(mut origins) = Origins::lent(inventory, scratch, &mut meter) else {
        return false;
    };
    ownership(inventory, claims, &mut origins, &mut meter);
    meter.passed()
}

/// The origins of the devices, in the caller's scratch: filled once per
/// validation, when first needed, one step per device.
struct Origins<'s> {
    slots: &'s mut [Option<PciAddress>],
    ready: bool,
}

impl<'s> Origins<'s> {
    /// Refuses, and says why, scratch that is too short.
    fn lent(
        inventory: &Inventory,
        slots: &'s mut [Option<PciAddress>],
        meter: &mut Meter,
    ) -> Option<Self> {
        let needed = inventory.origins_needed();
        if slots.len() < needed {
            meter.report(Finding::BufferTooSmall {
                needed,
                given: slots.len(),
            });
            return None;
        }
        Some(Self {
            slots: &mut slots[..needed],
            ready: false,
        })
    }
    /// Every device's origin, in device order; nothing if the budget ran out.
    fn get(&mut self, inventory: &Inventory, meter: &mut Meter) -> Option<&[Option<PciAddress>]> {
        if !self.ready {
            if !inventory.origins_into(self.slots, || meter.work(1)) {
                return None;
            }
            self.ready = true;
        }
        Some(self.slots)
    }
}

/// Separation is between two sides. If any partition asks for it, the domains
/// of everything that other partitions have must be known as well. One report
/// is enough, whoever asked.
fn check_peers(inventory: &Inventory, claims: &[Claim], meter: &mut Meter) {
    for kind in [DomainKind::Power, DomainKind::Failure] {
        // Those who ask check their own resources.
        let Some(asker) = claims.iter().find(|c| wants(c, kind)) else {
            continue;
        };
        let quiet = |c: &&Claim| matches!(c.holder, Holder::Partition(_)) && !wants(c, kind);
        for c in claims.iter().filter(quiet) {
            let nodes = inventory.nodes();
            let steps = nodes
                .len()
                .saturating_mul(c.reach(Resource::Node(NodeId(0))));
            if !meter.work(steps + c.cores.len() + c.devices.len()) {
                return;
            }
            let cores = c.cores.iter().map(|&id| Resource::Core(id));
            let nodes = nodes.iter().map(|&id| Resource::Node(id));
            let nodes = nodes.filter(|&n| c.touches(inventory, n));
            let devices = c.devices.iter().map(|&a| Resource::Device(a));
            for resource in cores.chain(nodes).chain(devices) {
                let holder = asker.holder;
                match inventory.membership(kind, resource).map(|m| m.domain) {
                    Some(Domain::Led(_)) => {}
                    Some(Domain::Unisolated) => meter.report(Finding::DomainUnisolated {
                        holder,
                        resource,
                        kind,
                    }),
                    _ => meter.report(Finding::DomainUnknown {
                        holder,
                        resource,
                        kind,
                    }),
                }
            }
        }
    }
}

/// Every function from here on returns early once the meter has stopped.
fn ownership(inventory: &Inventory, claims: &[Claim], origins: &mut Origins, meter: &mut Meter) {
    for i in 0..claims.len() {
        check_claim(inventory, &claims[i], meter);
        for earlier in &claims[..i] {
            check_pair(earlier, &claims[i], meter);
        }
        check_locality(inventory, &claims[i], meter);
        check_kind(inventory, &claims[i], meter);
        check_devices(inventory, claims, i, origins, meter);
        if meter.stopped() {
            return;
        }
    }
    check_peers(inventory, claims, meter);
}

/// What can be said about one claim on its own.
fn check_claim(inventory: &Inventory, c: &Claim, meter: &mut Meter) {
    let holder = c.holder;
    if !meter.work(1 + c.cores.len()) {
        return;
    }
    for (at, &core) in c.cores.iter().enumerate() {
        if at > 0 && c.cores[at - 1] == core {
            meter.report(Finding::CoreRepeated { holder, core });
        } else if inventory.core(core).is_none() {
            meter.report(Finding::CoreUnknown { holder, core });
        }
    }
    let tidy = disjoint(c.memory);
    for (at, &extent) in c.memory.iter().enumerate() {
        if !extent.is_valid(inventory.granule()) {
            meter.report(Finding::ClaimExtentInvalid { holder, extent });
            continue;
        }
        let before = if tidy { &[] } else { &c.memory[..at] };
        let parts = touched(inventory.memory(), extent).len();
        if !meter.work(1 + parts + inventory.reserved().len() + before.len()) {
            return;
        }
        if !inventory.covers(extent) {
            meter.report(Finding::MemoryOutside { holder, extent });
        }
        for r in inventory.reserved() {
            if let Some(extent) = extent.overlap(r.extent) {
                meter.report(Finding::MemoryReserved {
                    holder,
                    extent,
                    kind: r.kind,
                });
            }
        }
        for other in before {
            if let Some(extent) = extent.overlap(*other) {
                meter.report(Finding::MemoryRepeated { holder, extent });
            }
        }
    }
}

/// Cores and memory that two claims share.
fn check_pair(earlier: &Claim, c: &Claim, meter: &mut Meter) {
    let (first, second) = (earlier.holder, c.holder);
    // Only identifiers within the range of the other claim can meet.
    let cores = match (earlier.cores.first(), earlier.cores.last()) {
        (Some(low), Some(high)) => {
            let from = c.cores.partition_point(|id| id < low);
            let to = c.cores.partition_point(|id| id <= high);
            &c.cores[from..to]
        }
        _ => &[],
    };
    if !meter.work(1 + cores.len() + earlier.memory.len()) {
        return;
    }
    for (at, &core) in cores.iter().enumerate() {
        let repeated = at > 0 && cores[at - 1] == core;
        if !repeated && earlier.cores.binary_search(&core).is_ok() {
            meter.report(Finding::CoreConflict {
                core,
                first,
                second,
            });
        }
    }
    let tidy = disjoint(c.memory);
    for a in earlier.memory.iter() {
        let near = nearby(c.memory, tidy, *a);
        if !meter.work(near.len()) {
            return;
        }
        for b in near {
            if let Some(extent) = a.overlap(*b) {
                meter.report(Finding::MemoryConflict {
                    extent,
                    first,
                    second,
                });
            }
        }
    }
}

fn check_devices(
    inventory: &Inventory,
    claims: &[Claim],
    i: usize,
    origins: &mut Origins,
    meter: &mut Meter,
) {
    let c = &claims[i];
    let holder = c.holder;
    // Domains name only members that are listed.
    if matches!(holder, Holder::Partition(_))
        && !c.devices.is_empty()
        && inventory.pci() == Completeness::Unknown
    {
        meter.report(Finding::DeviceListUnknown { holder });
    }
    for (at, &device) in c.devices.iter().enumerate() {
        if !meter.work(1 + i) {
            return;
        }
        if at > 0 && c.devices[at - 1] == device {
            meter.report(Finding::DeviceRepeated { holder, device });
            continue;
        }
        for earlier in &claims[..i] {
            if earlier.devices.binary_search(&device).is_ok() {
                meter.report(Finding::DeviceConflict {
                    device,
                    first: earlier.holder,
                    second: holder,
                });
            }
        }
        let Some(found) = inventory.device(device) else {
            meter.report(Finding::DeviceUnknown { holder, device });
            continue;
        };
        if found.role != Role::Endpoint {
            meter.report(Finding::DeviceNotAssignable { holder, device });
            continue;
        }
        // The monitor trusts itself, and held devices are not used by anybody.
        if !matches!(holder, Holder::Partition(_)) {
            continue;
        }
        match found.firmware_dma {
            Known::No => {}
            Known::Yes => meter.report(Finding::DeviceFirmwareDma { holder, device }),
            Known::Unknown => meter.report(Finding::DeviceFirmwareDmaUnknown { holder, device }),
        }
        // Looking for relatives is as much work as looking for neighbors.
        if !meter.work(inventory.devices().len()) {
            return;
        }
        let kin = |o: &&Device| found.physical == Some(o.address) || o.physical == Some(device);
        for other in inventory.devices().iter().filter(kin).map(|o| o.address) {
            if c.devices.binary_search(&other).is_ok() {
                continue;
            }
            let owns = |o: &&Claim| o.devices.binary_search(&other).is_ok();
            let owner = claims.iter().find(owns);
            meter.report(Finding::VirtualSplit {
                holder,
                device,
                other,
                owner: owner.map_or(Owner::Nobody, |o| Owner::Holder(o.holder)),
            });
        }
        for kind in DomainKind::ISOLATION {
            check_domain(inventory, claims, i, kind, Resource::Device(device), meter);
            // What is unknown or open at a neighbor is so for this device.
            // For interrupts, whoever writes the inventory has to say so,
            // because a shared line does not follow from the place.
            if kind == DomainKind::Interrupt {
                continue;
            }
            // The neighbors of `Inventory::neighbors`, each origin looked up
            // in the scratch filled once for this validation: one step for
            // each device looked at, bridges included.
            let Some(all) = origins.get(inventory, meter) else {
                return;
            };
            if !meter.work(inventory.devices().len()) {
                return;
            }
            let here = inventory.index(device).and_then(|k| all[k]);
            let listed = inventory.devices().iter().zip(all.iter());
            for (n, &there) in listed.filter(|(d, _)| d.role == Role::Endpoint) {
                if !crate::inventory::near(found, here, n, there) {
                    continue;
                }
                let resource = Resource::Device(n.address);
                let own = c.devices.binary_search(&n.address).is_ok();
                if own {
                    continue;
                }
                match inventory.membership(kind, resource).map(|m| m.domain) {
                    Some(Domain::Led(_)) => {}
                    Some(Domain::Unisolated) => meter.report(Finding::DomainUnisolated {
                        holder,
                        resource,
                        kind,
                    }),
                    _ => meter.report(Finding::DomainUnknown {
                        holder,
                        resource,
                        kind,
                    }),
                }
            }
        }
    }
    if matches!(holder, Holder::Partition(_)) {
        for (wanted, kind) in [
            (c.wants.separate_power, DomainKind::Power),
            (c.wants.separate_failure, DomainKind::Failure),
        ] {
            if !wanted {
                continue;
            }
            let cores = c.cores.iter().map(|&id| Resource::Core(id));
            let nodes = inventory.nodes().iter().map(|&id| Resource::Node(id));
            if !meter.work(
                inventory
                    .nodes()
                    .len()
                    .saturating_mul(c.reach(Resource::Node(NodeId(0)))),
            ) {
                return;
            }
            let nodes = nodes.filter(|&n| c.touches(inventory, n));
            let devices = c.devices.iter().map(|&a| Resource::Device(a));
            for resource in cores.chain(nodes).chain(devices) {
                check_domain(inventory, claims, i, kind, resource, meter);
            }
        }
    }
}

/// Everything that depends on an owned resource has to have the same owner.
/// For isolation that includes devices that nobody owns, because nobody then
/// answers for them. For power and failure only other partitions count, since
/// the monitor and idle parts of a machine are always shared.
fn check_domain(
    inventory: &Inventory,
    claims: &[Claim],
    i: usize,
    kind: DomainKind,
    resource: Resource,
    meter: &mut Meter,
) {
    let c = &claims[i];
    let holder = c.holder;
    let domain = inventory.membership(kind, resource).map(|m| m.domain);
    let Some(domain @ Domain::Led(_)) = domain else {
        meter.report(match domain {
            Some(Domain::Unisolated) => Finding::DomainUnisolated {
                holder,
                resource,
                kind,
            },
            _ => Finding::DomainUnknown {
                holder,
                resource,
                kind,
            },
        });
        return;
    };
    let members = inventory.members(kind, domain);
    // One report for each domain and other member, not one for each own member.
    for m in members {
        if !meter.work(c.reach(m.resource)) {
            return;
        }
        if c.touches(inventory, m.resource) {
            if m.resource != resource {
                return;
            }
            break;
        }
    }
    let isolation = DomainKind::ISOLATION.contains(&kind);
    for m in members {
        if let Resource::Device(a) = m.resource {
            let bridge = |d: &Device| d.role != Role::Endpoint;
            if inventory.device(a).is_some_and(bridge) {
                continue;
            }
        }
        let reach: usize = claims.iter().map(|o| o.reach(m.resource)).sum();
        if !meter.work(reach) {
            return;
        }
        let mut owned = false;
        for o in claims.iter().filter(|o| o.touches(inventory, m.resource)) {
            owned = true;
            let counts = match o.holder {
                // Each pair of partitions is reported once, at the later one.
                Holder::Partition(_) => o.holder < holder,
                _ => isolation,
            };
            // Without a wish of its own, the earlier partition reports nothing.
            let earlier_only = !isolation && o.holder > holder && !wants(o, kind);
            if counts || earlier_only {
                meter.report(Finding::DomainSplit {
                    holder,
                    resource,
                    kind,
                    other: m.resource,
                    owner: Owner::Holder(o.holder),
                });
            }
        }
        if !owned && isolation {
            meter.report(Finding::DomainSplit {
                holder,
                resource,
                kind,
                other: m.resource,
                owner: Owner::Nobody,
            });
        }
    }
}

fn wants(claim: &Claim, kind: DomainKind) -> bool {
    matches!(claim.holder, Holder::Partition(_))
        && match kind {
            DomainKind::Power => claim.wants.separate_power,
            DomainKind::Failure => claim.wants.separate_failure,
            _ => true,
        }
}

fn check_locality(inventory: &Inventory, claim: &Claim, meter: &mut Meter) {
    let mut wanted = match claim.wants.locality {
        Locality::Any => return,
        Locality::SingleNode => None,
        Locality::Node(node) => Some(node),
    };
    let holder = claim.holder;
    let touched = |e: &Extent| touched(inventory.memory(), *e);
    let parts: usize = claim.memory.iter().map(|e| 1 + touched(e).len()).sum();
    if !meter.work(claim.cores.len() + parts) {
        return;
    }
    let cores = claim
        .cores
        .iter()
        .filter_map(|&c| inventory.core(c))
        .map(|c| c.node);
    let memory = claim.memory.iter();
    let memory = memory.flat_map(|e| touched(e).iter().map(|m| m.node));
    for found in cores.chain(memory) {
        let wanted = *wanted.get_or_insert(found);
        if found != wanted {
            meter.report(Finding::LocalityBroken {
                holder,
                wanted,
                found,
            });
            return;
        }
    }
}

fn check_kind(inventory: &Inventory, c: &Claim, meter: &mut Meter) {
    let holder = c.holder;
    if let Some(wanted) = c.wants.core_kind {
        let mut kinds = c.cores.iter().filter_map(|&id| inventory.core(id));
        if let Some(found) = kinds.find(|found| found.kind != wanted) {
            meter.report(Finding::CoreKindBroken {
                holder,
                core: found.id,
                wanted,
                found: found.kind,
            });
        }
    }
}

/// Proof that a plan passed every offline check against one inventory. It is
/// not evidence about a live machine and not permission to launch.
///
/// The checks include what the inventory's own
/// layers say placement rests on ([`Inventory::placeable`]), whoever calls
/// the core. What that rests on is `inventory().grounds()`: under
/// [`crate::Grounds::Legacy`] the inventory describes no completeness and is
/// placed as declared, never as observed. Admission ([`crate::capability::admit`])
/// adds the checks of needed features against those layers.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedPlan<'i> {
    inventory: &'i Inventory<'i>,
    monitor: MonitorCpu,
    claims: &'i [Claim<'i>],
}

/// Where every core and byte went. Each total equals the sum of its parts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub cores_total: u64,
    pub cores_monitor: u64,
    pub cores_partitions: u64,
    pub cores_held: u64,
    pub cores_unassigned: u64,
    pub bytes_total: u64,
    pub bytes_reserved: u64,
    pub bytes_monitor: u64,
    pub bytes_partitions: u64,
    pub bytes_held: u64,
    pub bytes_unassigned: u64,
    /// Functions that can be owned. Bridges are not counted.
    pub devices_total: u64,
    pub devices_monitor: u64,
    pub devices_partitions: u64,
    pub devices_held: u64,
    pub devices_unassigned: u64,
}

impl<'i> ValidatedPlan<'i> {
    pub fn inventory(&self) -> &'i Inventory<'i> {
        self.inventory
    }
    pub fn monitor(&self) -> MonitorCpu {
        self.monitor
    }
    pub fn claims(&self) -> &'i [Claim<'i>] {
        self.claims
    }
    pub fn claim(&self, holder: Holder) -> Option<&'i Claim<'i>> {
        let at = self
            .claims
            .binary_search_by_key(&holder, |c| c.holder)
            .ok()?;
        self.claims.get(at)
    }
    pub fn partitions(&self) -> impl Iterator<Item = &'i Claim<'i>> + Clone {
        self.claims
            .iter()
            .filter(|c| matches!(c.holder, Holder::Partition(_)))
    }
    pub fn unassigned_cores(&self) -> impl Iterator<Item = CoreId> + '_ {
        self.inventory.cores().iter().map(|c| c.id).filter(|id| {
            let held = |c: &Claim| c.cores.binary_search(id).is_ok();
            !self.claims.iter().any(held)
        })
    }
    /// Devices that have to be kept from doing anything.
    pub fn unassigned_devices(&self) -> impl Iterator<Item = PciAddress> + '_ {
        let held = |a: &PciAddress| {
            let mut claims = self.claims.iter();
            claims.any(|c| c.devices.binary_search(a).is_ok())
        };
        let all = self.inventory.endpoints().map(|d| d.address);
        all.filter(move |a| !held(a))
    }
    /// Available memory that nobody claimed, in address order.
    pub fn unassigned_memory(&self, visit: &mut dyn FnMut(Memory)) {
        let reserved = self.inventory.reserved().iter().map(|r| r.extent);
        let claimed = self.claims.iter().flat_map(|c| c.memory.iter().copied());
        free(self.inventory.memory(), reserved.chain(claimed), visit);
    }
    pub fn account(&self) -> Account {
        let mut a = Account {
            cores_total: self.inventory.cores().len() as u64,
            cores_unassigned: self.unassigned_cores().count() as u64,
            devices_total: self.inventory.endpoints().count() as u64,
            devices_unassigned: self.unassigned_devices().count() as u64,
            ..Account::default()
        };
        for c in self.claims {
            let cores = c.cores.len() as u64;
            // Claims are disjoint parts of a 64-bit space, so sums cannot wrap.
            let bytes: u64 = c.memory.iter().map(|e| e.bytes()).sum();
            let devices = c.devices.len() as u64;
            let (to_cores, to_bytes, to_devices) = match c.holder {
                Holder::Monitor => (
                    &mut a.cores_monitor,
                    &mut a.bytes_monitor,
                    &mut a.devices_monitor,
                ),
                Holder::Partition(_) => (
                    &mut a.cores_partitions,
                    &mut a.bytes_partitions,
                    &mut a.devices_partitions,
                ),
                Holder::Held(_) => (&mut a.cores_held, &mut a.bytes_held, &mut a.devices_held),
            };
            *to_cores += cores;
            *to_bytes += bytes;
            *to_devices += devices;
        }
        a.bytes_total = self
            .inventory
            .memory()
            .iter()
            .map(|m| m.extent.bytes())
            .sum();
        let mut available = 0;
        self.inventory
            .available(&mut |m| available += m.extent.bytes());
        a.bytes_reserved = a.bytes_total - available;
        self.unassigned_memory(&mut |m| a.bytes_unassigned += m.extent.bytes());
        a
    }
}
