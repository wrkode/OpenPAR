// SPDX-License-Identifier: Apache-2.0
//! What an inventory of format 3 says beyond its topology, and where each part
//! comes from ([docs/concepts/evidence.md](../../../docs/concepts/evidence.md)).
//!
//! Every fact names its kind: observed by a tool, declared by a person, or
//! derived by a rule from other facts. Observed and declared facts also name
//! one of the evidence categories. The categories are independent sources,
//! not steps of a ladder: none implies another, and nothing here combines
//! them into a stronger one.
//!
//! The inventory is cut into four components, each with its own canonical
//! text and so its own identity: topology, firmware, operational state and
//! discovery environment. Every part of an inventory of format 3 is in
//! exactly one of them, except the platform label, which only the combined
//! identity covers. The cut is fixed below and documented in
//! docs/specifications/resource-model.md.
use crate::capability::Capability;
use crate::{
    is_label, Completeness, Cpu, CpuId, Device, Finding, Inventory, Known, Parent, Role, Sink,
};
use core::fmt::{self, Write};

/// The five independent sources of evidence of docs/concepts/evidence.md.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    /// What a device says that it can do: capability registers, CPUID.
    HardwareAdvertisement,
    /// What firmware says the platform has: ACPI tables, the memory map.
    FirmwareDescription,
    /// What the operating system that ran discovery made of it.
    DiscoveryEnvironment,
    /// What a running system did while it was observed. In an inventory that
    /// system is always the discovery environment.
    RuntimeObservation,
    /// What a trial on this machine showed. Only an authenticated
    /// record could say so, and none can be made (docs/specifications/partition-operations.md). No
    /// file can state it.
    PhysicallyQualified,
}

impl Evidence {
    pub const ALL: [Self; 5] = [
        Self::HardwareAdvertisement,
        Self::FirmwareDescription,
        Self::DiscoveryEnvironment,
        Self::RuntimeObservation,
        Self::PhysicallyQualified,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::HardwareAdvertisement => "hardware-advertisement",
            Self::FirmwareDescription => "firmware-description",
            Self::DiscoveryEnvironment => "discovery-environment",
            Self::RuntimeObservation => "runtime-observation",
            Self::PhysicallyQualified => "physically-qualified",
        }
    }
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.name() == name)
    }
    /// The component whose identity covers facts of this category.
    pub const fn component(self) -> Component {
        match self {
            Self::HardwareAdvertisement | Self::PhysicallyQualified => Component::Topology,
            Self::FirmwareDescription => Component::Firmware,
            Self::RuntimeObservation => Component::Operational,
            Self::DiscoveryEnvironment => Component::Discovery,
        }
    }
}

/// How a fact is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source<'a> {
    /// Read from the machine by a tool.
    Observed(Evidence),
    /// Stated by a person: who, on which day and how. Never evidence of
    /// anything but the statement, however often it is repeated and however
    /// well it agrees with observations.
    Declared {
        about: Evidence,
        by: &'a str,
        on: &'a str,
        via: &'a str,
    },
    /// Concluded from other facts by a rule of the tool that wrote the
    /// inventory. It adds no evidence of any category.
    Derived,
}

impl Source<'_> {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Observed(_) => "observed",
            Self::Declared { .. } => "declared",
            Self::Derived => "derived",
        }
    }
    /// The category of an observation or declaration. Derived facts have none.
    pub const fn evidence(&self) -> Option<Evidence> {
        match *self {
            Self::Observed(e) | Self::Declared { about: e, .. } => Some(e),
            Self::Derived => None,
        }
    }
}

/// One named fact about the machine. A fact whose state is unknown is the
/// same as one that is not stated, so normalization drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fact<'a> {
    pub name: &'a str,
    pub state: Known,
    pub source: Source<'a>,
}

impl Fact<'_> {
    /// Derived facts are conclusions of the discovery tooling, so the
    /// discovery identity covers them.
    pub const fn component(&self) -> Component {
        match self.source.evidence() {
            Some(e) => e.component(),
            None => Component::Discovery,
        }
    }
    /// Whether admission may read it as a platform feature. Declarations may
    /// not: they never become observed facts.
    pub const fn is_feature(&self) -> bool {
        !matches!(self.source, Source::Declared { .. })
    }
}

/// What is recorded about the discovery environment. Anything missing is
/// unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    /// Version of the discovery format and script.
    ToolVersion,
    /// Digest of the discovery script.
    Script,
    /// Revision of OpenPAR that the discovery script came from.
    Revision,
    /// How that revision is known: observed, observed-modified, stated.
    RevisionBasis,
    /// Release of the kernel that ran discovery.
    Kernel,
    /// Exit status of the discovery script.
    ExitStatus,
    /// Whether discovery reported problems.
    Completeness,
    /// Which environment ran discovery: `linux` or `uefi`. Missing in records
    /// made before it existed, which means unknown.
    Environment,
    /// Vendor of the firmware, when firmware itself ran discovery.
    FirmwareVendor,
    /// Revision of that firmware, as it states it.
    FirmwareRevision,
    /// Digest of the discovery program, established outside it by whoever
    /// started it. A program never states its own digest.
    Artifact,
}

impl Setting {
    pub const ALL: [Self; 11] = [
        Self::ToolVersion,
        Self::Script,
        Self::Revision,
        Self::RevisionBasis,
        Self::Kernel,
        Self::ExitStatus,
        Self::Completeness,
        Self::Environment,
        Self::FirmwareVendor,
        Self::FirmwareRevision,
        Self::Artifact,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::ToolVersion => "tool-version",
            Self::Script => "script",
            Self::Revision => "revision",
            Self::RevisionBasis => "revision-basis",
            Self::Kernel => "kernel",
            Self::ExitStatus => "exit-status",
            Self::Completeness => "completeness",
            Self::Environment => "environment",
            Self::FirmwareVendor => "firmware-vendor",
            Self::FirmwareRevision => "firmware-revision",
            Self::Artifact => "artifact",
        }
    }
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// The discovery environments that exist.
pub const ENVIRONMENTS: [&str; 2] = ["linux", "uefi"];

/// A part of the machine whose description can be more or less complete,
/// each judged on its own (docs/specifications/firmware-discovery.md). One being complete says nothing of
/// another: a firmware list of processors does not describe what each
/// processor can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aspect {
    ProcessorEnumeration,
    ProcessorCapabilities,
    CoreTopology,
    SmtTopology,
    CacheTopology,
    Numa,
    Memory,
    Pci,
    RemappingDescription,
    HardwareCapabilities,
    OperationalState,
}

impl Aspect {
    /// What placement rests on: these have to be observed before anything is
    /// placed ([`crate::Inventory::placeable`]).
    pub const PLACEMENT: [Self; 4] = [
        Self::ProcessorEnumeration,
        Self::CoreTopology,
        Self::SmtTopology,
        Self::Memory,
    ];
    pub const ALL: [Self; 11] = [
        Self::ProcessorEnumeration,
        Self::ProcessorCapabilities,
        Self::CoreTopology,
        Self::SmtTopology,
        Self::CacheTopology,
        Self::Numa,
        Self::Memory,
        Self::Pci,
        Self::RemappingDescription,
        Self::HardwareCapabilities,
        Self::OperationalState,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProcessorEnumeration => "processor-enumeration",
            Self::ProcessorCapabilities => "processor-capabilities",
            Self::CoreTopology => "core-topology",
            Self::SmtTopology => "smt-topology",
            Self::CacheTopology => "cache-topology",
            Self::Numa => "numa",
            Self::Memory => "memory",
            Self::Pci => "pci",
            Self::RemappingDescription => "remapping-description",
            Self::HardwareCapabilities => "hardware-capabilities",
            Self::OperationalState => "operational-state",
        }
    }
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }
}

/// How the description of one aspect was obtained. Unknown is the same as not
/// stated, so it is never kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Coverage {
    /// Read in full by the discovery environment.
    Observed,
    /// Stated by a person.
    Declared,
    /// Concluded from other observations by a rule, for example the topology
    /// of every processor from the bootstrap processor's description.
    Derived,
    /// Read in part: some of it is missing, for a known reason.
    Incomplete,
    /// The environment has no way to observe it.
    Unsupported,
    /// The environment could, but did not, observe it this time.
    NotObserved,
}

impl Coverage {
    pub const ALL: [Self; 6] = [
        Self::Observed,
        Self::Declared,
        Self::Derived,
        Self::Incomplete,
        Self::Unsupported,
        Self::NotObserved,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Declared => "declared",
            Self::Derived => "derived",
            Self::Incomplete => "incomplete",
            Self::Unsupported => "unsupported",
            Self::NotObserved => "not-observed",
        }
    }
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// The four components of docs/concepts/evidence.md, each with an identity of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {
    Topology,
    Firmware,
    Operational,
    Discovery,
}

impl Component {
    pub const ALL: [Self; 4] = [
        Self::Topology,
        Self::Firmware,
        Self::Operational,
        Self::Discovery,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Topology => "topology",
            Self::Firmware => "firmware",
            Self::Operational => "operational",
            Self::Discovery => "discovery",
        }
    }
}

/// The latest construction of identities that this module defines. Version 2
/// is the digest of the canonical text of an inventory of format 2, and stays
/// as it was for the records that name it. Versions 3 and 4 are below.
pub const CONSTRUCTION: u32 = Construction::LATEST.number();

/// How an inventory of format 3 or later names its cores, and so how its
/// identities are made. Each inventory format has exactly one. An identity of
/// one construction is never compared with, or converted into, one of another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Construction {
    /// Format 3: cores carry the number that import made of the discovery
    /// environment's package, die and core numbers. Two environments that
    /// number dies differently give the same core different names.
    #[default]
    Three,
    /// Format 4: each core, die and socket is named by the smallest hardware
    /// thread identifier among the processors listed in it. The membership
    /// is what the environment reported; only the names are canonical. The
    /// environment's own numbers stay, as provenance, in the discovery
    /// component (docs/specifications/resource-model.md, "Canonical topology").
    Four,
}

impl Construction {
    pub const ALL: [Self; 2] = [Self::Three, Self::Four];
    pub const LATEST: Self = Self::Four;
    pub const fn number(self) -> u32 {
        match self {
            Self::Three => 3,
            Self::Four => 4,
        }
    }
    /// The inventory format that has this construction.
    pub const fn format(self) -> u32 {
        self.number()
    }
    pub fn of_format(format: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.format() == format)
    }
    pub fn numbered(number: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.number() == number)
    }
}

/// What the discovery environment called one processor and its places, under
/// construction 4. None of it names anything in the inventory: it records how
/// one environment numbered the topology, so that a different numbering by
/// another environment is visible as such.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Numbering {
    /// The environment's own number of the processor: the logical processor
    /// number under Linux, the position in the MADT under UEFI.
    pub number: Option<u32>,
    pub package: u32,
    pub die: u32,
    pub core: u32,
}

/// One processor's die, and how the environment numbered it, under
/// construction 4. The die is named like a core: by the smallest processor
/// identifier in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub cpu: CpuId,
    pub die: CpuId,
    pub numbering: Option<Numbering>,
}

/// Untrusted layers in any order, in buffers lent by the caller.
#[derive(Default)]
pub struct RawLayers<'a> {
    /// Whether every processor of the machine is listed. A processor that is
    /// switched off has no known place, so it can hide a sibling.
    pub processors: Completeness,
    /// Processors that were switched off when discovery ran.
    pub offline: &'a mut [CpuId],
    pub facts: &'a mut [Fact<'a>],
    pub discovery: &'a mut [(Setting, &'a str)],
    /// Classes of problems that discovery reported.
    pub problems: &'a mut [&'a str],
    /// How each aspect was described. Missing aspects are unknown.
    pub coverage: &'a mut [(Aspect, Coverage)],
    pub construction: Construction,
    /// The die of each processor, under construction 4 only.
    pub places: &'a mut [Place],
    /// Scratch space for the processors, at least as many as the inventory
    /// lists, under construction 4 only.
    pub by_id: &'a mut [Cpu],
}

/// Consistent layers, sorted, of one inventory.
#[derive(Debug, PartialEq, Eq)]
pub struct Layers<'a> {
    processors: Completeness,
    offline: &'a [CpuId],
    facts: &'a [Fact<'a>],
    discovery: &'a [(Setting, &'a str)],
    problems: &'a [&'a str],
    coverage: &'a [(Aspect, Coverage)],
    construction: Construction,
    places: &'a [Place],
}

/// Sorts and removes repeated items in place, and returns how many remain.
fn dedup<T: PartialEq + Copy>(items: &mut [T]) -> usize {
    let mut kept = 0;
    for i in 0..items.len() {
        if kept == 0 || items[kept - 1] != items[i] {
            items[kept] = items[i];
            kept += 1;
        }
    }
    kept
}

impl<'a> RawLayers<'a> {
    /// Checks the layers against each other and against the inventory that
    /// they belong to. The inventory's features have to be exactly the facts
    /// that are not declarations, so that nothing declared reaches admission.
    pub(crate) fn normalize(self, inventory: &Inventory, sink: &mut Sink) -> Option<Layers<'a>> {
        let Self {
            processors,
            offline,
            facts,
            discovery,
            problems,
            coverage,
            construction,
            places,
            by_id,
        } = self;
        let mut ok = true;
        let mut report = |f| {
            ok = false;
            sink(f);
        };
        let names = facts.iter().flat_map(|f| {
            let declared = match f.source {
                Source::Declared { by, on, via, .. } => [by, on, via],
                _ => [f.name; 3],
            };
            core::iter::once(f.name).chain(declared)
        });
        let values = discovery.iter().map(|(_, v)| *v);
        if !names
            .chain(values)
            .chain(problems.iter().copied())
            .all(is_label)
        {
            report(Finding::LabelInvalid);
            return None;
        }
        if facts
            .iter()
            .any(|f| f.source.evidence() == Some(Evidence::PhysicallyQualified))
        {
            report(Finding::FactUnqualifiable);
        }

        offline.sort_unstable();
        let kept = dedup(offline);
        let offline = &offline[..kept];
        // Under construction 4 a processor that is switched off is known only
        // by the environment's own number, which is not a hardware thread
        // identifier: it is compared with the numbers of the listed ones.
        for &cpu in offline {
            let listed = match construction {
                Construction::Three => inventory.cpus().iter().any(|c| c.id == cpu),
                Construction::Four => places
                    .iter()
                    .any(|p| p.numbering.and_then(|n| n.number) == Some(cpu.0)),
            };
            if listed {
                report(Finding::OfflineListed { cpu });
            }
        }
        match construction {
            Construction::Three => {
                if let Some(p) = places.first() {
                    report(Finding::TopologyNotCanonical { cpu: p.cpu });
                }
            }
            Construction::Four => canonical(inventory, places, by_id, &mut report),
        }
        places.sort_unstable();
        let places: &'a [Place] = places;
        if !offline.is_empty() && processors == Completeness::Complete {
            report(Finding::OfflineComplete);
        }

        facts.sort_unstable_by_key(|f| (f.state == Known::Unknown, *f));
        let stated = facts.partition_point(|f| f.state != Known::Unknown);
        let kept = dedup(&mut facts[..stated]);
        let facts = &facts[..kept];
        if facts.windows(2).any(|p| p[0].name == p[1].name) {
            report(Finding::FactContradictory);
        }
        let mut features = facts.iter().filter(|f| f.is_feature());
        let same = inventory.features().len() == features.clone().count()
            && inventory
                .features()
                .iter()
                .all(|g| features.next().map(|f| (f.name, f.state)) == Some((g.name, g.state)));
        if !same {
            report(Finding::FactMismatch);
        }

        // An unknown setting is the same as one that is not recorded.
        discovery.sort_unstable_by_key(|s| (s.1 == "unknown", *s));
        let known = discovery.partition_point(|s| s.1 != "unknown");
        let discovery = &mut discovery[..known];
        let kept = dedup(discovery);
        let discovery = &discovery[..kept];
        if discovery.windows(2).any(|p| p[0].0 == p[1].0) {
            report(Finding::FactContradictory);
        }
        // Only the environments that exist, and UEFI never with a kernel:
        // firmware is not a kernel version.
        let environment = discovery.iter().find(|s| s.0 == Setting::Environment);
        if let Some((_, value)) = environment {
            if !ENVIRONMENTS.contains(value) {
                report(Finding::EnvironmentUnknown);
            } else if *value == "uefi" && discovery.iter().any(|s| s.0 == Setting::Kernel) {
                report(Finding::FactContradictory);
            }
        }
        problems.sort_unstable();
        let kept = dedup(problems);
        let problems = &problems[..kept];
        coverage.sort_unstable();
        let kept = dedup(coverage);
        let coverage = &coverage[..kept];
        if coverage.windows(2).any(|p| p[0].0 == p[1].0) {
            report(Finding::FactContradictory);
        }

        let layers = Layers {
            processors,
            offline,
            facts,
            discovery,
            problems,
            coverage,
            construction,
            places,
        };
        // A derived fact that its own rule contradicts, from premises that
        // are all here, is a contradiction of the inventory.
        let contradicted = facts.iter().any(|f| {
            f.source == Source::Derived
                && matches!(rederive(&layers, f.name), Some(k) if k != Known::Unknown && k != f.state)
        });
        if contradicted {
            report(Finding::FactContradictory);
        }
        ok.then_some(layers)
    }
}

/// Checks the names of construction 4: every core, die and socket is named by
/// the smallest identifier of the processors in it, every processor is in
/// exactly one die, a core in one die and a die in one socket; and the
/// environment's own numbers group the processors exactly as the names do.
/// The names say nothing more than the membership that the environment
/// reported. Runs in O(n log n) in the buffers lent, without allocating.
fn canonical(
    inventory: &Inventory,
    places: &mut [Place],
    by_id: &mut [Cpu],
    report: &mut impl FnMut(Finding),
) {
    let cpus = inventory.cpus();
    let Some(by_id) = by_id.get_mut(..cpus.len()) else {
        report(Finding::BufferTooSmall {
            needed: cpus.len(),
            given: by_id.len(),
        });
        return;
    };
    by_id.copy_from_slice(cpus);
    by_id.sort_unstable_by_key(|c| c.id);
    let by_id = &*by_id;
    let cpu = |id: CpuId| {
        let at = by_id.binary_search_by_key(&id, |c| c.id).ok()?;
        Some(by_id[at])
    };
    let wrong = |cpu| Finding::TopologyNotCanonical { cpu };

    // The environment's numbers: one processor for each number, and the same
    // grouping at every level. Each level is sorted twice, so that both
    // directions are checked between neighbors.
    places.sort_unstable_by_key(|p| p.numbering.and_then(|n| n.number));
    for w in places.windows(2) {
        let number = |p: &Place| p.numbering.and_then(|n| n.number);
        if number(&w[0]).is_some() && number(&w[0]) == number(&w[1]) {
            report(Finding::NumberingContradictory { cpu: w[1].cpu });
        }
    }
    type Level = (fn(&Numbering) -> (u32, u32, u32), fn(&Cpu, &Place) -> u32);
    let levels: [Level; 3] = [
        (|n| (n.package, n.die, n.core), |c, _| c.core.0),
        (|n| (n.package, n.die, 0), |_, p| p.die.0),
        (|n| (n.package, 0, 0), |c, _| c.socket.0),
    ];
    for (numbered, named) in levels {
        let key = |p: &Place| Some((p.numbering.map(|n| numbered(&n))?, named(&cpu(p.cpu)?, p)));
        places.sort_unstable_by_key(key);
        for w in places.windows(2) {
            if let (Some(a), Some(b)) = (key(&w[0]), key(&w[1])) {
                if a.0 == b.0 && a.1 != b.1 {
                    report(Finding::NumberingContradictory { cpu: w[1].cpu });
                }
            }
        }
        places.sort_unstable_by_key(|p| key(p).map(|(n, c)| (c, n)));
        for w in places.windows(2) {
            if let (Some(a), Some(b)) = (key(&w[0]), key(&w[1])) {
                if a.1 == b.1 && a.0 != b.0 {
                    report(Finding::NumberingContradictory { cpu: w[1].cpu });
                }
            }
        }
    }

    // One place for each listed processor, and none for another.
    places.sort_unstable();
    for w in places.windows(2).filter(|w| w[0].cpu == w[1].cpu) {
        report(wrong(w[1].cpu));
    }
    for p in places.iter().filter(|p| cpu(p.cpu).is_none()) {
        report(wrong(p.cpu));
    }
    let place = |id: CpuId| {
        let at = places.binary_search_by_key(&id, |p| p.cpu).ok()?;
        Some(places[at])
    };
    for c in by_id {
        let Some(p) = place(c.id) else {
            report(wrong(c.id));
            continue;
        };
        // A group is named by its smallest member when every member is at
        // least the name and the processor of that name is a member.
        let named = |name: u32, of: fn(&Cpu) -> u32| {
            c.id.0 >= name && cpu(CpuId(name)).is_some_and(|m| of(&m) == name)
        };
        let fine = named(c.core.0, |m| m.core.0)
            && named(c.socket.0, |m| m.socket.0)
            && c.id >= p.die
            && place(p.die).is_some_and(|d| d.die == p.die)
            // The core's own processor is in the same die, and the die's in
            // the same socket.
            && place(CpuId(c.core.0)).is_some_and(|k| k.die == p.die)
            && cpu(p.die).is_some_and(|d| d.socket == c.socket);
        if !fine {
            report(wrong(c.id));
        }
    }
}

fn numbering(out: &mut dyn Write, p: &Place) -> fmt::Result {
    let Some(n) = p.numbering else {
        return Ok(());
    };
    write!(out, "numbering {} number ", p.cpu)?;
    match n.number {
        Some(number) => write!(out, "{number}")?,
        None => write!(out, "unknown")?,
    }
    writeln!(out, " package {} die {} core {}", n.package, n.die, n.core)
}

impl<'a> Layers<'a> {
    pub fn processors(&self) -> Completeness {
        self.processors
    }
    /// Sorted, each once.
    pub fn offline(&self) -> &'a [CpuId] {
        self.offline
    }
    /// Sorted by name, each name once, none unknown.
    pub fn facts(&self) -> &'a [Fact<'a>] {
        self.facts
    }
    pub fn fact(&self, name: &str) -> Option<&'a Fact<'a>> {
        let at = self.facts.binary_search_by_key(&name, |f| f.name).ok()?;
        self.facts.get(at)
    }
    /// Sorted by setting, each once.
    pub fn discovery(&self) -> &'a [(Setting, &'a str)] {
        self.discovery
    }
    pub fn setting(&self, setting: Setting) -> Option<&'a str> {
        let at = self
            .discovery
            .binary_search_by_key(&setting, |s| s.0)
            .ok()?;
        Some(self.discovery[at].1)
    }
    /// Sorted, each once.
    pub fn problems(&self) -> &'a [&'a str] {
        self.problems
    }
    /// Sorted by aspect, each once. Missing aspects are unknown.
    pub fn coverage(&self) -> &'a [(Aspect, Coverage)] {
        self.coverage
    }
    pub fn construction(&self) -> Construction {
        self.construction
    }
    /// Sorted by processor, one for each listed processor under construction
    /// 4, none under construction 3.
    pub fn places(&self) -> &'a [Place] {
        self.places
    }
    pub fn covered(&self, aspect: Aspect) -> Option<Coverage> {
        let at = self.coverage.binary_search_by_key(&aspect, |c| c.0).ok()?;
        Some(self.coverage[at].1)
    }
}

fn completeness(c: Completeness) -> &'static str {
    match c {
        Completeness::Complete => "complete",
        Completeness::Unknown => "unknown",
    }
}

/// A fact in canonical form, after its name and state.
fn source(out: &mut dyn Write, s: &Source) -> fmt::Result {
    match *s {
        Source::Observed(e) => write!(out, " observed {}", e.name()),
        Source::Derived => write!(out, " derived"),
        Source::Declared { about, by, on, via } => {
            write!(out, " declared {} by {by} on {on} via {via}", about.name())
        }
    }
}

fn fact(out: &mut dyn Write, f: &Fact) -> fmt::Result {
    write!(out, "feature {} {}", f.name, f.state)?;
    source(out, &f.source)?;
    writeln!(out)
}

/// The place of a device in the tree, without what firmware or the running
/// system said about it.
fn place(out: &mut dyn Write, d: &Device) -> fmt::Result {
    match d.role {
        Role::Endpoint => write!(out, "device {}", d.address)?,
        Role::Bridge {
            secondary,
            subordinate,
        } => write!(
            out,
            "bridge {} secondary {secondary} subordinate {subordinate}",
            d.address
        )?,
    }
    write!(out, " class {:06x} parent ", d.class)?;
    match d.parent {
        Parent::Root => write!(out, "root")?,
        Parent::Bridge(b) => write!(out, "{b}")?,
        Parent::Unknown => write!(out, "unknown")?,
    }
    if let Some(physical) = d.physical {
        write!(out, " virtual-of {physical}")?;
    }
    writeln!(out)
}

impl Inventory<'_> {
    /// The inventory of format 3 in canonical form: the rows of format 2 with
    /// their facts in their own form, then the other layers. Fails for an
    /// inventory without layers.
    pub fn canonical_layered(&self, out: &mut dyn Write) -> fmt::Result {
        let layers = self.layers().ok_or(fmt::Error)?;
        writeln!(out, "openpar-inventory {}", layers.construction.format())?;
        self.body(out, Some(layers.processors))?;
        for cpu in layers.offline {
            writeln!(out, "offline {cpu}")?;
        }
        for p in layers.places {
            writeln!(out, "cpu-die {} {}", p.cpu, p.die)?;
        }
        for p in layers.places {
            numbering(out, p)?;
        }
        for f in layers.facts {
            fact(out, f)?;
        }
        for (setting, value) in layers.discovery {
            writeln!(out, "discovery {} {value}", setting.name())?;
        }
        for p in layers.problems {
            writeln!(out, "problem {p}")?;
        }
        for (aspect, coverage) in layers.coverage {
            writeln!(out, "completeness {} {}", aspect.name(), coverage.name())?;
        }
        Ok(())
    }

    /// The canonical text of one component, under construction 3 or 4. The
    /// first row names the construction and the component, so that no two
    /// components, and no component and any other text of this project, can
    /// have the same text. Every later row is one line of labels and fixed
    /// words, so the text can be read back in only one way.
    /// Fails for an inventory without layers.
    pub fn component(&self, component: Component, out: &mut dyn Write) -> fmt::Result {
        let layers = self.layers().ok_or(fmt::Error)?;
        let construction = layers.construction.number();
        writeln!(out, "openpar-identity {construction} {}", component.name())?;
        let facts = layers.facts.iter().filter(|f| f.component() == component);
        match component {
            Component::Topology => {
                writeln!(out, "granule {}", self.granule())?;
                writeln!(out, "smt {}", self.smt_name())?;
                writeln!(out, "processors {}", completeness(layers.processors))?;
                for node in self.nodes() {
                    writeln!(out, "node {node}")?;
                }
                self.cpu_rows(out)?;
                for p in layers.places {
                    writeln!(out, "cpu-die {} {}", p.cpu, p.die)?;
                }
                for m in self.memory() {
                    let e = m.extent;
                    writeln!(out, "memory {:#x} {:#x} node {}", e.start, e.end, m.node)?;
                }
                writeln!(out, "pci {}", completeness(self.pci()))?;
                for d in self.devices() {
                    place(out, d)?;
                }
                self.domain_rows(out)?;
                self.cache_rows(out)?;
            }
            Component::Firmware => {
                for r in self.reserved() {
                    let e = r.extent;
                    writeln!(out, "reserved {:#x} {:#x} {}", e.start, e.end, r.kind)?;
                }
                for d in self.devices() {
                    writeln!(out, "device {} firmware-dma {}", d.address, d.firmware_dma)?;
                }
            }
            Component::Operational => {
                for cpu in layers.offline {
                    writeln!(out, "offline {cpu}")?;
                }
                for d in self.devices() {
                    writeln!(out, "device {} remapped {}", d.address, d.remapped)?;
                    if d.virtuals > 0 {
                        writeln!(out, "device {} virtual-functions {}", d.address, d.virtuals)?;
                    }
                }
            }
            Component::Discovery => {
                for (setting, value) in layers.discovery {
                    writeln!(out, "discovery {} {value}", setting.name())?;
                }
                for p in layers.places {
                    numbering(out, p)?;
                }
                for p in layers.problems {
                    writeln!(out, "problem {p}")?;
                }
                for (aspect, coverage) in layers.coverage {
                    writeln!(out, "completeness {} {}", aspect.name(), coverage.name())?;
                }
            }
        }
        for f in facts {
            fact(out, f)?;
        }
        Ok(())
    }
}

/// Which category of evidence one capability needs before hardware
/// execution, and which facts of an inventory speak about it there. A
/// category with no facts listed needs a kind of record that discovery does
/// not make today. Simulation of a machine that is explicitly synthetic needs
/// none of them: the model is its own evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Need {
    pub capability: Capability,
    pub evidence: Evidence,
    pub facts: &'static [&'static str],
}

const fn need(capability: Capability, evidence: Evidence, facts: &'static [&'static str]) -> Need {
    Need {
        capability,
        evidence,
        facts,
    }
}

/// The requirements per capability, for the hardware stage. Fixed here, so
/// that no file can lower them. Each capability needs every category listed
/// for it, on its own; none stands in for another.
pub const NEEDS: &[Need] = {
    use Capability::InterruptRemapping as Irq;
    use Capability::{DeviceResetContainment as Reset, DmaRemapping as Dma};
    use Evidence::*;
    &[
        need(Dma, HardwareAdvertisement, &[]),
        need(Dma, FirmwareDescription, &["vt-d"]),
        need(Dma, RuntimeObservation, &[]),
        need(Dma, PhysicallyQualified, &[]),
        need(
            Irq,
            HardwareAdvertisement,
            &["interrupt-remapping-detected"],
        ),
        need(
            Irq,
            FirmwareDescription,
            &["interrupt-remapping-advertised"],
        ),
        need(
            Irq,
            RuntimeObservation,
            &["interrupt-remapping-active", "interrupt-remapping-coverage"],
        ),
        need(Irq, PhysicallyQualified, &[]),
        need(Reset, HardwareAdvertisement, &[]),
        need(Reset, PhysicallyQualified, &[]),
    ]
};

/// What the facts of one category say about one capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// Every observation of this category agrees with the capability.
    Supports,
    /// Every observation of this category speaks against it.
    Contradicts,
    /// Observations of this category disagree with each other.
    Contradictory,
    /// Only a person said so. Never counts.
    DeclaredOnly,
    /// Nothing of this category was recorded.
    NotObserved,
    /// Observed, but of the discovery environment. It shows how that system
    /// ran, not how the runtime of a plan would.
    OtherSystem,
    /// Needs an authenticated record of a trial, which nothing can make.
    Unavailable,
}

impl Standing {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Supports => "supports",
            Self::Contradicts => "contradicts",
            Self::Contradictory => "contradictory",
            Self::DeclaredOnly => "declared-only",
            Self::NotObserved => "not-observed",
            Self::OtherSystem => "other-system",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What the inventory says for one requirement. Only observations of the
/// requirement's own category count. Facts of other categories, declarations
/// and derived facts never do, whatever they say and however many agree.
pub fn standing(layers: &Layers, need: &Need) -> Standing {
    if need.evidence == Evidence::PhysicallyQualified {
        return Standing::Unavailable;
    }
    let about =
        |f: &&Fact| need.facts.contains(&f.name) && f.source.evidence() == Some(need.evidence);
    let mut facts = layers.facts.iter().filter(about);
    let observed = facts
        .clone()
        .filter(|f| matches!(f.source, Source::Observed(_)));
    let (mut yes, mut no) = (false, false);
    for f in observed {
        match f.state {
            Known::Yes => yes = true,
            Known::No => no = true,
            Known::Unknown => {}
        }
    }
    match (yes, no) {
        _ if need.evidence == Evidence::RuntimeObservation && (yes || no) => Standing::OtherSystem,
        (true, true) => Standing::Contradictory,
        (true, false) => Standing::Supports,
        (false, true) => Standing::Contradicts,
        (false, false) if facts.any(|f| matches!(f.source, Source::Declared { .. })) => {
            Standing::DeclaredOnly
        }
        (false, false) => Standing::NotObserved,
    }
}

/// Whether the evidence of an inventory would let a capability rest on this
/// machine for hardware execution: only if every category that it needs
/// supports it. Never today, because no record can be physically qualified.
pub fn qualified(layers: &Layers, capability: Capability) -> bool {
    let mut needs = NEEDS
        .iter()
        .filter(|n| n.capability == capability)
        .peekable();
    needs.peek().is_some() && needs.all(|n| standing(layers, n) == Standing::Supports)
}

/// Whether two categories that a capability needs disagree: one supports it
/// and another speaks against it. Reported, never resolved by picking one.
pub fn in_conflict(layers: &Layers, capability: Capability) -> bool {
    let of = |s| {
        NEEDS
            .iter()
            .filter(|n| n.capability == capability)
            .any(|n| standing(layers, n) == s)
    };
    of(Standing::Supports) && of(Standing::Contradicts)
}

/// The rules by which discovery derives facts from other facts, as functions
/// of an inventory's own observations, so that a derived fact can be checked
/// against its premises. Only observations of the right category count as a
/// premise; declarations and other derived facts never do.
///
/// | Derived | Rule | What it means |
/// |---|---|---|
/// | `interrupt-remapping` | yes if firmware advertises it and every unit's register says it can; no if either says no; unknown if they contradict | the platform offers interrupt remapping, by description. Not that anything enforces it |
/// | `interrupt-remapping-sources-agree` | no if firmware says no while a unit or the running system says yes | firmware does not deny what another source shows. It says nothing about firmware that says yes while a unit says no |
///
/// `checked-processors`, `checked-memory` and `checked-segments` compare
/// sources that an inventory does not hold, so no rule can check them here.
pub fn rederive(layers: &Layers, name: &str) -> Option<Known> {
    let seen = |fact: &str, about: Evidence| match layers.fact(fact) {
        Some(f) if f.source == Source::Observed(about) => f.state,
        _ => Known::Unknown,
    };
    let advertised = seen(
        "interrupt-remapping-advertised",
        Evidence::FirmwareDescription,
    );
    let detected = seen(
        "interrupt-remapping-detected",
        Evidence::HardwareAdvertisement,
    );
    let active = seen("interrupt-remapping-active", Evidence::RuntimeObservation);
    let contradict = advertised == Known::No && (detected == Known::Yes || active == Known::Yes);
    match name {
        "interrupt-remapping" => Some(match (advertised, detected) {
            _ if contradict => Known::Unknown,
            (Known::No, _) | (_, Known::No) => Known::No,
            (Known::Yes, Known::Yes) => Known::Yes,
            _ => Known::Unknown,
        }),
        // Agreement needs something to agree: the firmware's description and
        // at least one other source. With fewer, it is unknown.
        "interrupt-remapping-sources-agree" => Some(if contradict {
            Known::No
        } else if advertised != Known::Unknown
            && (detected != Known::Unknown || active != Known::Unknown)
        {
            Known::Yes
        } else {
            Known::Unknown
        }),
        _ => None,
    }
}

/// Whether a derived fact is reproduced by its rule from this inventory's
/// own premises. A derived fact without a rule, or whose premises are not
/// all here, is not.
pub fn derivable(layers: &Layers, fact: &Fact) -> bool {
    fact.source == Source::Derived && rederive(layers, fact.name) == Some(fact.state)
}
