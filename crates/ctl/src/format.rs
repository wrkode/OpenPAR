// SPDX-License-Identifier: Apache-2.0
//! Line-based development format. Every file starts with its kind and version.
//! Unknown rows, repeated single rows and anything over a limit are errors.
use openpar_core::capability::{Capability, Evidence, Observation, Outcome, Requirement, Subject};
use openpar_core::layers::{
    Aspect, Construction, Coverage, Evidence as Evidence3, Fact, Layers, Numbering, Place,
    RawLayers, Setting, Source,
};
use openpar_core::{
    is_label, Applicability, Basis, CacheKind, CacheUse, Completeness, CoreId, CoreKind, Cpu,
    CpuId, Device, Domain, DomainKind, Extent, Feature, Finding, Freshness, Holder, Inventory,
    Known, Locality, Membership, Memory, MonitorCpu, NodeId, Origin, Parent, PciAddress,
    Provenance, RawInventory, Reserved, ReservedKind, Resource, Role, Smt, SocketId, Wants,
};
use openpar_digest::Digest;
use openpar_plan::{keep, Bytes, Cores, Document, Identity, Image, Intent, Layered, Request};
use std::collections::BTreeMap;

pub const MAX_FILE: u64 = 4 << 20;
const MAX_CPUS: usize = 65_536;
const MAX_NODES: usize = 1_024;
const MAX_EXTENTS: usize = 4_096;
const MAX_HOLDERS: usize = 1_024;
const MAX_STATEMENTS: usize = 4_096;
const MAX_CONDITIONS: usize = 16;
pub const MAX_DEVICES: usize = 4_096;
const MAX_MEMBERSHIPS: usize = 16_384;
const MAX_FEATURES: usize = 256;
/// Six caches for each core at the limit of cores.
const MAX_CACHE_USES: usize = 6 * MAX_CPUS;
const MAX_IMAGES: usize = 1_024;

type Result<T> = std::result::Result<T, String>;

pub fn number(s: &str) -> Option<u64> {
    // The standard parsers accept a leading plus. The format does not.
    if s.contains('+') {
        return None;
    }
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}
fn small(s: &str) -> Option<u32> {
    number(s)?.try_into().ok()
}
fn label(s: &str) -> Option<String> {
    is_label(s).then(|| s.to_string())
}
/// Segment, bus, device and function, written in full: `0000:00:1f.6`.
pub fn pci(s: &str) -> Option<PciAddress> {
    let hex = |part: &str, digits: usize| {
        let fine = part.len() == digits && part.bytes().all(|b| b.is_ascii_hexdigit());
        fine.then(|| u16::from_str_radix(part, 16).ok()).flatten()
    };
    let byte = |part, digits| hex(part, digits).and_then(|n| u8::try_from(n).ok());
    let (rest, function) = s.split_once('.')?;
    let mut parts = rest.split(':');
    let address = PciAddress::new(
        hex(parts.next()?, 4)?,
        byte(parts.next()?, 2)?,
        byte(parts.next()?, 2)?,
        byte(function, 1)?,
    );
    (parts.next().is_none() && address.is_valid()).then_some(address)
}
fn known(s: &str) -> Option<Known> {
    [Known::Yes, Known::No, Known::Unknown]
        .into_iter()
        .find(|k| k.to_string() == s)
}
fn completeness(s: &str) -> Option<Completeness> {
    match s {
        "complete" => Some(Completeness::Complete),
        "unknown" => Some(Completeness::Unknown),
        _ => None,
    }
}
fn evidence(s: &str) -> Option<Evidence3> {
    Evidence3::named(s)
}
fn core_kind(s: &str) -> Option<CoreKind> {
    [
        CoreKind::Uniform,
        CoreKind::Performance,
        CoreKind::Efficiency,
        CoreKind::Unknown,
    ]
    .into_iter()
    .find(|k| k.to_string() == s)
}
fn resource(s: &str) -> Option<Resource> {
    match s.split_once(':')? {
        ("core", id) => small(id).map(|n| Resource::Core(CoreId(n))),
        ("node", id) => small(id).map(|n| Resource::Node(NodeId(n))),
        ("device", address) => pci(address).map(Resource::Device),
        _ => None,
    }
}
fn device(words: &[&str], role: Role, address: &str) -> Option<Device> {
    let ["class", class, "parent", parent, "firmware-dma", firmware, "remapped", remapped, ref more @ ..] =
        *words
    else {
        return None;
    };
    let (physical, virtuals) = match *more {
        [] => (None, 0),
        ["virtual-of", of] => (Some(pci(of)?), 0),
        ["virtual-functions", n] => (None, small(n)?.try_into().ok().filter(|n| *n > 0)?),
        _ => return None,
    };
    Some(Device {
        address: pci(address)?,
        class: u32::from_str_radix(class, 16)
            .ok()
            .filter(|_| class.len() == 6 && !class.starts_with('+'))?,
        role,
        parent: match parent {
            "root" => Parent::Root,
            "unknown" => Parent::Unknown,
            address => Parent::Bridge(pci(address)?),
        },
        firmware_dma: known(firmware)?,
        remapped: known(remapped)?,
        physical,
        virtuals,
    })
}
fn extent(a: &str, b: &str) -> Option<Extent> {
    Some(Extent::new(number(a)?, number(b)?))
}
fn holder(s: &str) -> Option<Holder> {
    match s.split_once(':') {
        None => (s == "monitor").then_some(Holder::Monitor),
        Some(("partition", id)) => small(id).map(Holder::Partition),
        Some(("held", id)) => small(id).map(Holder::Held),
        _ => None,
    }
}
fn subject(s: &str) -> Option<Subject> {
    if s == "platform" {
        return Some(Subject::Platform);
    }
    holder(s).map(Subject::Holder)
}
fn capability(s: &str) -> Option<Capability> {
    Capability::ALL.into_iter().find(|c| c.name() == s)
}
fn once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    slot.is_none().then(|| *slot = Some(value))
}
fn push<T>(list: &mut Vec<T>, value: T, limit: usize) -> Option<()> {
    (list.len() < limit).then(|| list.push(value))
}

/// Feeds every row to `row`, which returns nothing to refuse it. `kind` is the
/// name and version that the first row has to state.
pub fn read(kind: &str, text: &str, mut row: impl FnMut(&[&str]) -> Option<()>) -> Result<()> {
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.split('#').next().unwrap_or("")))
        .map(|(i, l)| (i, l.split_whitespace().collect::<Vec<_>>()))
        .filter(|(_, words)| !words.is_empty());
    match lines.next() {
        Some((_, words)) if words.join(" ") == kind => {}
        _ => return Err(format!("E_SCHEMA_VERSION expected first row \"{kind}\"")),
    }
    for (i, words) in lines {
        row(&words).ok_or_else(|| format!("E_PARSE line {i} of {kind}"))?;
    }
    Ok(())
}
fn required<T>(value: Option<T>, name: &str) -> Result<T> {
    value.ok_or_else(|| format!("E_PARSE missing {name}"))
}

/// A fact of format 3, as read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SourceFile {
    Observed(Evidence3),
    Derived,
    Declared {
        about: Evidence3,
        by: String,
        on: String,
        via: String,
    },
}

/// What format 3 adds to format 2.
#[derive(Default)]
pub struct LayerFile {
    processors: Option<Completeness>,
    offline: Vec<CpuId>,
    facts: Vec<(String, Known, SourceFile)>,
    discovery: Vec<(Setting, String)>,
    problems: Vec<String>,
    coverage: Vec<(Aspect, Coverage)>,
    construction: Construction,
    places: Vec<Place>,
    numbering: Vec<(CpuId, Numbering)>,
}

pub struct InventoryFile {
    pub platform: String,
    /// Present for format 3.
    layers: Option<LayerFile>,
    granule: u64,
    smt: Smt,
    nodes: Vec<NodeId>,
    cpus: Vec<Cpu>,
    memory: Vec<Memory>,
    reserved: Vec<Reserved>,
    pci: Completeness,
    devices: Vec<Device>,
    memberships: Vec<Membership>,
    caches: Vec<CacheUse>,
    features: Vec<(String, Known)>,
}

impl InventoryFile {
    pub fn parse(text: &str) -> Result<Self> {
        let (mut platform, mut granule, mut smt) = (None, None, None);
        let (mut nodes, mut cpus, mut memory, mut reserved) = (vec![], vec![], vec![], vec![]);
        let (mut complete, mut devices, mut memberships, mut features) =
            (None, vec![], vec![], vec![]);
        let mut labels = BTreeMap::new();
        let (mut caches, mut caches_by_name) = (vec![], BTreeMap::new());
        let header = text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .find(|l| !l.is_empty());
        let construction = header.and_then(|h| match *h.split_whitespace().collect::<Vec<_>>() {
            ["openpar-inventory", n] => Construction::of_format(small(n)?),
            _ => None,
        });
        let layered = construction.is_some();
        let four = construction == Some(Construction::Four);
        let kind = match construction {
            Some(Construction::Three) => "openpar-inventory 3",
            Some(Construction::Four) => "openpar-inventory 4",
            None => "openpar-inventory 2",
        };
        let mut layers = LayerFile {
            construction: construction.unwrap_or_default(),
            ..Default::default()
        };
        read(kind, text, |words| match *words {
            ["processors", c] if layered => once(&mut layers.processors, completeness(c)?),
            ["offline", n] if layered => push(&mut layers.offline, CpuId(small(n)?), MAX_CPUS),
            ["cpu-die", cpu, die] if four => {
                let place = Place {
                    cpu: CpuId(small(cpu)?),
                    die: CpuId(small(die)?),
                    numbering: None,
                };
                push(&mut layers.places, place, MAX_CPUS)
            }
            ["numbering", cpu, "number", number, "package", package, "die", die, "core", core]
                if four =>
            {
                let numbering = Numbering {
                    number: match number {
                        "unknown" => None,
                        n => Some(small(n)?),
                    },
                    package: small(package)?,
                    die: small(die)?,
                    core: small(core)?,
                };
                push(
                    &mut layers.numbering,
                    (CpuId(small(cpu)?), numbering),
                    MAX_CPUS,
                )
            }
            ["feature", name, state, "observed", about] if layered => {
                let fact = (
                    label(name)?,
                    known(state)?,
                    SourceFile::Observed(evidence(about)?),
                );
                push(&mut layers.facts, fact, MAX_FEATURES)
            }
            ["feature", name, state, "derived"] if layered => {
                let fact = (label(name)?, known(state)?, SourceFile::Derived);
                push(&mut layers.facts, fact, MAX_FEATURES)
            }
            ["feature", name, state, "declared", about, "by", by, "on", on, "via", via]
                if layered =>
            {
                let source = SourceFile::Declared {
                    about: evidence(about)?,
                    by: label(by)?,
                    on: label(on)?,
                    via: label(via)?,
                };
                push(
                    &mut layers.facts,
                    (label(name)?, known(state)?, source),
                    MAX_FEATURES,
                )
            }
            ["discovery", key, value] if layered => {
                let setting = (Setting::named(key)?, label(value)?);
                push(&mut layers.discovery, setting, Setting::ALL.len() * 2)
            }
            ["problem", class] if layered => {
                push(&mut layers.problems, label(class)?, MAX_FEATURES)
            }
            ["completeness", aspect, "unknown"] if layered => Aspect::named(aspect).map(|_| ()),
            ["completeness", aspect, state] if layered => {
                let row = (Aspect::named(aspect)?, Coverage::named(state)?);
                push(&mut layers.coverage, row, Aspect::ALL.len() * 2)
            }
            ["platform", name] => once(&mut platform, label(name)?),
            ["granule", n] => once(&mut granule, number(n)?),
            ["smt", "on"] => once(&mut smt, Smt::On),
            ["smt", "off"] => once(&mut smt, Smt::Off),
            ["smt", "unknown"] => once(&mut smt, Smt::Unknown),
            ["node", n] => push(&mut nodes, NodeId(small(n)?), MAX_NODES),
            ["cpu", id, "core", core, "socket", socket, "node", node, "kind", kind] => {
                let cpu = Cpu {
                    id: CpuId(small(id)?),
                    core: CoreId(small(core)?),
                    socket: SocketId(small(socket)?),
                    node: NodeId(small(node)?),
                    kind: core_kind(kind)?,
                };
                push(&mut cpus, cpu, MAX_CPUS)
            }
            ["memory", a, b, "node", node] => {
                let node = NodeId(small(node)?);
                let extent = extent(a, b)?;
                push(&mut memory, Memory { extent, node }, MAX_EXTENTS)
            }
            ["reserved", a, b, kind] => {
                let kind = match kind {
                    "firmware" => ReservedKind::Firmware,
                    "device-dma" => ReservedKind::DeviceDma,
                    "device" => ReservedKind::Device,
                    "other" => ReservedKind::Other,
                    _ => return None,
                };
                let extent = extent(a, b)?;
                push(&mut reserved, Reserved { extent, kind }, MAX_EXTENTS)
            }
            ["pci", "complete"] => once(&mut complete, Completeness::Complete),
            ["pci", "unknown"] => once(&mut complete, Completeness::Unknown),
            ["device", address, ref rest @ ..] => push(
                &mut devices,
                device(rest, Role::Endpoint, address)?,
                MAX_DEVICES,
            ),
            ["bridge", address, "secondary", a, "subordinate", b, ref rest @ ..] => {
                let role = Role::Bridge {
                    secondary: small(a)?.try_into().ok()?,
                    subordinate: small(b)?.try_into().ok()?,
                };
                push(&mut devices, device(rest, role, address)?, MAX_DEVICES)
            }
            ["domain", kind, domain, member, basis] => {
                let kind = DomainKind::ALL.into_iter().find(|k| k.name() == kind)?;
                let domain = match domain {
                    "unknown" => Domain::Unknown,
                    "unisolated" => Domain::Unisolated,
                    // The name only groups. Any name will do.
                    name => {
                        let next = labels.len() as u64;
                        Domain::Label(*labels.entry(name.to_string()).or_insert(next))
                    }
                };
                let basis = [Basis::Inferred, Basis::Reported, Basis::Observed]
                    .into_iter()
                    .find(|b| b.name() == basis)?;
                let row = Membership {
                    kind,
                    resource: resource(member)?,
                    domain,
                    basis,
                };
                push(&mut memberships, row, MAX_MEMBERSHIPS)
            }
            ["cache", level, kind, bytes, name, core] => {
                let Some(Resource::Core(core)) = resource(core) else {
                    return None;
                };
                let next = caches_by_name.len() as u64;
                let row = CacheUse {
                    level: small(level)?.try_into().ok()?,
                    kind: CacheKind::ALL.into_iter().find(|k| k.name() == kind)?,
                    core,
                    // Names only group. Those of different levels are apart.
                    name: *caches_by_name.entry(name.to_string()).or_insert(next),
                    bytes: number(bytes)?,
                };
                push(&mut caches, row, MAX_CACHE_USES)
            }
            ["feature", name, state] if !layered => {
                push(&mut features, (label(name)?, known(state)?), MAX_FEATURES)
            }
            _ => None,
        })?;
        if layered {
            required(layers.processors, "processors")?;
            // Each numbering belongs to the one place of its processor.
            for (cpu, numbering) in std::mem::take(&mut layers.numbering) {
                let mut of = layers.places.iter_mut().filter(|p| p.cpu == cpu);
                match (of.next(), of.next()) {
                    (Some(place), None) if place.numbering.is_none() => {
                        place.numbering = Some(numbering)
                    }
                    _ => return Err(format!("E_PARSE numbering of processor {cpu}")),
                }
            }
            // A row repeated exactly is one fact, as the core counts it.
            layers.facts.sort();
            layers.facts.dedup();
            // Admission reads features. Only observed and derived facts may
            // become one: a declaration never does.
            features = layers
                .facts
                .iter()
                .filter(|(_, _, s)| !matches!(s, SourceFile::Declared { .. }))
                .map(|(name, state, _)| (name.clone(), *state))
                .collect();
        }
        Ok(Self {
            layers: layered.then_some(layers),
            platform: required(platform, "platform")?,
            granule: required(granule, "granule")?,
            smt: required(smt, "smt")?,
            nodes,
            cpus,
            memory,
            reserved,
            pci: required(complete, "pci")?,
            devices,
            memberships,
            caches,
            features,
        })
    }

    /// Normalizes the inventory and, for format 3, its layers against it.
    pub fn with_layers<R>(
        mut self,
        then: impl FnOnce(&Inventory, Option<&Layers>) -> R,
    ) -> std::result::Result<R, Vec<Finding>> {
        let mut findings = vec![];
        let mut core_table = vec![Default::default(); self.cpus.len()];
        let mut by_domain = vec![Membership::default(); self.memberships.len()];
        let mut features: Vec<_> = self
            .features
            .iter()
            .map(|(name, state)| Feature {
                name,
                state: *state,
            })
            .collect();
        let raw = RawInventory {
            platform: &self.platform,
            granule: self.granule,
            smt: self.smt,
            nodes: &mut self.nodes,
            cpus: &mut self.cpus,
            memory: &mut self.memory,
            reserved: &mut self.reserved,
            pci: self.pci,
            devices: &mut self.devices,
            memberships: &mut self.memberships,
            by_domain: &mut by_domain,
            caches: &mut self.caches,
            features: &mut features,
            core_table: &mut core_table,
        };
        let Some(inventory) = raw.normalize(&mut |f| keep(&mut findings, f)) else {
            return Err(findings);
        };
        let Some(file) = &mut self.layers else {
            return Ok(then(&inventory, None));
        };
        let mut facts: Vec<Fact> = file
            .facts
            .iter()
            .map(|(name, state, source)| Fact {
                name,
                state: *state,
                source: match source {
                    SourceFile::Observed(e) => Source::Observed(*e),
                    SourceFile::Derived => Source::Derived,
                    SourceFile::Declared { about, by, on, via } => Source::Declared {
                        about: *about,
                        by,
                        on,
                        via,
                    },
                },
            })
            .collect();
        let mut discovery: Vec<(Setting, &str)> = file
            .discovery
            .iter()
            .map(|(s, v)| (*s, v.as_str()))
            .collect();
        let mut problems: Vec<&str> = file.problems.iter().map(String::as_str).collect();
        let mut by_id = vec![Cpu::default(); inventory.cpus().len()];
        let raw = RawLayers {
            construction: file.construction,
            places: &mut file.places,
            by_id: &mut by_id,
            coverage: &mut file.coverage,
            processors: file.processors.unwrap_or_default(),
            offline: &mut file.offline,
            facts: &mut facts,
            discovery: &mut discovery,
            problems: &mut problems,
        };
        match inventory.layered(raw, &mut |f| keep(&mut findings, f)) {
            Some(inventory) if LEGACY_COMPLETENESS.get() => {
                let inventory = inventory.under_legacy_completeness();
                Ok(then(&inventory, inventory.layers()))
            }
            Some(inventory) => Ok(then(&inventory, inventory.layers())),
            None => Err(findings),
        }
    }
}

thread_local! {
    /// `--legacy-completeness`: per thread, so that tests running at once
    /// cannot see each other's choice.
    pub static LEGACY_COMPLETENESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Reads an intent.
pub fn document(text: &str) -> Result<Document> {
    let (mut target, mut monitor) = (None, None);
    let (mut requirements, mut assumed, mut images) = (vec![], vec![], vec![]);
    let mut claims = Claims::default();
    read("openpar-intent 2", text, |words| match *words {
        ["target", "runtime", r, "revision", v, "configuration", c] => {
            once(&mut target, [label(r)?, label(v)?, label(c)?])
        }
        ["monitor", how] => once(&mut monitor, monitor_cpu(how)?),
        ["require", s, c] => {
            let requirement = Requirement {
                capability: capability(c)?,
                subject: subject(s)?,
            };
            push(&mut requirements, requirement, MAX_STATEMENTS)
        }
        ["assume", s, c] => push(&mut assumed, (subject(s)?, label(c)?), MAX_STATEMENTS),
        ["image", who, role, digest] => {
            let image = Image {
                holder: holder(who)?,
                role: label(role)?,
                digest: Digest::parse(digest)?,
            };
            push(&mut images, image, MAX_IMAGES)
        }
        ["claim", who, ref what @ ..] => claims.row(who, what),
        _ => None,
    })?;
    Ok(Document {
        target,
        intent: Intent {
            monitor: required(monitor, "monitor")?,
            requests: claims.finish()?,
        },
        requirements,
        assumed,
        images,
    })
}

/// A resolved plan with the identities of what it was made from.
pub struct PlanFile {
    pub inventory: Digest,
    pub intent: Digest,
    pub claims: Intent,
}

impl PlanFile {
    pub fn parse(text: &str) -> Result<Self> {
        let (mut inventory, mut intent, mut monitor) = (None, None, None);
        let mut claims = Claims::default();
        read("openpar-plan 1", text, |words| match *words {
            ["inventory", digest] => once(&mut inventory, Digest::parse(digest)?),
            ["intent", digest] => once(&mut intent, Digest::parse(digest)?),
            ["monitor", how] => once(&mut monitor, monitor_cpu(how)?),
            // A plan is resolved. It has no open requests.
            ["claim", _, "core-count" | "memory-size", ..] => None,
            ["claim", who, ref what @ ..] => claims.row(who, what),
            _ => None,
        })?;
        Ok(Self {
            inventory: required(inventory, "inventory")?,
            intent: required(intent, "intent")?,
            claims: Intent {
                monitor: required(monitor, "monitor")?,
                requests: claims.finish()?,
            },
        })
    }
}

/// Reads a decision record: a list of names, without authority. Version 1 names an inventory identity of
/// construction 2. Version 2 names its construction, 3 or 4, and the four
/// components besides the combined identity.
pub fn decision(text: &str) -> Result<Identity> {
    let header = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .find(|l| !l.is_empty());
    let layered = header.is_some_and(|h| h.split_whitespace().eq(["openpar-admission", "2"]));
    let (kind, order): (&str, &[&str]) = if layered {
        let order = &[
            "inventory",
            "topology",
            "firmware",
            "operational",
            "discovery",
            "intent",
            "plan",
            "evidence",
            "policy",
        ];
        ("openpar-admission 2", order)
    } else {
        let order = &["inventory", "intent", "plan", "evidence", "policy"];
        ("openpar-admission 1", order)
    };
    let mut parts = [None; 9];
    let mut construction = None;
    read(kind, text, |words| match *words {
        ["construction", n] if layered => once(&mut construction, small(n)?),
        [part, digest] => {
            let at = order.iter().position(|p| *p == part)?;
            once(&mut parts[at], Digest::parse(digest)?)
        }
        _ => None,
    })?;
    let mut get = |at: usize| required(parts[at].take(), order[at]);
    if !layered {
        return Ok(Identity {
            inventory: get(0)?,
            layered: None,
            intent: get(1)?,
            plan: get(2)?,
            evidence: get(3)?,
            policy: get(4)?,
        });
    }
    let construction = match construction {
        Some(n) => Construction::numbered(n)
            .ok_or_else(|| format!("E_IDENTITY_CONSTRUCTION construction {n} is not known"))?,
        None => return Err("E_PARSE missing construction".into()),
    };
    let inventory = get(0)?;
    let layered = Layered {
        construction,
        topology: get(1)?,
        firmware: get(2)?,
        operational: get(3)?,
        discovery: get(4)?,
        inventory,
    };
    Ok(Identity {
        inventory,
        layered: Some(layered),
        intent: get(5)?,
        plan: get(6)?,
        evidence: get(7)?,
        policy: get(8)?,
    })
}

fn monitor_cpu(s: &str) -> Option<MonitorCpu> {
    match s {
        "dedicated" => Some(MonitorCpu::Dedicated),
        "resident" => Some(MonitorCpu::Resident),
        _ => None,
    }
}

#[derive(Default)]
struct Draft {
    cores: Vec<CoreId>,
    count: Option<u64>,
    memory: Vec<Extent>,
    size: Option<u64>,
    devices: Vec<PciAddress>,
    locality: Option<Locality>,
    kind: Option<CoreKind>,
    power: Option<()>,
    failure: Option<()>,
}

/// Claim rows of one file. The limits hold for all holders together.
#[derive(Default)]
struct Claims {
    drafts: BTreeMap<Holder, Draft>,
    cores: usize,
    extents: usize,
    devices: usize,
}

impl Claims {
    fn row(&mut self, who: &str, what: &[&str]) -> Option<()> {
        let who = holder(who)?;
        if !self.drafts.contains_key(&who) && self.drafts.len() >= MAX_HOLDERS {
            return None;
        }
        let d = self.drafts.entry(who).or_default();
        match *what {
            ["cores", ref ids @ ..] if !ids.is_empty() => {
                for id in ids {
                    let (from, to) = id.split_once('-').unwrap_or((id, id));
                    let (from, to) = (small(from)?, small(to)?);
                    let more = to.checked_sub(from)? as usize;
                    self.cores = self.cores.checked_add(more)?.checked_add(1)?;
                    if self.cores > MAX_CPUS {
                        return None;
                    }
                    d.cores.extend((from..=to).map(CoreId));
                }
                Some(())
            }
            ["core-count", n] => once(&mut d.count, number(n).filter(|&n| n > 0)?),
            ["memory", a, b] => {
                self.extents += 1;
                d.memory.push(extent(a, b)?);
                (self.extents <= MAX_EXTENTS).then_some(())
            }
            ["memory-size", n] => once(&mut d.size, number(n)?),
            ["device", address] => {
                self.devices += 1;
                d.devices.push(pci(address)?);
                (self.devices <= MAX_DEVICES).then_some(())
            }
            ["locality", "any"] => once(&mut d.locality, Locality::Any),
            ["locality", "single-node"] => once(&mut d.locality, Locality::SingleNode),
            ["locality", "node", n] => once(&mut d.locality, Locality::Node(NodeId(small(n)?))),
            ["core-kind", kind] => once(&mut d.kind, core_kind(kind)?),
            ["separate", "power"] => once(&mut d.power, ()),
            ["separate", "failure"] => once(&mut d.failure, ()),
            _ => None,
        }
    }

    fn finish(self) -> Result<Vec<Request>> {
        let each = |(holder, d): (Holder, Draft)| {
            Ok(Request {
                holder,
                cores: match d.count {
                    Some(_) if !d.cores.is_empty() => {
                        return Err(format!("E_PARSE {holder} has both cores and core-count"));
                    }
                    Some(n) => Cores::Count(n),
                    None => Cores::Exact(d.cores),
                },
                memory: match d.size {
                    Some(_) if !d.memory.is_empty() => {
                        return Err(format!("E_PARSE {holder} has both memory and memory-size"));
                    }
                    Some(n) => Bytes::Size(n),
                    None => Bytes::Exact(d.memory),
                },
                devices: d.devices,
                wants: Wants {
                    locality: required(d.locality, &format!("locality of {holder}"))?,
                    core_kind: d.kind,
                    separate_power: d.power.is_some(),
                    separate_failure: d.failure.is_some(),
                },
            })
        };
        self.drafts.into_iter().map(each).collect()
    }
}

pub enum SupportFile {
    Supported,
    Conditional(Vec<String>),
    Unsupported,
    Unknown,
}

/// A runtime's claims, as data. The core never sees a backend name as a type.
pub struct ProfileFile {
    pub scope: [String; 4],
    pub support: Vec<(Capability, SupportFile)>,
    pub observed: Vec<(Capability, Observation)>,
    pub processors: Option<u64>,
    pub segments: Option<u64>,
    pub needs: Vec<String>,
}

impl ProfileFile {
    pub fn parse(text: &str) -> Result<Self> {
        let (mut runtime, mut revision, mut configuration, mut platform) = (None, None, None, None);
        let (mut support, mut observed) = (vec![], vec![]);
        let mut forged = false;
        let (mut processors, mut segments, mut needs) = (None, None, vec![]);
        read("openpar-profile 3", text, |words| match *words {
            ["limit", "processors", n] => once(&mut processors, number(n)?),
            ["limit", "segments", n] => once(&mut segments, number(n)?),
            ["needs", feature] => push(&mut needs, label(feature)?, MAX_FEATURES),
            ["runtime", s] => once(&mut runtime, label(s)?),
            ["revision", s] => once(&mut revision, label(s)?),
            ["configuration", s] => once(&mut configuration, label(s)?),
            ["platform", s] => once(&mut platform, label(s)?),
            ["support", c, kind, ref conditions @ ..] => {
                let kind = match (kind, conditions) {
                    ("supported", []) => SupportFile::Supported,
                    ("unsupported", []) => SupportFile::Unsupported,
                    ("unknown", []) => SupportFile::Unknown,
                    ("conditional", list) if list.len() <= MAX_CONDITIONS => {
                        SupportFile::Conditional(
                            list.iter().map(|s| label(s)).collect::<Option<_>>()?,
                        )
                    }
                    _ => return None,
                };
                push(&mut support, (capability(c)?, kind), 64)
            }
            ["observed", c, evidence, outcome, "origin", origin, "applies", applies, "freshness", freshness] =>
            {
                let evidence = Evidence::ALL.into_iter().find(|e| e.name() == evidence)?;
                // What a file says about itself protects nothing, so there is
                // no field for integrity, and it cannot speak for the model.
                let origin = Origin::named(origin)?;
                forged |= origin == Origin::Model;
                let provenance = Provenance {
                    origin,
                    applies: Applicability::named(applies)?,
                    freshness: Freshness::named(freshness)?,
                    ..Provenance::DECLARED
                };
                let outcome = Outcome::ALL.into_iter().find(|o| o.name() == outcome)?;
                push(
                    &mut observed,
                    (
                        capability(c)?,
                        Observation {
                            evidence,
                            outcome,
                            provenance,
                        },
                    ),
                    1_024,
                )
            }
            _ => None,
        })?;
        if forged {
            return Err("E_EVIDENCE_UNVERIFIED a file cannot speak for the model".into());
        }
        if let Some((c, _)) = observed
            .iter()
            .find(|(c, _)| !support.iter().any(|(s, _)| s == c))
        {
            return Err(format!("E_PARSE observation of {c} without a support row"));
        }
        Ok(Self {
            scope: [
                required(runtime, "runtime")?,
                required(revision, "revision")?,
                required(configuration, "configuration")?,
                required(platform, "platform")?,
            ],
            support,
            observed,
            processors,
            segments,
            needs,
        })
    }
}
