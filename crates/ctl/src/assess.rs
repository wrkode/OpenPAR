// SPDX-License-Identifier: Apache-2.0
//! A read-only report on what an inventory says, what it leaves open and what
//! stands in the way of using the machine.
use crate::format::{ProfileFile, SupportFile};
use openpar_core::layers::{
    in_conflict, qualified, standing, Evidence, Fact, Layers, Setting, Source, Standing, NEEDS,
};
use openpar_core::{
    Basis, CacheKind, Completeness, Domain, DomainKind, Holder, Inventory, Known, PciAddress,
    Resource, Role, ValidatedPlan,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// What each boundary of a device rests on.
pub fn boundaries(inventory: &Inventory, devices: &[PciAddress]) -> String {
    let mut out = String::new();
    for &d in devices {
        let _ = write!(out, "boundary {d}");
        for kind in DomainKind::ISOLATION {
            let m = inventory.membership(kind, Resource::Device(d));
            let basis = m.map_or("unknown", |m| m.basis.name());
            let _ = write!(out, " {kind}={basis}");
        }
        out.push('\n');
    }
    out
}

/// Caches that several partitions use. This is for information. It refuses
/// nothing, and a plan without such a line is not proven to be free of
/// interference: caches that are not listed are not mentioned either.
pub fn shared_caches(plan: ValidatedPlan) -> String {
    let mut users: BTreeMap<(u8, CacheKind, u64), BTreeSet<Holder>> = BTreeMap::new();
    for c in plan.partitions() {
        let own = |u: &&openpar_core::CacheUse| c.cores().binary_search(&u.core).is_ok();
        for u in plan.inventory().caches().iter().filter(own) {
            let cache = (u.level, u.kind, u.name);
            users.entry(cache).or_default().insert(c.holder());
        }
    }
    let mut out = String::new();
    for ((level, kind, name), holders) in users.iter().filter(|(_, h)| h.len() > 1) {
        let holders: Vec<_> = holders.iter().map(|h| h.to_string()).collect();
        let _ = writeln!(
            out,
            "shared cache level={level} kind={} first-core={name} by={}",
            kind.name(),
            holders.join(",")
        );
    }
    out
}

/// What `companions` needs about the whole machine. Worked out once, so that
/// the report stays near linear in the number of devices, also for deep
/// bridge chains and many virtual functions.
pub(crate) struct Machine<'a> {
    inventory: &'a Inventory<'a>,
    /// For each isolation kind, whether every endpoint has a known boundary.
    /// Neighbors matter only if something is unknown or open somewhere.
    closed: [bool; 3],
    /// Where the path of each endpoint reaches the root, as the core sees it.
    origin: BTreeMap<PciAddress, Option<PciAddress>>,
    /// Physical function to its virtual ones, and the other way.
    kin: BTreeMap<PciAddress, Vec<PciAddress>>,
    /// For each isolation kind, the endpoints whose boundary is missing or
    /// open, in address order: by segment and origin, and by segment alone.
    bad: [Bad; 3],
}

/// Endpoints in address order, and whether their boundary is open rather
/// than missing.
type Listed = Vec<(PciAddress, bool)>;

#[derive(Default)]
struct Bad {
    by_origin: BTreeMap<(u16, Option<PciAddress>), Listed>,
    by_segment: BTreeMap<u16, Listed>,
}

impl<'a> Machine<'a> {
    pub(crate) fn new(inventory: &'a Inventory<'a>) -> Self {
        let closed = |kind| {
            inventory.endpoints().all(|d| {
                let m = inventory.membership(kind, Resource::Device(d.address));
                m.is_some_and(|m| matches!(m.domain, Domain::Led(_)))
            })
        };
        let origin: BTreeMap<_, _> = inventory
            .endpoints()
            .map(|d| (d.address, inventory.origin(d)))
            .collect();
        let mut kin: BTreeMap<PciAddress, Vec<PciAddress>> = BTreeMap::new();
        for d in inventory.devices() {
            if let Some(p) = d.physical {
                kin.entry(p).or_default().push(d.address);
                kin.entry(d.address).or_default().push(p);
            }
        }
        let bad = DomainKind::ISOLATION.map(|kind| {
            let mut bad = Bad::default();
            for (&d, &o) in &origin {
                let domain = inventory
                    .membership(kind, Resource::Device(d))
                    .map(|m| m.domain);
                let open = match domain {
                    Some(Domain::Unisolated) => true,
                    None => false,
                    Some(_) => continue,
                };
                bad.by_origin
                    .entry((d.segment, o))
                    .or_default()
                    .push((d, open));
                bad.by_segment.entry(d.segment).or_default().push((d, open));
            }
            bad
        });
        Self {
            inventory,
            closed: DomainKind::ISOLATION.map(closed),
            origin,
            kin,
            bad,
        }
    }
    /// The first neighbor in address order, as `Inventory::neighbors` lists
    /// them, whose boundary is missing or open. At most two entries of each list
    /// are looked at, since only the device itself is skipped.
    pub(crate) fn neighbors_fine(
        &self,
        at: usize,
        kind: DomainKind,
        device: PciAddress,
    ) -> Result<(), String> {
        let first = |list: Option<&Listed>| {
            list.into_iter()
                .flatten()
                .find(|(d, _)| *d != device)
                .copied()
        };
        let bad = &self.bad[at];
        let found = match self.origin.get(&device).copied().flatten() {
            None => first(bad.by_segment.get(&device.segment)),
            here => {
                let same = first(bad.by_origin.get(&(device.segment, here)));
                let unknown = first(bad.by_origin.get(&(device.segment, None)));
                same.into_iter().chain(unknown).min()
            }
        };
        match found {
            None => Ok(()),
            Some((n, true)) => Err(format!("its neighbor {n} has no {kind} boundary")),
            Some((n, false)) => Err(format!("{kind} boundary of its neighbor {n} is unknown")),
        }
    }
}

/// Everything that has to move together with a device, or why that is unknown.
fn companions(machine: &Machine, d: PciAddress) -> Result<Vec<PciAddress>, String> {
    let inventory = machine.inventory;
    let mut all = BTreeSet::from([d]);
    let mut open = vec![d];
    let mut walked = BTreeSet::new();
    while let Some(device) = open.pop() {
        for &o in machine.kin.get(&device).into_iter().flatten() {
            if all.insert(o) {
                open.push(o);
            }
        }
        for (at, kind) in DomainKind::ISOLATION.into_iter().enumerate() {
            let domain = inventory
                .membership(kind, Resource::Device(device))
                .map_or(Domain::Unknown, |m| m.domain);
            match domain {
                Domain::Led(_) => {}
                Domain::Unisolated => return Err(format!("{device} has no {kind} boundary")),
                _ => return Err(format!("{kind} boundary of {device} is unknown")),
            }
            let endpoint = inventory.device(device).is_some();
            if endpoint && kind != DomainKind::Interrupt && !machine.closed[at] {
                machine.neighbors_fine(at, kind, device)?;
            }
            if !walked.insert((kind, domain)) {
                continue;
            }
            for m in inventory.members(kind, domain) {
                if let Resource::Device(other) = m.resource {
                    let endpoint = inventory
                        .device(other)
                        .is_some_and(|o| o.role == Role::Endpoint);
                    if endpoint && all.insert(other) {
                        open.push(other);
                    }
                }
            }
        }
    }
    for &device in &all {
        match inventory.device(device).map(|d| d.firmware_dma) {
            Some(Known::No) => {}
            Some(Known::Yes) => return Err(format!("firmware relies on DMA of {device}")),
            _ => return Err(format!("firmware DMA of {device} is unknown")),
        }
    }
    Ok(all.into_iter().collect())
}

/// Devices that stand in the way of every plan unless a partition owns them.
fn uncontained(inventory: &Inventory) -> Vec<PciAddress> {
    let free = |d: &&openpar_core::Device| {
        let dma = inventory.membership(DomainKind::Dma, Resource::Device(d.address));
        let led = dma.is_some_and(|m| matches!(m.domain, Domain::Led(_)));
        !led || d.remapped != Known::Yes
    };
    inventory
        .endpoints()
        .filter(free)
        .map(|d| d.address)
        .collect()
}

pub fn report(inventory: &Inventory, profile: Option<&ProfileFile>) -> String {
    let mut out = format!("platform={}\n", inventory.platform());
    let i = inventory;
    let mut kinds = BTreeMap::new();
    for c in i.cores() {
        *kinds.entry(c.kind.to_string()).or_insert(0) += 1;
    }
    let kinds: Vec<_> = kinds.iter().map(|(k, n)| format!("{k}:{n}")).collect();
    let _ = writeln!(
        out,
        "processors={} cores={} kinds={} nodes={} segments={}",
        i.cpus().len(),
        i.cores().len(),
        kinds.join(","),
        i.nodes().len(),
        i.segments()
    );
    let mut free = 0u64;
    let mut largest = 0;
    i.available(&mut |m| {
        free += m.extent.bytes();
        largest = largest.max(m.extent.bytes());
    });
    let _ = writeln!(
        out,
        "available-memory={free:#x} largest-extent={largest:#x}"
    );
    let list = match i.pci() {
        Completeness::Complete => "complete",
        Completeness::Unknown => "unknown",
    };
    let endpoints: Vec<_> = i.endpoints().map(|d| d.address).collect();
    let _ = writeln!(
        out,
        "device-list={list} endpoints={} bridges={}",
        endpoints.len(),
        i.devices().len() - endpoints.len()
    );
    let mut unknown_boundaries = vec![];
    let mut unobserved = vec![];
    for kind in DomainKind::ALL {
        let mut count = [0; 4];
        for m in i.memberships().iter().filter(|m| m.kind == kind) {
            count[match (m.domain, m.basis) {
                (Domain::Unisolated, _) => 3,
                (_, Basis::Inferred) => 0,
                (_, Basis::Reported) => 1,
                (_, Basis::Observed) => 2,
            }] += 1;
        }
        let devices = DomainKind::ISOLATION.contains(&kind);
        let expected = if devices {
            endpoints.len()
        } else {
            endpoints.len() + i.cores().len() + i.nodes().len()
        };
        let on_endpoints = |r| match r {
            Resource::Device(a) => endpoints.binary_search(&a).is_ok(),
            _ => !devices,
        };
        let known = i
            .memberships()
            .iter()
            .filter(|m| m.kind == kind && on_endpoints(m.resource))
            .count();
        let _ = writeln!(
            out,
            "dependency {kind} inferred={} reported={} observed={} unisolated={} unknown={}",
            count[0],
            count[1],
            count[2],
            count[3],
            expected - known
        );
        if expected > known {
            unknown_boundaries.push(format!("{kind}={}", expected - known));
        }
        if devices && count[0] + count[1] > 0 {
            unobserved.push(format!("{kind}={}", count[0] + count[1]));
        }
    }
    let mut caches: BTreeMap<(u8, CacheKind), BTreeSet<u64>> = BTreeMap::new();
    for u in i.caches() {
        caches.entry((u.level, u.kind)).or_default().insert(u.name);
    }
    for ((level, kind), names) in caches {
        let _ = writeln!(
            out,
            "cache level={level} kind={} count={}",
            kind.name(),
            names.len()
        );
    }
    for d in i.devices().iter().filter(|d| d.virtuals > 0) {
        let _ = writeln!(
            out,
            "device {} has {} virtual functions, which need the same owner",
            d.address, d.virtuals
        );
    }
    for f in i.features() {
        let _ = writeln!(out, "feature {} {}", f.name, f.state);
    }
    let remapping = remapping(&mut out, i);
    let machine = Machine::new(i);
    let mut done: BTreeSet<PciAddress> = BTreeSet::new();
    for &d in &endpoints {
        if done.contains(&d) {
            continue;
        }
        let class = i.device(d).map_or(0, |d| d.class);
        match companions(&machine, d) {
            Ok(group) if group.len() == 1 => {
                let _ = writeln!(out, "device {d} class {class:06x} can have its own owner");
            }
            Ok(group) => {
                let names: Vec<_> = group.iter().map(PciAddress::to_string).collect();
                let _ = writeln!(
                    out,
                    "devices {} must have one owner together",
                    names.join(",")
                );
                done.extend(group);
            }
            Err(why) => {
                let _ = writeln!(
                    out,
                    "device {d} class {class:06x} cannot be assigned: {why}"
                );
            }
        }
    }
    let mut blocked = 0;
    if i.pci() == Completeness::Unknown {
        blocked += 1;
        out.push_str("every plan is blocked: the list of devices may be incomplete\n");
    }
    for d in uncontained(i) {
        blocked += 1;
        let _ = writeln!(
            out,
            "every plan is blocked: {d} could reach memory or interrupts of others"
        );
    }
    let runtime = profile.map(|p| compatibility(&mut out, i, p));
    summary(
        &mut out,
        i,
        blocked,
        runtime,
        &unknown_boundaries,
        &unobserved,
        remapping,
    );
    out.push_str(
        "This report repeats what the inventory says. It qualifies nothing. \
         An advertised reset is not an observed one.\n",
    );
    out
}

/// What the runtime part found, for the summary.
struct Runtime {
    name: String,
    /// Platform features that the runtime needs and that are absent.
    absent: Vec<String>,
    /// Limits that the machine exceeds, and whether the profile states any.
    over: Vec<String>,
    limited: bool,
    unknown: Vec<String>,
    claims: usize,
    support: [usize; 4],
    /// The platform that the profile is about, if it is another.
    other_platform: Option<String>,
    /// Observations by method, and how many were made on hardware.
    methods: BTreeMap<&'static str, usize>,
    on_hardware: usize,
}

/// What the inventory says about interrupt remapping, source by source. Only
/// for inventories made from captures that record the sources.
#[derive(Default)]
struct Remapping {
    shown: bool,
    combined_unknown: bool,
}

fn remapping(out: &mut String, i: &Inventory) -> Remapping {
    let facets = [
        ("advertised", "interrupt-remapping-advertised"),
        ("detected", "interrupt-remapping-detected"),
        ("active", "interrupt-remapping-active"),
        ("coverage", "interrupt-remapping-coverage"),
        ("sources-agree", "interrupt-remapping-sources-agree"),
    ];
    let state = |name: &str| match i.feature(name) {
        Known::Yes => "yes",
        Known::No => "no",
        Known::Unknown => "unknown",
    };
    let shown = facets.iter().any(|(_, f)| i.feature(f) != Known::Unknown);
    if !shown {
        return Remapping::default();
    }
    let parts: Vec<String> = facets
        .iter()
        .map(|(word, f)| format!("{word}={}", state(f)))
        .collect();
    let _ = writeln!(out, "interrupt-remapping {} qualified=no", parts.join(" "));
    if i.feature("remapping-units-visible") == Known::No {
        out.push_str(
            "note: firmware describes a remapping unit that the operating system does not show, so what that unit can do is unknown\n",
        );
    }
    if i.feature("remapping-unit-ignored-for-graphics") == Known::Yes {
        out.push_str(
            "note: the kernel said that it ignores the remapping unit of integrated graphics. That is a rule of the kernel, not a finding about the hardware\n",
        );
    }
    if i.feature("interrupt-remapping-sources-agree") == Known::No {
        out.push_str(
            "note: firmware and the operating system contradict each other, so interrupt-remapping is unknown\n",
        );
    }
    if i.feature("interrupt-remapping-active") == Known::Yes {
        out.push_str(
            "note: remapping that the operating system switched on is not hardware qualification\n",
        );
    }
    Remapping {
        shown,
        combined_unknown: i.feature("interrupt-remapping") == Known::Unknown,
    }
}

/// Six kinds of answer, kept apart. Whether OpenPAR can describe and divide the
/// machine does not depend on any runtime, and what a runtime lacks never makes
/// the machine unsupported by OpenPAR.
fn summary(
    out: &mut String,
    i: &Inventory,
    blocked: usize,
    runtime: Option<Runtime>,
    unknown_boundaries: &[String],
    unobserved: &[String],
    remapping: Remapping,
) {
    let model = match blocked {
        0 => "compatible: the inventory is consistent and does not block every plan".into(),
        1 => "blocked for every plan, 1 reason above".into(),
        n => format!("blocked for every plan, {n} reasons above"),
    };
    let _ = writeln!(out, "summary openpar-model: {model}");
    let checked = |name: &str| {
        let feature = format!("checked-{name}");
        match i.feature(&feature) {
            Known::Yes => format!("{name}=agrees"),
            _ => format!("{name}=not-compared"),
        }
    };
    let list = match i.pci() {
        Completeness::Complete => "complete",
        Completeness::Unknown => "maybe-incomplete",
    };
    let _ = writeln!(
        out,
        "summary firmware-inventory: device-list={list} firmware-comparison {} {} {}",
        checked("processors"),
        checked("segments"),
        checked("memory")
    );
    match &runtime {
        None => out.push_str("summary runtime: no profile given\n"),
        Some(r) => runtime_summary(out, r),
    }
    let mut unknown: Vec<String> = vec![];
    if i.smt() == openpar_core::Smt::Unknown {
        unknown.push("smt".into());
    }
    let kinds = i
        .cores()
        .iter()
        .filter(|c| c.kind == openpar_core::CoreKind::Unknown);
    match kinds.count() {
        0 => {}
        n => unknown.push(format!("core-kind={n}")),
    }
    if i.pci() == Completeness::Unknown {
        unknown.push("device-list".into());
    }
    unknown.extend(unknown_boundaries.iter().map(|b| format!("boundary {b}")));
    if remapping.combined_unknown && remapping.shown {
        unknown.push("interrupt-remapping (sources above)".into());
    }
    if let Some(r) = &runtime {
        unknown.extend(
            r.unknown
                .iter()
                .filter(|u| !(remapping.shown && *u == "feature interrupt-remapping"))
                .cloned(),
        );
    }
    let _ = writeln!(out, "summary unknown: {}", or_none(&unknown));
    let mut unverified =
        vec!["every row: the inventory is a file and nothing authenticates it".to_string()];
    if let Some(r) = &runtime {
        if r.claims > 0 {
            unverified.push(format!("runtime claims={}", r.claims));
        }
    }
    let _ = writeln!(out, "summary unverified: {}", unverified.join("; "));
    let mut physical: Vec<String> = unobserved
        .iter()
        .map(|b| format!("{b} device boundaries not observed"))
        .collect();
    if remapping.shown {
        physical.push("interrupt remapping".into());
    }
    physical.push("any runtime on this machine".into());
    physical.push("any separation claim".into());
    let _ = writeln!(
        out,
        "summary needs-physical-qualification: {}",
        physical.join("; ")
    );
}

/// Six answers about a runtime, each on its own: whether it can describe the
/// machine, whether the machine is within its limits, what it claims, whether
/// the profile is about this machine at all, what the evidence rests on, and
/// whether all that qualifies the machine. A profile about another platform
/// never qualifies this one, and its limits can still be compared.
fn runtime_summary(out: &mut String, r: &Runtime) {
    let name = &r.name;
    let representation = match (r.absent.is_empty(), r.unknown.is_empty()) {
        (false, _) => format!("no, {}", r.absent.join(", ")),
        (true, false) => format!("unknown, {}", r.unknown.join(", ")),
        (true, true) => "yes, every platform feature that it needs is present".into(),
    };
    let _ = writeln!(
        out,
        "summary runtime {name} representation: {representation}"
    );
    let limits = match (r.limited, r.over.is_empty()) {
        (false, _) => "no limit stated".into(),
        (true, true) => "within the limits that the profile states".into(),
        (true, false) => format!("outside, {}", r.over.join(", ")),
    };
    let _ = writeln!(out, "summary runtime {name} limits: {limits}");
    let [supported, conditional, unsupported, unknown] = r.support;
    let _ = writeln!(
        out,
        "summary runtime {name} capabilities: claimed={supported} claimed-with-conditions={conditional} not-supported={unsupported} unknown={unknown}"
    );
    let applies = match &r.other_platform {
        Some(p) => format!("no, the profile is about platform {p}"),
        None => "the platform labels match, which only the operator states".into(),
    };
    let _ = writeln!(
        out,
        "summary runtime {name} applies-to-this-machine: {applies}"
    );
    let methods: Vec<String> = r.methods.iter().map(|(m, n)| format!("{m}={n}")).collect();
    let _ = writeln!(
        out,
        "summary runtime {name} evidence: insufficient, observations {}, of them on this machine's hardware {}; the inventory is not authenticated",
        or_none(&methods),
        if r.other_platform.is_some() { 0 } else { r.on_hardware }
    );
    let _ = writeln!(
        out,
        "summary runtime {name} qualifies-this-machine: no. This is about the runtime, not about OpenPAR"
    );
}

fn or_none(list: &[String]) -> String {
    match list.is_empty() {
        true => "none".into(),
        false => list.join(", "),
    }
}

fn compatibility(out: &mut String, i: &Inventory, p: &ProfileFile) -> Runtime {
    let [runtime, revision, configuration, platform] = &p.scope;
    let mut found = Runtime {
        name: format!("{runtime}@{revision}/{configuration}"),
        absent: vec![],
        over: vec![],
        limited: p.processors.is_some() || p.segments.is_some(),
        unknown: vec![],
        claims: 0,
        support: [0; 4],
        other_platform: None,
        methods: BTreeMap::new(),
        on_hardware: 0,
    };
    let _ = writeln!(out, "runtime {runtime}@{revision}/{configuration}");
    if platform != i.platform() {
        found.other_platform = Some(platform.clone());
        let _ = writeln!(
            out,
            "note: the profile is about platform {platform}, so its claims do not apply here"
        );
    }
    for (_, o) in &p.observed {
        *found.methods.entry(o.evidence.name()).or_insert(0) += 1;
        if o.evidence == openpar_core::capability::Evidence::HardwareObserved {
            found.on_hardware += 1;
        }
    }
    let mut runtime_outside = vec![];
    for (name, limit, count) in [
        ("processors", p.processors, i.cpus().len()),
        ("segments", p.segments, i.segments()),
    ] {
        let verdict = match limit {
            None => "no known limit".into(),
            Some(n) if n < count as u64 => {
                runtime_outside.push(format!("{name} {count} above {n}"));
                format!("too many, at most {n}")
            }
            Some(n) => format!("within {n}"),
        };
        let _ = writeln!(out, "{name} {count}: {verdict}");
    }
    found.over.extend(runtime_outside);
    for feature in &p.needs {
        let verdict = match i.feature(feature) {
            Known::Yes => "present",
            Known::No => {
                found.absent.push(format!("{feature} absent"));
                "ABSENT"
            }
            Known::Unknown => {
                found.unknown.push(format!("feature {feature}"));
                "UNKNOWN, must be established"
            }
        };
        let _ = writeln!(out, "needs {feature}: {verdict}");
    }
    for (capability, support) in &p.support {
        let text = match support {
            SupportFile::Supported => {
                found.claims += 1;
                found.support[0] += 1;
                "claimed".into()
            }
            SupportFile::Conditional(list) => {
                found.claims += 1;
                found.support[1] += 1;
                format!("claimed if {}", list.join(", "))
            }
            SupportFile::Unsupported => {
                found.support[2] += 1;
                "not supported".into()
            }
            SupportFile::Unknown => {
                found.support[3] += 1;
                "unknown".to_string()
            }
        };
        let _ = writeln!(out, "capability {capability}: {text}");
    }
    found
}

/// What an inventory of format 3 says about where its facts come from, and
/// what each capability's evidence would need before hardware execution.
pub fn layers(layers: &Layers) -> String {
    let mut out = String::new();
    let processors = match layers.processors() {
        Completeness::Complete => "complete",
        Completeness::Unknown => "incomplete",
    };
    let _ = writeln!(
        out,
        "layers processors={processors} offline={} problems={}",
        layers.offline().len(),
        layers.problems().len()
    );
    let facts = layers.facts();
    let count = |kind: &str| facts.iter().filter(|f| f.source.kind() == kind).count();
    let _ = writeln!(
        out,
        "layers facts observed={} declared={} derived={}",
        count("observed"),
        count("declared"),
        count("derived")
    );
    for e in Evidence::ALL {
        let of = |kind: &str| {
            let about = |f: &&Fact| f.source.evidence() == Some(e) && f.source.kind() == kind;
            facts.iter().filter(about).count()
        };
        let _ = writeln!(
            out,
            "layers {} observed={} declared={}",
            e.name(),
            of("observed"),
            of("declared")
        );
    }
    let known = layers.discovery().len();
    let _ = writeln!(
        out,
        "layers discovery-settings known={known} of {}",
        Setting::ALL.len()
    );
    for n in NEEDS {
        let s = standing(layers, n);
        let note = match s {
            Standing::OtherSystem => {
                ", observed in the discovery environment only, not in the runtime of a plan"
            }
            Standing::Unavailable => ", needs an authenticated record, which nothing can make",
            Standing::DeclaredOnly => ", a declaration is not an observation",
            // docs/concepts/evidence.md: one category's "no" is not another's. Firmware that
            // describes no remapping says nothing about what the hardware
            // could do, or does when set up otherwise.
            Standing::Contradicts => ", in this category only; nothing is concluded for another",
            _ => "",
        };
        let _ = writeln!(
            out,
            "need {} {}: {}{note}",
            n.capability,
            n.evidence.name(),
            s.name()
        );
    }
    // Every negative fact, with what it rests on and no more.
    for f in facts.iter().filter(|f| f.state == Known::No) {
        let basis = match f.source {
            Source::Observed(e) => format!("observed {} only", e.name()),
            Source::Derived => "derived from observations of this inventory only".into(),
            Source::Declared { about, .. } => format!("declared about {} only", about.name()),
        };
        let _ = writeln!(
            out,
            "negative {}: {basis}; it says nothing of another category of evidence or of the hardware itself",
            f.name
        );
    }
    let mut capabilities: Vec<_> = NEEDS.iter().map(|n| n.capability).collect();
    capabilities.dedup();
    for c in capabilities {
        let verdict = if qualified(layers, c) { "yes" } else { "no" };
        let _ = writeln!(out, "qualified-for-hardware {c}: {verdict}");
        if in_conflict(layers, c) {
            let _ = writeln!(
                out,
                "conflict {c}: categories disagree, reported and not resolved"
            );
        }
    }
    out
}
