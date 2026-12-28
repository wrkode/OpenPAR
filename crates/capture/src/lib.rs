// SPDX-License-Identifier: Apache-2.0
//! Turns captured facts into a portable inventory.
//!
//! Two steps are kept apart. [`linux::extract`] knows how Linux names things
//! and writes *facts*. [`import`] knows nothing about Linux. It draws the few
//! conclusions listed below and marks each with how it is known.
//!
//! | Fact | Becomes | Basis |
//! |---|---|---|
//! | `dma-group=N` | DMA domain with all devices of that group | reported |
//! | `remap=yes` with no shared line | own interrupt domain | reported |
//! | `remap=yes` with `line=N` | interrupt domain with all users of the line | reported |
//! | `remap=no` | no interrupt boundary | reported |
//! | `remap=...` | whether the device's interrupt messages can be filtered | |
//! | `reset=function` | own reset domain | inferred |
//! | `reset=bus` | reset domain with everything below the same bridge | inferred |
//! | `reset=none` | no reset boundary | reported |
//! | `domain ...` | as stated, and it replaces a conclusion | as stated |
//!
//! A DMA group never says anything about resets. Power and failure domains are
//! never concluded. Nothing is concluded from interrupt lines while the line of
//! any device is unknown, since it could be the same one. Whatever is missing
//! stays unknown. If the path from a device
//! to the root is not known, its reset domain is not either, since a bridge that
//! was missed could reset it together with others.
#![forbid(unsafe_code)]

pub mod linux;
mod tables;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Reasons for refusal. Each starts with a stable code.
pub type Reasons = Vec<String>;

const MAX_ROWS: usize = 200_000;
pub(crate) const MAX_REASONS: usize = 1_001;

struct Row<'a> {
    line: usize,
    kind: &'a str,
    fields: BTreeMap<&'a str, &'a str>,
}

/// The fields that each row must have, and those it may have.
const ROWS: &[(&str, &[&str], &[&str])] = &[
    ("granule", &["bytes"], &[]),
    ("smt", &["state"], &[]),
    ("node", &["id"], &[]),
    (
        "cpu",
        &["id", "package", "die", "core", "node", "kind"],
        &["number"],
    ),
    ("offline", &["cpu"], &[]),
    ("memory", &["start", "end", "node"], &[]),
    ("reserved", &["start", "end", "reason"], &[]),
    ("pci", &["list"], &[]),
    (
        "bridge",
        &["at", "secondary", "subordinate", "class", "parent"],
        &[],
    ),
    (
        "device",
        &["at", "class", "parent"],
        &[
            "dma-group",
            "remap",
            "line",
            "reset",
            "firmware-dma",
            "virtual-of",
            "virtual-functions",
        ],
    ),
    ("domain", &["kind", "name", "member", "basis"], &[]),
    (
        "feature",
        &["name", "state"],
        &["source", "about", "by", "on", "via"],
    ),
    ("discovery", &["setting", "value"], &[]),
    ("problem", &["class"], &[]),
    ("completeness", &["aspect", "state"], &[]),
    (
        "cache",
        &["level", "kind", "bytes", "name", "package", "die", "core"],
        &[],
    ),
    ("check", &["name", "result"], &[]),
    ("length", &["bytes"], &[]),
];

/// Reads `openpar-capture 1`. Rows and fields that start with `x-` are for
/// notes and later extensions. They are skipped. Every other unknown name is
/// an error, so that a fact is never lost without a word.
fn parse(text: &str) -> Result<Vec<Row<'_>>, Reasons> {
    let mut rows = vec![];
    let mut wrong = vec![];
    let mut header = false;
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let words: Vec<&str> = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let Some((&kind, rest)) = words.split_first() else {
            continue;
        };
        if !header {
            // Version 2 adds the discovery environment, completeness per
            // aspect, and the rows of the UEFI path. Version 1 reads as before.
            if words != ["openpar-capture", "1"] && words != ["openpar-capture", "2"] {
                return Err(vec![
                    "E_SCHEMA_VERSION expected first row \"openpar-capture 2\" or \"openpar-capture 1\"".into(),
                ]);
            }
            header = true;
            continue;
        }
        if kind.starts_with("x-") {
            continue;
        }
        if rows.len() >= MAX_ROWS || wrong.len() >= MAX_REASONS {
            wrong.push(format!("E_LIMIT capture line {line}"));
            break;
        }
        let Some((_, must, may)) = ROWS.iter().find(|(k, ..)| *k == kind) else {
            wrong.push(format!("E_PARSE capture line {line}: unknown row {kind:?}"));
            continue;
        };
        let mut fields = BTreeMap::new();
        let mut fine = true;
        for word in rest {
            match word.split_once('=') {
                Some((name, _)) if name.starts_with("x-") => {}
                Some((name, value))
                    if (must.contains(&name) || may.contains(&name))
                        && !value.is_empty()
                        && !fields.contains_key(name) =>
                {
                    fields.insert(name, value);
                }
                _ => {
                    fine = false;
                    wrong.push(format!("E_PARSE capture line {line}: field {word:?}"));
                }
            }
        }
        for name in must.iter().filter(|n| !fields.contains_key(*n)) {
            fine = false;
            wrong.push(format!("E_PARSE capture line {line}: missing {name}"));
        }
        if fine {
            rows.push(Row { line, kind, fields });
        }
    }
    if !header {
        wrong.push("E_SCHEMA_VERSION empty capture".into());
    }
    if wrong.is_empty() {
        Ok(rows)
    } else {
        Err(wrong)
    }
}

fn number(s: &str) -> Option<u64> {
    if s.contains('+') {
        return None;
    }
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Machine-wide core identifier from numbers that repeat in every package and
/// die. The parts keep their own bits, so two cores can never collide.
fn core_id(package: u64, die: u64, core: u64) -> Option<u32> {
    let fits = package < 1 << 8 && die < 1 << 6 && core < 1 << 18;
    let id = package << 24 | die << 18 | core;
    fits.then(|| u32::try_from(id).ok()).flatten()
}

/// Whether `facts` hold exactly `stated` bytes of facts, followed by nothing
/// but the harness's artifact setting and notes.
fn whole(facts: &str, stated: Option<u64>) -> bool {
    let Some(n) = stated.and_then(|n| usize::try_from(n).ok()) else {
        return false;
    };
    let (Some(head), Some(rest)) = (facts.get(..n), facts.get(n..)) else {
        return false;
    };
    head.ends_with('\n')
        && rest.lines().all(|l| {
            l.starts_with("x-")
                || l.starts_with("discovery setting=artifact value=") && l.split(' ').count() == 3
        })
}

/// The canonical names of format 4: the smallest processor identifier in each
/// core, die and package, keyed by the numbers that discovery reported.
#[derive(Default)]
struct Names {
    core: BTreeMap<(u64, u64, u64), u64>,
    die: BTreeMap<(u64, u64), u64>,
    package: BTreeMap<u64, u64>,
}

impl Names {
    fn of<'a>(cpus: impl Iterator<Item = &'a Row<'a>>) -> Self {
        let mut names = Self::default();
        for r in cpus {
            let f = |name| number(r.fields[name]);
            let (Some(id), Some(p), Some(d), Some(c)) =
                (f("id"), f("package"), f("die"), f("core"))
            else {
                continue;
            };
            let least = |name: &mut u64| *name = (*name).min(id);
            least(names.core.entry((p, d, c)).or_insert(id));
            least(names.die.entry((p, d)).or_insert(id));
            least(names.package.entry(p).or_insert(id));
        }
        names
    }
}

struct Endpoint<'a> {
    at: &'a str,
    parent: &'a str,
    fields: &'a BTreeMap<&'a str, &'a str>,
}

/// Where each feature that discovery writes comes from (docs/concepts/evidence.md). A feature
/// that is not listed has to state its source in its row.
pub const SOURCES: &[(&str, &str)] = &[
    ("vmx", "observed hardware-advertisement"),
    ("ept", "observed hardware-advertisement"),
    ("vt-d", "observed firmware-description"),
    (
        "interrupt-remapping-advertised",
        "observed firmware-description",
    ),
    (
        "interrupt-remapping-detected",
        "observed hardware-advertisement",
    ),
    ("interrupt-remapping-active", "observed runtime-observation"),
    (
        "interrupt-remapping-coverage",
        "observed runtime-observation",
    ),
    ("remapping-units-visible", "observed discovery-environment"),
    (
        "remapping-unit-ignored-for-graphics",
        "observed discovery-environment",
    ),
    ("interrupt-remapping-sources-agree", "derived"),
    ("interrupt-remapping", "derived"),
];

/// Converts facts into an inventory of format 4 for the platform `label`. Of
/// the machine's identity nothing is kept but its shape: the label replaces
/// every name, and notes, operating-system numbers and group numbers are
/// dropped. Each feature keeps its source, and the discovery environment
/// its recorded settings.
pub fn import(facts: &str, label: &str) -> Result<String, Reasons> {
    import_as(facts, label, 4)
}

/// Converts facts into an inventory of format 3, whose identities are of
/// construction 3: for replaying records that name one.
pub fn import_construction3(facts: &str, label: &str) -> Result<String, Reasons> {
    import_as(facts, label, 3)
}

/// Converts facts into an inventory of format 2, as before format 3: for
/// replaying records that name an identity of construction 2.
pub fn import_legacy(facts: &str, label: &str) -> Result<String, Reasons> {
    import_as(facts, label, 2)
}

/// Format 2, 3 or 4. Each later format keeps every row of the one before and
/// its meaning, except that format 4 names cores and sockets canonically.
fn import_as(facts: &str, label: &str, version: u32) -> Result<String, Reasons> {
    let layered = version >= 3;
    let canonical = version >= 4;
    // It becomes a row of its own, so it must not be able to hold another one.
    let fits = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if label.is_empty() || label.len() > 80 || !label.bytes().all(fits) {
        return Err(vec![format!("E_PARSE platform label {label:?}")]);
    }
    let rows = parse(facts)?;
    let mut wrong: Reasons = vec![];
    let mut out = format!("openpar-inventory {version}\nplatform {label}\n");
    let of = |kind: &'static str| rows.iter().filter(move |r| r.kind == kind);
    let bad = |r: &Row, what: &str| format!("E_PARSE capture line {}: bad {what}", r.line);

    for (kind, field, required) in [
        ("granule", "bytes", true),
        ("smt", "state", true),
        ("pci", "list", false),
    ] {
        let mut found = of(kind);
        match (found.next(), found.next()) {
            (Some(r), None) => {
                let _ = writeln!(out, "{kind} {}", r.fields[field]);
            }
            (Some(_), Some(r)) => wrong.push(format!(
                "E_CAPTURE_CONTRADICTORY capture line {}: second {kind} row",
                r.line
            )),
            (None, _) if required => wrong.push(format!("E_CAPTURE_INCOMPLETE no {kind} row")),
            (None, _) => {
                let _ = writeln!(out, "{kind} unknown");
            }
        }
    }
    let granule = of("granule")
        .next()
        .and_then(|r| number(r.fields["bytes"]))
        .filter(|g| g.is_power_of_two())
        .unwrap_or(1);
    // Nothing is known about the place of a processor that is switched off.
    // Format 2 cannot say so. Format 3 records it, and the list of
    // processors as incomplete, which rules out every placement.
    for r in of("offline") {
        if layered {
            match number(r.fields["cpu"]) {
                Some(n) => {
                    let _ = writeln!(out, "offline {n}");
                }
                None => wrong.push(bad(r, "cpu")),
            }
        } else {
            wrong.push(format!(
                "E_CAPTURE_INCOMPLETE processor {} is offline, so its core is unknown",
                r.fields["cpu"]
            ));
        }
    }
    // Placement rests on these being observed in full. Format 3 records how
    // they were described, and placement is refused on it; format 2 cannot,
    // so it refuses the facts, as it refuses an offline processor.
    if !layered {
        let placement = [
            "processor-enumeration",
            "core-topology",
            "smt-topology",
            "memory",
        ];
        for r in of("completeness") {
            let (aspect, state) = (r.fields["aspect"], r.fields["state"]);
            if placement.contains(&aspect) && state != "observed" {
                wrong.push(format!(
                    "E_CAPTURE_INCOMPLETE {aspect} is {state}, not observed, which format 2 cannot record"
                ));
            }
        }
        // Facts that state completeness at all and leave one of these out
        // leave it unknown, which format 2 cannot record either.
        // Facts that state none predate completeness, and the format 2 they
        // give is read under legacy semantics (docs/specifications/resource-model.md).
        let stated = |aspect: &str| of("completeness").any(|r| r.fields["aspect"] == aspect);
        if of("completeness").next().is_some() {
            for aspect in placement.into_iter().filter(|a| !stated(a)) {
                wrong.push(format!(
                    "E_CAPTURE_INCOMPLETE {aspect} is not stated, so unknown, which format 2 cannot record"
                ));
            }
        }
    }
    if layered {
        // Complete only if nothing is switched off and discovery did not say
        // that it enumerated processors in part, or not at all.
        let partial = of("completeness").any(|r| {
            r.fields["aspect"] == "processor-enumeration"
                && !["observed", "declared"].contains(&r.fields["state"])
        });
        let all = if of("offline").next().is_some() || partial {
            "unknown"
        } else {
            "complete"
        };
        let _ = writeln!(out, "processors {all}");
    }
    for r in of("node") {
        let _ = writeln!(out, "node {}", r.fields["id"]);
    }

    // Format 4 names each core, die and package by the smallest processor
    // identifier in it: the same names in every environment that reports
    // the same membership, however it numbers the parts.
    let names = Names::of(of("cpu"));
    for r in of("cpu") {
        let f = |name| number(r.fields[name]);
        let place = (f("package"), f("die"), f("core"));
        let core = match place {
            (Some(p), Some(d), Some(c)) if canonical => names.core.get(&(p, d, c)).copied(),
            (Some(p), Some(d), Some(c)) => core_id(p, d, c).map(u64::from),
            _ => None,
        };
        let id = number(r.fields["id"]);
        let (Some(core), Some(id), (Some(p), Some(d), Some(c))) = (core, id, place) else {
            wrong.push(bad(r, "id, package, die or core"));
            continue;
        };
        let socket = if canonical { names.package[&p] } else { p };
        let (node, kind) = (r.fields["node"], r.fields["kind"]);
        let _ = writeln!(
            out,
            "cpu {id} core {core} socket {socket} node {node} kind {kind}"
        );
        if canonical {
            let die = names.die[&(p, d)];
            let n = r.fields.get("number").copied().map(number);
            let n = match n {
                None => "unknown".to_string(),
                Some(Some(n)) => n.to_string(),
                Some(None) => {
                    wrong.push(bad(r, "number"));
                    continue;
                }
            };
            let _ = writeln!(out, "cpu-die {id} {die}");
            let _ = writeln!(
                out,
                "numbering {id} number {n} package {p} die {d} core {c}"
            );
        }
    }

    // Usable memory shrinks and reservations grow to whole granules, so that
    // rounding never gives away a reserved byte.
    for r in rows
        .iter()
        .filter(|r| ["memory", "reserved"].contains(&r.kind))
    {
        let (Some(start), Some(end)) = (number(r.fields["start"]), number(r.fields["end"])) else {
            wrong.push(bad(r, "range"));
            continue;
        };
        if start >= end {
            wrong.push(bad(r, "range"));
            continue;
        }
        let down = |n: u64| n & !(granule - 1);
        let up = |n: u64| n.checked_add(granule - 1).map(down);
        let usable = r.kind == "memory";
        let range = if usable {
            up(start).map(|s| (s, down(end)))
        } else {
            up(end).map(|e| (down(start), e))
        };
        match range {
            None => wrong.push(bad(r, "range, too close to the end of memory")),
            // Usable memory smaller than a granule is of no use.
            Some((s, e)) if s >= e => {}
            Some((s, e)) if usable => {
                let _ = writeln!(out, "memory {s:#x} {e:#x} node {}", r.fields["node"]);
            }
            Some((s, e)) => {
                let _ = writeln!(out, "reserved {s:#x} {e:#x} {}", r.fields["reason"]);
            }
        }
    }

    let mut parents = BTreeMap::new();
    for r in of("bridge") {
        let f = &r.fields;
        parents.insert(f["at"], f["parent"]);
        let _ = writeln!(
            out,
            "bridge {} secondary {} subordinate {} class {} parent {} firmware-dma no remapped unknown",
            f["at"], f["secondary"], f["subordinate"], f["class"], f["parent"]
        );
    }
    let mut endpoints = vec![];
    for r in of("device") {
        let f = &r.fields;
        let firmware = f.get("firmware-dma").copied().unwrap_or("unknown");
        let (at, parent) = (f["at"], f["parent"]);
        let remap = f.get("remap").copied().unwrap_or("unknown");
        let _ = writeln!(
            out,
            "device {at} class {} parent {parent} firmware-dma {firmware} remapped {remap}{}",
            f["class"],
            match (f.get("virtual-of"), f.get("virtual-functions")) {
                (Some(of), None) => format!(" virtual-of {of}"),
                (None, Some(&"0") | None) => String::new(),
                (None, Some(n)) => format!(" virtual-functions {n}"),
                (Some(_), Some(_)) => {
                    wrong.push(bad(r, "function, virtual and physical at once"));
                    String::new()
                }
            }
        );
        endpoints.push(Endpoint {
            at,
            parent,
            fields: f,
        });
    }

    let mut stated = BTreeSet::new();
    for r in of("domain") {
        let f = &r.fields;
        // A name stated in the capture must not meet one made here.
        let name = match f["name"] {
            special @ ("unknown" | "unisolated") => special.to_string(),
            name => format!("stated-{name}"),
        };
        stated.insert((f["kind"], f["member"]));
        let _ = writeln!(
            out,
            "domain {} {name} {} {}",
            f["kind"], f["member"], f["basis"]
        );
    }
    let get = |e: &Endpoint, name| e.fields.get(name).copied().unwrap_or("unknown").to_string();
    let lines_known = endpoints.iter().all(|e| get(e, "line") != "unknown");
    let buses = reset_buses(&endpoints, &parents);
    for (i, e) in endpoints.iter().enumerate() {
        let member = format!("device:{}", e.at);
        let get = |name| e.fields.get(name).copied().unwrap_or("unknown");
        let own = format!("own-{}", e.at);
        let mut conclude = |kind: &str, domain: Result<Option<(String, &str)>, String>| {
            if stated.contains(&(kind, member.as_str())) {
                return;
            }
            match domain {
                Ok(Some((name, basis))) => {
                    let _ = writeln!(out, "domain {kind} {name} {member} {basis}");
                }
                Ok(None) => {}
                Err(what) => wrong.push(format!("E_PARSE capture device {}: {what}", e.at)),
            }
        };
        conclude(
            "dma",
            match get("dma-group") {
                "unknown" => Ok(None),
                "none" => Ok(Some(("unisolated".into(), "reported"))),
                n => match number(n) {
                    Some(n) => Ok(Some((format!("group-{n}"), "reported"))),
                    None => Err(format!("bad dma-group {n:?}")),
                },
            },
        );
        conclude(
            "interrupt",
            match (get("remap"), get("line")) {
                ("no", _) => Ok(Some(("unisolated".into(), "reported"))),
                ("unknown", _) | ("yes", "unknown") => Ok(None),
                ("yes", "none") => Ok(Some((own.clone(), "reported"))),
                (r, l) => match number(l).filter(|_| r == "yes") {
                    Some(n) => Ok(lines_known.then(|| (format!("line-{n}"), "reported"))),
                    None => Err(format!("bad remap {r:?} or line {l:?}")),
                },
            },
        );
        conclude(
            "reset",
            match (get("reset"), &buses[i]) {
                ("unknown", _) => Ok(None),
                ("none", _) => Ok(Some(("unisolated".into(), "reported"))),
                ("function" | "bus", Err(())) => Ok(None),
                ("function" | "bus", Ok(Some(bridge))) => {
                    Ok(Some((format!("below-{bridge}"), "inferred")))
                }
                ("function", Ok(None)) => Ok(Some((own, "inferred"))),
                // On a root bus there is no bridge that could reset it.
                ("bus", Ok(None)) => Ok(None),
                (r, _) => Err(format!("bad reset {r:?}")),
            },
        );
    }
    for r in of("cache") {
        let f = |name| number(r.fields[name]);
        let core = match (f("package"), f("die"), f("core")) {
            (Some(p), Some(d), Some(c)) if canonical => names.core.get(&(p, d, c)).copied(),
            (Some(p), Some(d), Some(c)) => core_id(p, d, c).map(u64::from),
            _ => None,
        };
        let Some(core) = core else {
            wrong.push(bad(r, "package, die or core"));
            continue;
        };
        let (level, kind) = (r.fields["level"], r.fields["kind"]);
        let (bytes, name) = (r.fields["bytes"], r.fields["name"]);
        let _ = writeln!(out, "cache {level} {kind} {bytes} {name} core:{core}");
    }
    // What was compared with a second source, and agreed.
    let derived = if layered { " derived" } else { "" };
    for r in of("check") {
        match r.fields["result"] {
            "agrees" => {
                let _ = writeln!(out, "feature checked-{} yes{derived}", r.fields["name"]);
            }
            "missing" => {}
            _ => wrong.push(bad(r, "result")),
        }
    }
    for r in of("feature") {
        let (name, state) = (r.fields["name"], r.fields["state"]);
        if !layered {
            let _ = writeln!(out, "feature {name} {state}");
            continue;
        }
        match source(r) {
            Some(source) => {
                let _ = writeln!(out, "feature {name} {state} {source}");
            }
            None => wrong.push(format!(
                "E_PARSE capture line {}: feature {name} has no known source; state it with source= and about=",
                r.line
            )),
        }
    }
    // Facts that state their length are that long: a file cut short on its
    // way to the medium is not them. After them only the harness may add
    // rows, and only the one setting that is its own (the artifact) and notes.
    let mut lengths = of("length");
    match (lengths.next(), lengths.next()) {
        (Some(r), None) if !whole(facts, number(r.fields["bytes"])) => {
            wrong.push(format!(
                "E_CAPTURE_INCOMPLETE the facts are {} bytes long, and say that they are {}",
                facts.len(),
                r.fields["bytes"]
            ));
        }
        (Some(_), Some(r)) => wrong.push(format!(
            "E_CAPTURE_CONTRADICTORY capture line {}: second length row",
            r.line
        )),
        _ => {}
    }
    // Discovery that ran out of room wrote what fit and said so. Its facts are
    // not a description of the machine, in either format.
    if of("discovery")
        .any(|r| r.fields["setting"] == "completeness" && r.fields["value"] == "truncated")
    {
        wrong.push(
            "E_CAPTURE_INCOMPLETE discovery ran out of room and wrote only part of its facts"
                .into(),
        );
    }
    if layered {
        for r in of("discovery") {
            let (setting, value) = (r.fields["setting"], r.fields["value"]);
            // Unknown is the same as not recorded.
            if value != "unknown" {
                let _ = writeln!(out, "discovery {setting} {value}");
            }
        }
        for r in of("problem") {
            let _ = writeln!(out, "problem {}", r.fields["class"]);
        }
        for r in of("completeness") {
            let (aspect, state) = (r.fields["aspect"], r.fields["state"]);
            let _ = writeln!(out, "completeness {aspect} {state}");
        }
    }
    if wrong.is_empty() {
        Ok(out)
    } else {
        wrong.truncate(MAX_REASONS);
        Err(wrong)
    }
}

/// The source of a feature in the form of an inventory of format 3: as its
/// row states it, or else from [`SOURCES`].
fn source(r: &Row) -> Option<String> {
    let f = &r.fields;
    match (f.get("source").copied(), f.get("about")) {
        (None, None) => {
            let named = SOURCES.iter().find(|(n, _)| *n == f["name"]);
            named.map(|(_, s)| s.to_string())
        }
        (Some("derived"), None) => Some("derived".into()),
        (Some("observed"), Some(about)) => Some(format!("observed {about}")),
        (Some("declared"), Some(about)) => {
            let (by, on, via) = (f.get("by")?, f.get("on")?, f.get("via")?);
            Some(format!("declared {about} by {by} on {on} via {via}"))
        }
        _ => None,
    }
}

/// For each device, the topmost bridge whose secondary bus may be reset on
/// behalf of some device below it. A reset there hits everything underneath,
/// including devices that could reset themselves alone. An error means that the
/// path to the root is not known.
fn reset_buses<'a>(
    endpoints: &[Endpoint<'a>],
    parents: &BTreeMap<&'a str, &'a str>,
) -> Vec<Result<Option<&'a str>, ()>> {
    let above = |e: &Endpoint<'a>| {
        let mut chain = vec![];
        let mut at = e.parent;
        // Contradictory parents are refused later. Here they only must not
        // lead in circles or on for ever: bus numbers rise along a real path,
        // so it has fewer than 256 bridges.
        while let Some(next) = parents.get(at) {
            if chain.len() > 256 || chain.contains(&at) {
                break;
            }
            chain.push(at);
            at = next;
        }
        (chain, at == "root")
    };
    let resets: BTreeSet<&str> = endpoints
        .iter()
        .filter(|e| e.fields.get("reset") == Some(&"bus"))
        .filter_map(|e| above(e).0.first().copied())
        .collect();
    endpoints
        .iter()
        .map(|e| {
            let (chain, complete) = above(e);
            let top = chain.into_iter().rev().find(|b| resets.contains(b));
            complete.then_some(top).ok_or(())
        })
        .collect()
}
