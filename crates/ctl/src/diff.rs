// SPDX-License-Identifier: Apache-2.0
//! `openparctl diff`: what differs between two inventories, component by
//! component.
//!
//! The comparison reports observations, not causes. A new kernel can change
//! the discovery identity and also what was seen of the topology and of the
//! operational state; each change is listed where it was seen, and none is
//! attributed to another. Two inventories are compared only under one
//! construction of identities: an inventory of format 2 and one of format 3
//! are incomparable, because nothing may be read as if it were of another
//! construction.
//!
//! Every item has a stable identifier: the component, then a key that names
//! the row, such as `device:0000:03:00.0` or `fact:vt-d`. The keys never hold
//! a value that can change, so the same item has the same identifier in both
//! inventories.
use crate::reason::quote;
use openpar_core::layers::Component;
use openpar_core::{Completeness, Inventory};
use openpar_digest::Digest;
use openpar_plan::{inventory_digest, layered_identity, Layered};
use std::collections::BTreeMap;
use std::fmt::Write;

/// The result, from which the exit status follows: 0, 2 or 3. Invalid input
/// is an error of the command, with status 1 as for every command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Identical,
    Different,
    Incomparable,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Identical => "identical",
            Self::Different => "different",
            Self::Incomparable => "incomparable",
        }
    }
    pub fn status(self) -> u8 {
        match self {
            Self::Identical => 0,
            Self::Different => 2,
            Self::Incomparable => 3,
        }
    }
}

/// One inventory, read and cut into its components.
pub struct Side {
    construction: u32,
    platform: String,
    /// Of the construction of the inventory.
    identity: Digest,
    layered: Option<Layered>,
    /// Rows of each component, keyed. For format 2 there is one part,
    /// `unclassified`, because its rows do not say where they come from.
    parts: Vec<(&'static str, BTreeMap<String, String>)>,
    pci: Completeness,
    processors: Completeness,
    /// How each aspect was described, by name; missing is unknown.
    coverage: Vec<(&'static str, &'static str)>,
}

/// What names a row, and what it says. Keys hold no value that can change.
fn key(row: &str) -> (String, String) {
    let t: Vec<&str> = row.split(' ').collect();
    let rest = |from: usize| t.get(from..).map(|r| r.join(" ")).unwrap_or_default();
    let field = |i: usize| t.get(i).copied().unwrap_or("");
    match field(0) {
        "granule" | "smt" | "processors" | "pci" => (field(0).into(), rest(1)),
        "node" | "offline" | "problem" => (format!("{}:{}", field(0), field(1)), String::new()),
        "cpu" => (format!("cpu:{}", field(1)), rest(2)),
        "cpu-die" | "numbering" => (format!("{}:{}", field(0), field(1)), rest(2)),
        "memory" => (format!("memory:{}-{}", field(1), field(2)), rest(3)),
        "reserved" => (
            format!("reserved:{}-{}:{}", field(1), field(2), field(3)),
            String::new(),
        ),
        "device" | "bridge"
            if t.len() == 4
                && ["firmware-dma", "remapped", "virtual-functions"].contains(&t[2]) =>
        {
            (format!("device:{}:{}", t[1], t[2]), t[3].into())
        }
        "device" | "bridge" => (format!("device:{}", field(1)), rest(0)),
        "domain" => (
            format!("domain:{}:{}", field(1), field(3)),
            format!("{} {}", field(2), field(4)),
        ),
        "cache" => (
            format!("cache:{}:{}:{}", field(1), field(2), field(5)),
            rest(3),
        ),
        "feature" => (format!("fact:{}", field(1)), rest(2)),
        "discovery" => (format!("setting:{}", field(1)), rest(2)),
        "completeness" => (format!("completeness:{}", field(1)), rest(2)),
        _ => (format!("row:{row}"), String::new()),
    }
}

fn keyed(text: &str, skip: usize) -> BTreeMap<String, String> {
    text.lines().skip(skip).map(key).collect()
}

impl Side {
    pub fn read(inventory: &Inventory) -> Self {
        let platform = inventory.platform().to_string();
        match inventory.layers().zip(layered_identity(inventory)) {
            None => {
                let mut text = String::new();
                let _ = inventory.canonical(&mut text);
                Side {
                    construction: 2,
                    platform,
                    identity: inventory_digest(inventory),
                    layered: None,
                    // The header and the platform are not compared as rows.
                    parts: vec![("unclassified", keyed(&text, 2))],
                    pci: inventory.pci(),
                    processors: Completeness::Complete,
                    coverage: vec![],
                }
            }
            Some((layers, layered)) => {
                let parts = Component::ALL
                    .into_iter()
                    .map(|c| {
                        let mut text = String::new();
                        let _ = inventory.component(c, &mut text);
                        (c.name(), keyed(&text, 1))
                    })
                    .collect();
                Side {
                    construction: layers.construction().number(),
                    platform,
                    identity: layered.inventory,
                    layered: Some(layered),
                    parts,
                    pci: inventory.pci(),
                    processors: layers.processors(),
                    coverage: layers
                        .coverage()
                        .iter()
                        .map(|(a, c)| (a.name(), c.name()))
                        .collect(),
                }
            }
        }
    }
}

enum Item {
    Identity {
        name: &'static str,
        before: Digest,
        after: Digest,
    },
    Change {
        component: &'static str,
        id: String,
        change: &'static str,
        kind: &'static str,
        before: String,
        after: String,
    },
    Incomparable {
        component: &'static str,
        id: String,
        reason: &'static str,
    },
}

/// The aspect whose description says whether a side could have shown an
/// item at all.
fn aspect(id: &str) -> Option<&'static str> {
    Some(match id.split(':').next()? {
        "cpu" | "offline" | "cpu-die" | "numbering" => "processor-enumeration",
        "node" => "numa",
        "cache" => "cache-topology",
        "memory" | "reserved" => "memory",
        "device" => "pci",
        "domain" if id.contains(":device:") => "pci",
        _ => return None,
    })
}

/// The aspect whose description says whether a row that both sides have, with
/// different content, was observed on both: a processor's place rests on the
/// core topology, a node's on NUMA.
fn content_aspect(id: &str) -> Option<&'static str> {
    Some(match id.split(':').next()? {
        "cpu" | "cpu-die" => "core-topology",
        "smt" => "smt-topology",
        "node" => "numa",
        "memory" | "reserved" => "memory",
        _ => return None,
    })
}

fn observed_on(side: &Side, aspect: &str) -> bool {
    match side.coverage.iter().find(|c| c.0 == aspect) {
        Some((_, state)) => ["observed", "declared"].contains(state),
        None => true,
    }
}

/// Why an item that one side lists and the other does not cannot be called
/// added or removed: the side without it would not have shown it.
fn unseen(id: &str, without: &Side) -> Option<&'static str> {
    let device = id.starts_with("device:") || id.starts_with("domain:") && id.contains(":device:");
    let processor = id.starts_with("cpu:")
        || id.starts_with("cpu-die:")
        || id.starts_with("numbering:")
        || id.starts_with("cache:")
        || id.starts_with("domain:") && id.contains(":core:");
    let covered = aspect(id).and_then(|a| without.coverage.iter().find(|c| c.0 == a));
    if let Some((_, state)) = covered {
        if !["observed", "declared"].contains(state) {
            return Some("not-observed-in-this-environment");
        }
    }
    if device && without.pci == Completeness::Unknown {
        Some("device-list-incomplete")
    } else if processor && without.processors == Completeness::Unknown {
        Some("processor-list-incomplete")
    } else if id.starts_with("fact:")
        || id.starts_with("setting:")
        || id.starts_with("completeness:")
    {
        Some("unknown-on-one-side")
    } else if (id.starts_with("domain:") || id.starts_with("cache:")) && still_there(id, without) {
        // A missing domain or cache row means unknown, not absent, while its
        // member is still there.
        Some("unknown-on-one-side")
    } else {
        None
    }
}

/// Whether the member of a domain or the core of a cache row is still in the
/// inventory that lacks the row.
fn still_there(id: &str, side: &Side) -> bool {
    let topology = &side.parts[0].1;
    let member = id
        .split_once(":device:")
        .map(|(_, a)| format!("device:{a}"));
    if let Some(device) = member {
        return topology.contains_key(&device);
    }
    match id.rsplit_once(":core:") {
        Some((_, core)) => topology
            .iter()
            .any(|(k, v)| k.starts_with("cpu:") && v.starts_with(&format!("core {core} "))),
        None => {
            id.contains(":node:") && {
                let node = id.rsplit(':').next().unwrap_or("");
                topology.contains_key(&format!("node:{node}"))
            }
        }
    }
}

pub struct Comparison {
    pub outcome: Outcome,
    items: Vec<Item>,
    construction: String,
    platform: Option<(String, String)>,
}

pub fn compare(a: &Side, b: &Side) -> Comparison {
    let (a_side, b_side) = (a, b);
    if a.construction != b.construction {
        return Comparison {
            outcome: Outcome::Incomparable,
            items: vec![],
            construction: format!("{}/{}", a.construction, b.construction),
            platform: None,
        };
    }
    let mut items = vec![Item::Identity {
        name: "inventory",
        before: a.identity,
        after: b.identity,
    }];
    if let (Some(x), Some(y)) = (&a.layered, &b.layered) {
        for ((c, before), (_, after)) in x.components().into_iter().zip(y.components()) {
            items.push(Item::Identity {
                name: c.name(),
                before,
                after,
            });
        }
    }
    let platform = (a.platform != b.platform).then(|| (a.platform.clone(), b.platform.clone()));
    // A fact whose category changed is in another component on each side.
    let facts = |s: &Side| -> BTreeMap<String, &'static str> {
        let all = s
            .parts
            .iter()
            .flat_map(|(c, rows)| rows.keys().map(move |k| (k, *c)));
        all.filter(|(k, _)| k.starts_with("fact:"))
            .map(|(k, c)| (k.clone(), c))
            .collect()
    };
    let (in_a, in_b) = (facts(a), facts(b));
    let mut incomparable = false;
    for ((component, x), (_, y)) in a.parts.iter().zip(&b.parts) {
        let ids: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
        for id in ids {
            let item = match (x.get(id), y.get(id)) {
                (Some(p), Some(q)) if p == q => continue,
                // A value that one side does not know is no change.
                // `pci unknown` and `processors unknown` say that a list may be
                // incomplete, which is itself a statement; they are compared.
                (Some(p), Some(q))
                    if (p == "unknown" || q == "unknown") && id.starts_with("device:") =>
                {
                    Item::Incomparable {
                        component,
                        id: id.clone(),
                        reason: "unknown-on-one-side",
                    }
                }
                // Under construction 4 a core is named by its smallest
                // processor. A list that may be incomplete may lack it, so a
                // different name there is no observed change of membership.
                (Some(_), Some(_))
                    if a_side.construction >= 4
                        && (id.starts_with("cpu:") || id.starts_with("cpu-die:"))
                        && (a_side.processors == Completeness::Unknown
                            || b_side.processors == Completeness::Unknown) =>
                {
                    Item::Incomparable {
                        component,
                        id: id.clone(),
                        reason: "processor-list-incomplete",
                    }
                }
                // Derived or partial on either side: a different value is not
                // an observed change.
                (Some(_), Some(_))
                    if content_aspect(id)
                        .is_some_and(|a| !observed_on(a_side, a) || !observed_on(b_side, a)) =>
                {
                    Item::Incomparable {
                        component,
                        id: id.clone(),
                        reason: "not-observed-in-this-environment",
                    }
                }
                (Some(p), Some(q)) => {
                    let state = |v: &str| v.split(' ').next().unwrap_or("").to_string();
                    let only_source = id.starts_with("fact:") && state(p) == state(q);
                    Item::Change {
                        component,
                        id: id.clone(),
                        change: "changed",
                        kind: if only_source { "provenance" } else { "content" },
                        before: p.clone(),
                        after: q.clone(),
                    }
                }
                (Some(p), None) if in_b.contains_key(id) => Item::Change {
                    component,
                    id: id.clone(),
                    change: "moved-out",
                    kind: "provenance",
                    before: p.clone(),
                    after: String::new(),
                },
                (None, Some(q)) if in_a.contains_key(id) => Item::Change {
                    component,
                    id: id.clone(),
                    change: "moved-in",
                    kind: "provenance",
                    before: String::new(),
                    after: q.clone(),
                },
                (Some(p), None) => match unseen(id, b) {
                    Some(reason) => Item::Incomparable {
                        component,
                        id: id.clone(),
                        reason,
                    },
                    None => Item::Change {
                        component,
                        id: id.clone(),
                        change: "removed",
                        kind: "content",
                        before: p.clone(),
                        after: String::new(),
                    },
                },
                (None, Some(q)) => match unseen(id, a) {
                    Some(reason) => Item::Incomparable {
                        component,
                        id: id.clone(),
                        reason,
                    },
                    None => Item::Change {
                        component,
                        id: id.clone(),
                        change: "added",
                        kind: "content",
                        before: String::new(),
                        after: q.clone(),
                    },
                },
                (None, None) => continue,
            };
            incomparable |= matches!(item, Item::Incomparable { .. });
            items.push(item);
        }
    }
    let outcome = if a.identity == b.identity {
        Outcome::Identical
    } else if incomparable {
        Outcome::Incomparable
    } else {
        Outcome::Different
    };
    Comparison {
        outcome,
        items,
        construction: a.construction.to_string(),
        platform,
    }
}

impl Comparison {
    /// For people. Values of rows are left out: identifiers say what differs.
    pub fn text(&self) -> String {
        let mut out = format!(
            "comparison {} construction {}\n",
            self.outcome.name(),
            self.construction
        );
        if self.construction.contains('/') {
            out.push_str(
                "Identities of different constructions are never compared or converted.\n",
            );
        }
        for item in &self.items {
            if let Item::Identity {
                name,
                before,
                after,
            } = item
            {
                let state = if before == after { "same" } else { "changed" };
                let _ = writeln!(out, "identity {name} {state}");
            }
        }
        if let Some((before, after)) = &self.platform {
            let _ = writeln!(
                out,
                "change platform label changed from {before} to {after}"
            );
        }
        for item in &self.items {
            match item {
                Item::Change {
                    component,
                    id,
                    change,
                    kind,
                    ..
                } => {
                    let kind = if *kind == "provenance" {
                        " provenance"
                    } else {
                        ""
                    };
                    let _ = writeln!(out, "change {component} {id} {change}{kind}");
                }
                Item::Incomparable {
                    component,
                    id,
                    reason,
                } => {
                    let _ = writeln!(out, "incomparable {component} {id} {reason}");
                }
                Item::Identity { .. } => {}
            }
        }
        let required = if self.outcome == Outcome::Identical {
            "not required"
        } else {
            "required"
        };
        let _ = writeln!(out, "revalidation {required}");
        out.push_str(
            "This compares descriptions. It names what differs, not why, and \
             authenticates nothing.\n",
        );
        out
    }

    /// One object for each line, in the order of the text.
    pub fn json(&self) -> String {
        let mut out = format!(
            "{{\"type\":\"comparison\",\"result\":{},\"construction\":{}}}\n",
            quote(self.outcome.name()),
            quote(&self.construction)
        );
        for item in &self.items {
            if let Item::Identity {
                name,
                before,
                after,
            } = item
            {
                let state = if before == after { "same" } else { "changed" };
                let _ = writeln!(
                    out,
                    "{{\"type\":\"identity\",\"name\":{},\"state\":{},\"before\":{},\"after\":{}}}",
                    quote(name),
                    quote(state),
                    quote(&before.to_string()),
                    quote(&after.to_string())
                );
            }
        }
        if let Some((before, after)) = &self.platform {
            let _ = writeln!(
                out,
                "{{\"type\":\"change\",\"component\":\"platform\",\"id\":\"label\",\"change\":\"changed\",\"kind\":\"content\",\"before\":{},\"after\":{}}}",
                quote(before),
                quote(after)
            );
        }
        for item in &self.items {
            match item {
                Item::Change {
                    component,
                    id,
                    change,
                    kind,
                    before,
                    after,
                } => {
                    let _ = writeln!(
                        out,
                        "{{\"type\":\"change\",\"component\":{},\"id\":{},\"change\":{},\"kind\":{},\"before\":{},\"after\":{}}}",
                        quote(component),
                        quote(id),
                        quote(change),
                        quote(kind),
                        quote(before),
                        quote(after)
                    );
                }
                Item::Incomparable {
                    component,
                    id,
                    reason,
                } => {
                    let _ = writeln!(
                        out,
                        "{{\"type\":\"incomparable\",\"component\":{},\"id\":{},\"reason\":{}}}",
                        quote(component),
                        quote(id),
                        quote(reason)
                    );
                }
                Item::Identity { .. } => {}
            }
        }
        let _ = writeln!(
            out,
            "{{\"type\":\"revalidation\",\"required\":{}}}",
            self.outcome != Outcome::Identical
        );
        out
    }
}
