// SPDX-License-Identifier: Apache-2.0
//! Identities of everything that an admission rests on, each kept apart.
//!
//! An identity names content. It is not authentication, not authorization, not
//! attestation and not evidence that hardware was qualified.
use crate::{join, Bytes, Cores, Intent};
use alloc::{string::String, vec, vec::Vec};
use core::fmt::{self, Display, Write};
use openpar_core::capability::{Profile, Requirement, Stage, Subject};
use openpar_core::layers::{Component, Construction};
use openpar_core::{is_label, Holder, Inventory, MonitorCpu, ValidatedPlan, RULES};
use openpar_digest::{Digest, Sha256};

/// A guest artifact, named by the hash of its bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Image {
    pub holder: Holder,
    /// For example `kernel` or `initrd`.
    pub role: String,
    pub digest: Digest,
}

/// Everything that an operator asks for, resources and guarantees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    pub intent: Intent,
    /// Runtime, revision and configuration.
    pub target: Option<[String; 3]>,
    pub requirements: Vec<Requirement>,
    /// Conditions that the operator states to hold.
    pub assumed: Vec<(Subject, String)>,
    pub images: Vec<Image>,
}

fn sorted<T: Clone + Ord>(items: &[T]) -> Vec<T> {
    let mut items = items.to_vec();
    items.sort();
    items.dedup();
    items
}

impl Document {
    /// One text for each meaning. Order and repetition of requests for
    /// capabilities do not count, nor does cutting an extent into touching
    /// pieces. Everything else does. Fails if a name is not a label.
    pub fn canonical(&self, out: &mut dyn Write) -> fmt::Result {
        let target = self.target.iter().flatten();
        let conditions = self.assumed.iter().map(|(_, c)| c);
        let roles = self.images.iter().map(|i| &i.role);
        if !target.chain(conditions).chain(roles).all(|n| is_label(n)) {
            return Err(fmt::Error);
        }
        writeln!(out, "openpar-intent 2")?;
        if let Some([runtime, revision, configuration]) = &self.target {
            writeln!(
                out,
                "target runtime {runtime} revision {revision} configuration {configuration}"
            )?;
        }
        let monitor = match self.intent.monitor {
            MonitorCpu::Dedicated => "dedicated",
            MonitorCpu::Resident => "resident",
        };
        writeln!(out, "monitor {monitor}")?;
        let mut requests: Vec<_> = self.intent.requests.iter().collect();
        requests.sort_by_key(|r| r.holder);
        for r in requests {
            let holder = r.holder;
            match &r.cores {
                Cores::Count(n) => writeln!(out, "claim {holder} core-count {n}")?,
                // Repetition is an error in a plan, so it must stay visible.
                Cores::Exact(cores) => {
                    let mut cores = cores.clone();
                    cores.sort_unstable();
                    for c in cores {
                        writeln!(out, "claim {holder} cores {c}")?;
                    }
                }
            }
            match &r.memory {
                Bytes::Size(n) => writeln!(out, "claim {holder} memory-size {n:#x}")?,
                Bytes::Exact(extents) => {
                    let mut extents = extents.clone();
                    extents.sort_unstable();
                    for e in join(&extents) {
                        writeln!(out, "claim {holder} memory {:#x} {:#x}", e.start, e.end)?;
                    }
                }
            }
            let mut devices = r.devices.clone();
            devices.sort_unstable();
            for d in devices {
                writeln!(out, "claim {holder} device {d}")?;
            }
            writeln!(out, "claim {holder} locality {}", r.wants.locality)?;
            if let Some(kind) = r.wants.core_kind {
                writeln!(out, "claim {holder} core-kind {kind}")?;
            }
            if r.wants.separate_power {
                writeln!(out, "claim {holder} separate power")?;
            }
            if r.wants.separate_failure {
                writeln!(out, "claim {holder} separate failure")?;
            }
        }
        for r in sorted(&self.requirements) {
            writeln!(out, "require {} {}", r.subject, r.capability)?;
        }
        for (subject, condition) in sorted(&self.assumed) {
            writeln!(out, "assume {subject} {condition}")?;
        }
        for i in sorted(&self.images) {
            writeln!(out, "image {} {} {}", i.holder, i.role, i.digest)?;
        }
        Ok(())
    }

    pub fn digest(&self) -> Option<Digest> {
        let mut out = Sha256::default();
        self.canonical(&mut out).ok()?;
        Some(out.finish())
    }
}

/// For texts that cannot fail, because their names were checked before.
fn hash(write: impl FnOnce(&mut dyn Write) -> fmt::Result) -> Digest {
    let mut out = Sha256::default();
    let _ = write(&mut out);
    out.finish()
}

/// The identity of construction 2: the digest of the canonical text of an
/// inventory of format 2. Kept as it was, for the records that name it.
pub fn inventory_digest(inventory: &Inventory) -> Digest {
    hash(|out| inventory.canonical(out))
}

/// The identities of construction 3 or 4 of an inventory of format 3 or 4:
/// one for each component, and the combined one, which covers the four and
/// the platform label. The combined one is never equal to an identity of
/// another construction, even for the same machine: every text starts with
/// its construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layered {
    pub construction: Construction,
    pub topology: Digest,
    pub firmware: Digest,
    pub operational: Digest,
    pub discovery: Digest,
    pub inventory: Digest,
}

impl Layered {
    pub fn components(&self) -> [(Component, Digest); 4] {
        [
            (Component::Topology, self.topology),
            (Component::Firmware, self.firmware),
            (Component::Operational, self.operational),
            (Component::Discovery, self.discovery),
        ]
    }
}

/// The identities of an inventory's components and of the whole, from its
/// own layers; nothing for an inventory without layers.
pub fn layered_identity(inventory: &Inventory) -> Option<Layered> {
    let layers = inventory.layers()?;
    let of = |c| hash(|out| inventory.component(c, out));
    let (topology, firmware) = (of(Component::Topology), of(Component::Firmware));
    let (operational, discovery) = (of(Component::Operational), of(Component::Discovery));
    let inventory = hash(|out| {
        let construction = layers.construction().number();
        writeln!(out, "openpar-identity {construction} inventory")?;
        writeln!(out, "platform {}", inventory.platform())?;
        writeln!(out, "topology {topology}")?;
        writeln!(out, "firmware {firmware}")?;
        writeln!(out, "operational {operational}")?;
        writeln!(out, "discovery {discovery}")
    });
    Some(Layered {
        construction: layers.construction(),
        topology,
        firmware,
        operational,
        discovery,
        inventory,
    })
}

/// Covers the placement and, through their digests, inventory and intent.
pub fn plan_digest(plan: &ValidatedPlan, inventory: &Digest, intent: &Digest) -> Digest {
    hash(|out| plan.canonical(out, inventory, intent))
}

/// Nothing if the profile has a name that is not a label.
pub fn evidence_digest(profile: &Profile) -> Option<Digest> {
    let mut out = Sha256::default();
    profile.canonical(&mut out).ok()?;
    Some(out.finish())
}

/// The sources of this crate.
const RULES_HERE: &[(&str, &str)] = &[
    ("plan/lib.rs", include_str!("lib.rs")),
    ("plan/identity.rs", include_str!("identity.rs")),
];

/// Digest of the sources that decide: the core, this crate and the hash.
/// `frontend` are those of the program that turns files into what the core
/// judges and that makes evidence, because it decides as well.
pub fn rules_digest(frontend: &[(&str, &str)]) -> Digest {
    let own = RULES.iter().chain(RULES_HERE).chain(openpar_digest::RULES);
    hash(|out| {
        for (name, text) in own.chain(frontend) {
            writeln!(out, "{name} {}", Digest::of(text.as_bytes()))?;
        }
        Ok(())
    })
}

/// Which rules an admission was judged by.
pub fn policy_digest(stage: Stage, rules: &Digest) -> Digest {
    hash(|out| stage.policy(rules, out))
}

/// What a decision was about. Each part keeps its own identity, so it stays
/// visible which one changed. A decision holds only while all of them do.
///
/// `inventory` is the identity of the construction that the inventory's
/// format has: construction 2 for format 2, written as record version 1 as
/// before; construction 3 for format 3 and 4 for format 4, with their four
/// components, written as record version 2 that names its construction. A record is only ever compared under the
/// construction that it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub inventory: Digest,
    /// The components, for construction 3 or 4.
    pub layered: Option<Layered>,
    pub intent: Digest,
    pub plan: Digest,
    pub evidence: Digest,
    pub policy: Digest,
}

impl Identity {
    /// The construction of the inventory identity.
    pub fn construction(&self) -> u32 {
        self.layered.map_or(2, |l| l.construction.number())
    }
    pub fn parts(&self) -> Vec<(&'static str, Digest)> {
        let mut parts = vec![("inventory", self.inventory)];
        for (c, d) in self.layered.iter().flat_map(|l| l.components()) {
            parts.push((c.name(), d));
        }
        parts.extend([
            ("intent", self.intent),
            ("plan", self.plan),
            ("evidence", self.evidence),
            ("policy", self.policy),
        ]);
        parts
    }
    pub fn digest(&self) -> Digest {
        hash(|out| write!(out, "{self}"))
    }
}

impl Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.layered {
            None => writeln!(f, "openpar-admission 1")?,
            Some(l) => {
                writeln!(f, "openpar-admission 2")?;
                writeln!(f, "construction {}", l.construction.number())?;
            }
        }
        for (part, digest) in self.parts() {
            writeln!(f, "{part} {digest}")?;
        }
        Ok(())
    }
}
