// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
mod assess;
mod diff;
mod format;
mod reason;

use format::{document, InventoryFile, PlanFile, ProfileFile, SupportFile};
use openpar_core::capability::{
    admit_within, Assertion, Capability, Case, Limits, Met, Observation, Outcome, Profile, Scope,
    Stage, Subject, Support, Trust,
};
use openpar_core::layers::Layers;
use openpar_core::{
    Budget, CoreId, Finding, Holder, Inventory, MonitorCpu, Provenance, ValidatedPlan,
};
use openpar_digest::{Digest, Sha256};
use openpar_plan::{
    allocate_within, evidence_digest, inventory_digest, keep, layered_identity, plan_digest,
    policy_digest, rules_digest, Document, Identity, Layered, MAX_REASONS,
};
use openpar_sim::{probe, Machine, Model};
use reason::{quote, Reason};
use std::ffi::{OsStr, OsString};
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::{env, fs, io::Read, process::ExitCode};

/// The one runtime whose behavior this tool can observe: its own model.
const MODEL: [&str; 3] = ["model", "1", "two-partitions"];

const USAGE: &str = "E_USAGE
  openparctl [--json] [--work STEPS] [--legacy-completeness] COMMAND
    simulate INVENTORY INTENT           place resources and describe the result
    resolve INVENTORY INTENT            write the resolved plan
    verify INVENTORY PLAN [INTENT]      check a resolved plan against an inventory
    admit INVENTORY INTENT PROFILE      also check runtime capabilities
    rehearse INVENTORY INTENT [DEFECT]  run the model backend
    decide INVENTORY INTENT PROFILE     admit, and write a record of what was judged
    revalidate DECISION INVENTORY INTENT PROFILE [HOLDER:ROLE=FILE...]
                                        check that a recorded decision still holds
    assess INVENTORY [PROFILE]          report what is known and what is missing
    canonical INVENTORY                 write an inventory in canonical form
    identify FILE                       name the content of any file
    extract [--legacy-capture] CAPTURE-DIRECTORY
                                        turn a Linux capture into portable facts
    provenance CAPTURE-DIRECTORY [OTHER-CAPTURE]
                                        say how a capture was made, and whether
                                        two come from the same boot
    import [--legacy-inventory | --construction 3] FACTS PLATFORM-LABEL
                                        turn facts into an inventory,
                                        of format 4, or of format 2 or 3 for
                                        replay
    diff INVENTORY-A INVENTORY-B        compare two inventories, component by
                                        component; exit 0 identical, 2 different,
                                        3 incomparable, 1 invalid input";

/// The files of this program that decide what is admitted, or what the core gets
/// to see.
const FRONTEND: &[(&str, &str)] = &[
    ("main.rs", include_str!("main.rs")),
    ("format.rs", include_str!("format.rs")),
];

/// Everything outside the core that has a part in a decision. The parser of
/// captures is not here, because its result is an inventory with a name.
fn rules() -> Digest {
    let all: Vec<_> = FRONTEND.iter().chain(openpar_sim::RULES).copied().collect();
    rules_digest(&all)
}

fn policy() -> Digest {
    policy_digest(Stage::Simulation, &rules())
}

/// Steps that one command may use for all its checks together. See [`Budget`].
static WORK: AtomicU64 = AtomicU64::new(Budget::DEFAULT.work);

/// Whether the output is JSON. Only `diff` writes JSON of its own.
static MACHINE: AtomicBool = AtomicBool::new(false);
/// The exit status of a command that succeeded. Only `diff` sets one.
static STATUS: AtomicU8 = AtomicU8::new(0);
/// Set when a command wrote its JSON itself.
static OWN_JSON: AtomicBool = AtomicBool::new(false);

fn budget() -> Budget {
    Budget {
        work: WORK.load(Ordering::Relaxed),
        ..Budget::DEFAULT
    }
}

type Result<T> = std::result::Result<T, Vec<Reason>>;

fn one<T>(reason: impl Into<Reason>) -> Result<T> {
    Err(vec![reason.into()])
}

/// Marks a list that was cut short.
fn close(mut reasons: Vec<Reason>) -> Vec<Reason> {
    if reasons.len() > MAX_REASONS {
        // The last one can say that the check did not finish. That must stay.
        let last = reasons.pop().filter(|r| r.unfinished());
        reasons.truncate(MAX_REASONS);
        let cut = || format!("E_LIMIT only the first {MAX_REASONS} reasons are shown").into();
        reasons.push(last.unwrap_or_else(cut));
    }
    reasons
}
fn convert<'a, T: 'a>(reasons: &'a [T]) -> Vec<Reason>
where
    Reason: From<&'a T>,
{
    close(reasons.iter().map(Reason::from).collect())
}

fn ranges(cores: &[CoreId]) -> String {
    let mut out = String::new();
    let mut at = 0;
    while at < cores.len() {
        let mut to = at;
        while to + 1 < cores.len() && cores[to].0.checked_add(1) == Some(cores[to + 1].0) {
            to += 1;
        }
        let comma = if at > 0 { "," } else { "" };
        let _ = match to - at {
            0 => write!(out, "{comma}{}", cores[at]),
            _ => write!(out, "{comma}{}-{}", cores[at], cores[to]),
        };
        at = to + 1;
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}
fn list<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    let all: Vec<_> = items.into_iter().map(|i| i.to_string()).collect();
    if all.is_empty() {
        "none".into()
    } else {
        all.join(",")
    }
}

/// Canonical text. The same plan always prints the same bytes.
fn describe(plan: ValidatedPlan) -> String {
    let inventory = plan.inventory();
    let mut out = format!("platform={}\n", inventory.platform());
    let monitor = match plan.monitor() {
        MonitorCpu::Dedicated => "dedicated",
        MonitorCpu::Resident => "resident",
    };
    let _ = writeln!(out, "monitor={monitor}");
    for c in plan.claims() {
        let _ = writeln!(
            out,
            "{} cores={} memory={} devices={}",
            c.holder(),
            ranges(c.cores()),
            list(c.memory()),
            list(c.devices())
        );
    }
    out.push_str(&assess::shared_caches(plan));
    let spare: Vec<_> = plan.unassigned_cores().collect();
    let mut memory = vec![];
    plan.unassigned_memory(&mut |m| memory.push(format!("{}@{}", m.extent, m.node)));
    let _ = writeln!(
        out,
        "unassigned cores={} memory={} devices={}",
        ranges(&spare),
        list(memory),
        list(plan.unassigned_devices())
    );
    let a = plan.account();
    let _ = writeln!(
        out,
        "account cores total={} monitor={} partitions={} held={} unassigned={}",
        a.cores_total, a.cores_monitor, a.cores_partitions, a.cores_held, a.cores_unassigned
    );
    let _ = writeln!(
        out,
        "account bytes total={:#x} reserved={:#x} monitor={:#x} partitions={:#x} held={:#x} unassigned={:#x}",
        a.bytes_total, a.bytes_reserved, a.bytes_monitor, a.bytes_partitions, a.bytes_held, a.bytes_unassigned
    );
    let _ = writeln!(
        out,
        "account devices total={} monitor={} partitions={} held={} unassigned={}",
        a.devices_total,
        a.devices_monitor,
        a.devices_partitions,
        a.devices_held,
        a.devices_unassigned
    );
    out
}

/// The identities that a resolved plan rests on.
struct Names {
    /// Of the construction that the inventory's format has.
    inventory: Digest,
    /// The components, for format 3.
    layered: Option<Layered>,
    intent: Digest,
    plan: Digest,
}

fn on_inventory<T>(text: &str, then: impl FnOnce(&Inventory) -> Result<T>) -> Result<T> {
    on_layered(text, |inventory, _| then(inventory))
}

/// Like [`on_inventory`], with the layers of an inventory of format 3.
fn on_layered<T>(
    text: &str,
    then: impl FnOnce(&Inventory, Option<&Layers>) -> Result<T>,
) -> Result<T> {
    let file = InventoryFile::parse(text).map_err(|e| vec![e.into()])?;
    file.with_layers(then).map_err(|f| convert(&f))?
}

/// The identity of an inventory, by the construction of its format.
fn inventory_name(inventory: &Inventory) -> (Digest, Option<Layered>) {
    match layered_identity(inventory) {
        None => (inventory_digest(inventory), None),
        Some(l) => (l.inventory, Some(l)),
    }
}

/// The core's own placement gate, asked before allocation only so
/// that its reasons come alone; validation in the core applies it again.
fn placeable(inventory: &Inventory) -> Result<()> {
    let mut short = vec![];
    if inventory.placeable(&mut |f| short.push(f)) {
        Ok(())
    } else {
        Err(convert(&short))
    }
}

/// Parses, allocates and validates, then hands over.
fn plan<T>(
    inventory: &str,
    intent: &str,
    then: impl FnOnce(&Document, ValidatedPlan, Names, &mut Budget) -> Result<T>,
) -> Result<T> {
    let wanted = document(intent).map_err(|e| vec![e.into()])?;
    let intent = wanted.digest().ok_or("E_PARSE a name is not a label");
    let intent = intent.map_err(|e| vec![e.into()])?;
    on_layered(inventory, |inventory, _| {
        placeable(inventory)?;
        let mut left = budget();
        let allocation = allocate_within(inventory, &wanted.intent, &mut left);
        let allocation = allocation.map_err(|f| convert(&f))?;
        let (name, layered) = inventory_name(inventory);
        let result = allocation.validate_within(inventory, &mut left, |plan, left| {
            let names = Names {
                inventory: name,
                layered,
                intent,
                plan: plan_digest(&plan, &name, &intent),
            };
            then(&wanted, plan, names, left)
        });
        result.map_err(|f| convert(&f))?
    })
}

fn identities(n: &Names) -> String {
    let mut out = String::new();
    if let Some(l) = n.layered {
        let _ = writeln!(out, "identity construction {}", l.construction.number());
    }
    let _ = writeln!(out, "identity inventory {}", n.inventory);
    for (c, d) in n.layered.iter().flat_map(|l| l.components()) {
        let _ = writeln!(out, "identity {} {d}", c.name());
    }
    let _ = write!(
        out,
        "identity intent {}\nidentity plan {}\n",
        n.intent, n.plan
    );
    out
}

fn simulate(inventory: &str, intent: &str) -> Result<String> {
    plan(inventory, intent, |wanted, plan, names, _| {
        if !wanted.requirements.is_empty() {
            return one("E_PROFILE_REQUIRED the intent requires runtime capabilities, use admit");
        }
        let end = "Simulation passed. No hardware changes. Runtime capabilities not evaluated.\n";
        Ok(describe(plan) + &identities(&names) + end)
    })
}

fn resolve(inventory: &str, intent: &str) -> Result<String> {
    plan(inventory, intent, |_, plan, names, _| {
        let mut out = String::new();
        let _ = plan.canonical(&mut out, &names.inventory, &names.intent);
        Ok(out)
    })
}

/// The second check. A plan is good only for the inventory that it was made
/// from, so any difference refuses it. The other reasons say what the
/// difference does to the plan. Given the intent, the plan also has to be
/// exactly what that intent resolves to, so that no row was lost or changed.
fn verify(inventory: &str, resolved: &str, intent: Option<&str>) -> Result<String> {
    verify_within(inventory, resolved, intent, budget())
}

fn verify_within(
    inventory: &str,
    resolved: &str,
    intent: Option<&str>,
    mut left: Budget,
) -> Result<String> {
    let file = PlanFile::parse(resolved).map_err(|e| vec![e.into()])?;
    let mut reasons: Vec<Reason> = vec![];
    let intent = intent.map(document).transpose();
    let intent = intent.map_err(|e| vec![e.into()])?;
    if let Some(intent) = &intent {
        let found = intent.digest();
        if found != Some(file.intent) {
            let found = found.map_or("none".into(), |d| d.to_string());
            let line = format!("E_INTENT_DRIFT planned={} found={found}", file.intent);
            reasons.push(line.into());
        }
    }
    on_layered(inventory, |inventory, _| {
        placeable(inventory)?;
        let (found, layered) = inventory_name(inventory);
        if found != file.inventory {
            let planned = file.inventory;
            reasons.push(format!("E_INVENTORY_DRIFT planned={planned} found={found}").into());
        }
        // Everything in the file is exact, so this only checks.
        let checked = allocate_within(inventory, &file.claims, &mut left);
        let checked = checked.and_then(|a| {
            a.validate_within(inventory, &mut left, |plan, _| {
                let names = Names {
                    inventory: file.inventory,
                    layered,
                    intent: file.intent,
                    plan: plan_digest(&plan, &file.inventory, &file.intent),
                };
                (names.plan, describe(plan) + &identities(&names))
            })
        });
        // Only worth asking if nothing else is wrong.
        let again = intent.as_ref().filter(|_| reasons.is_empty()).map(|i| {
            let plan = allocate_within(inventory, &i.intent, &mut left)?;
            plan.validate_within(inventory, &mut left, |p, _| {
                plan_digest(&p, &file.inventory, &file.intent)
            })
        });
        let checked = checked.and_then(|(plan, text)| match again {
            // It did not finish, which says nothing about the plan.
            Some(Err(findings)) => Err(findings),
            Some(Ok(again)) if again != plan => {
                reasons.push("E_PLAN_ALTERED".into());
                Ok(text)
            }
            _ => Ok(text),
        });
        match checked {
            Ok(text) if reasons.is_empty() => Ok(text
                + "The plan matches this inventory. This names content. \
                   It does not authenticate, qualify or permit anything.\n"),
            Ok(_) => Err(reasons),
            Err(findings) => {
                reasons.extend(convert(&findings));
                Err(reasons)
            }
        }
    })
}

/// Turns a profile file into the core's form and hands it over.
fn on_profile<T>(
    file: &ProfileFile,
    extra: impl Fn(Capability) -> Option<Observation>,
    then: impl FnOnce(Profile) -> T,
) -> T {
    let conditions: Vec<Vec<&str>> = file
        .support
        .iter()
        .map(|(_, s)| match s {
            SupportFile::Conditional(list) => list.iter().map(String::as_str).collect(),
            _ => vec![],
        })
        .collect();
    let observations: Vec<Vec<Observation>> = file
        .support
        .iter()
        .map(|(c, _)| {
            let about = file.observed.iter().filter(|(of, _)| of == c);
            about.map(|(_, o)| *o).chain(extra(*c)).collect()
        })
        .collect();
    let assertions: Vec<Assertion> = file
        .support
        .iter()
        .zip(conditions.iter().zip(&observations))
        .map(
            |((capability, support), (conditions, observations))| Assertion {
                capability: *capability,
                support: match support {
                    SupportFile::Supported => Support::Supported,
                    SupportFile::Conditional(_) => Support::Conditional(conditions),
                    SupportFile::Unsupported => Support::Unsupported,
                    SupportFile::Unknown => Support::Unknown,
                },
                observations,
            },
        )
        .collect();
    let features: Vec<&str> = file.needs.iter().map(String::as_str).collect();
    let [runtime, revision, configuration, platform] = &file.scope;
    then(Profile {
        scope: Scope {
            runtime,
            revision,
            configuration,
            platform,
        },
        limits: Limits {
            processors: file.processors,
            segments: file.segments,
            features: &features,
        },
        assertions: &assertions,
    })
}

fn admission(inventory: &str, intent: &str, profile: &str) -> Result<String> {
    judge(inventory, intent, profile).map(|(text, _)| text)
}

/// Runs every check on the inputs as they are now. The result is either a full
/// admission or all reasons against it.
fn judge(inventory: &str, intent: &str, profile: &str) -> Result<(String, Identity)> {
    let file = ProfileFile::parse(profile).map_err(|e| vec![e.into()])?;
    plan(inventory, intent, |wanted, plan, names, left| {
        let platform = plan.inventory().platform();
        let Some([runtime, revision, configuration]) = &wanted.target else {
            return one("E_PARSE missing target");
        };
        // A condition about nobody is a mistake that should not go unnoticed.
        let mut strangers: Vec<Reason> = vec![];
        for (subject, condition) in &wanted.assumed {
            let known = match subject {
                Subject::Platform => true,
                Subject::Holder(h) => matches!(h, Holder::Partition(_)) && plan.claim(*h).is_some(),
            };
            if !known {
                let line = format!("E_PARSE assume {subject} {condition} is about nobody");
                keep(&mut strangers, line.into());
            }
        }
        for (at, i) in wanted.images.iter().enumerate() {
            if plan.claim(i.holder).is_none() {
                let line = format!("E_PARSE image {} {} is about nobody", i.holder, i.role);
                keep(&mut strangers, line.into());
            }
            let same = |o: &openpar_plan::Image| (o.holder, &o.role) == (i.holder, &i.role);
            if wanted.images[..at].iter().any(same) {
                let line = format!("E_PARSE image {} {} is named twice", i.holder, i.role);
                keep(&mut strangers, line.into());
            }
        }
        // E_FEATURE_OTHER_SYSTEM and E_FEATURE_UNDERIVED are the core's
        // refusals, reported by admission itself.
        if !strangers.is_empty() {
            return Err(close(strangers));
        }
        // Simulated evidence is never read from a file. It comes from running
        // the model on this very plan, and only the model can earn it.
        let model = Model::default();
        let modeled = file.scope[..3] == MODEL;
        if modeled {
            pay_for_trials(&plan, left)?;
        }
        let extra = |c| modeled.then(|| probe(plan, &model, c));
        let met: Vec<Met> = wanted
            .assumed
            .iter()
            .map(|(subject, condition)| Met {
                subject: *subject,
                condition,
                trust: Trust::Assumed,
            })
            .collect();
        on_profile(&file, extra, |profile| {
            let case = Case {
                plan,
                requirements: &wanted.requirements,
                target: Scope {
                    runtime,
                    revision,
                    configuration,
                    platform,
                },
                profile,
                met: &met,
                described: Provenance::DECLARED,
                stage: Stage::Simulation,
            };
            let mut refusals = vec![];
            let admitted = admit_within(case, left, &mut |r| refusals.push(Reason::from(&r)));
            let Some(admitted) = admitted.filter(|_| refusals.is_empty()) else {
                return Err(close(refusals));
            };
            let Some(evidence) = evidence_digest(&profile) else {
                return one("E_PARSE a name is not a label");
            };
            let identity = Identity {
                inventory: names.inventory,
                layered: names.layered,
                intent: names.intent,
                plan: names.plan,
                evidence,
                policy: policy(),
            };
            let guests = Machine::start(&admitted, &model).map_or(0, |m| m.guests().len());
            let mut out = describe(plan);
            for line in identity.to_string().lines().skip(1) {
                let _ = writeln!(out, "identity {line}");
            }
            let _ = writeln!(out, "identity admission {}", identity.digest());
            let _ = writeln!(out, "scope={}", admitted.scope());
            for c in plan.partitions() {
                out.push_str(&assess::boundaries(plan.inventory(), c.devices()));
            }
            let _ = write!(
                out,
                "Admitted for simulation only, with {guests} modeled guests. \
                 The profile is an unauthenticated file.\n\
                 No hardware changes. Not a launch approval.\n"
            );
            Ok((out, identity))
        })
    })
}

fn decide(inventory: &str, intent: &str, profile: &str) -> Result<String> {
    judge(inventory, intent, profile).map(|(_, identity)| identity.to_string())
}

/// The offline part of the check before execution. Everything is judged again
/// from the present inputs, and nothing is taken over from the earlier
/// decision. After that, every part has to be what it was. `images` are the
/// files that would be started, each with its holder and role. They have to be
/// exactly the images of the intent.
fn revalidate(
    decision: &str,
    inventory: &str,
    intent: &str,
    profile: &str,
    images: &[(String, Digest)],
) -> Result<String> {
    let before = format::decision(decision).map_err(|e| vec![e.into()])?;
    let wanted = document(intent).map_err(|e| vec![e.into()])?;
    let mut reasons: Vec<Reason> = vec![];
    // A record is compared only under the construction that it names. One of
    // another construction is never read as if it were of this one.
    let construction = on_layered(inventory, |_, layers| {
        Ok(layers.map_or(2, |l| l.construction().number()))
    });
    if let Ok(found) = construction {
        if found != before.construction() {
            return one(format!(
                "E_IDENTITY_CONSTRUCTION decided={} found={found}",
                before.construction()
            ));
        }
    }
    let now = judge(inventory, intent, profile);
    let now: Vec<(&str, Digest)> = match now {
        Ok((_, identity)) => identity.parts(),
        // Without an admission there is no plan and no evidence to compare.
        Err(refused) => {
            reasons = refused;
            let mut parts = vec![("policy", policy())];
            parts.extend(wanted.digest().map(|d| ("intent", d)));
            let named = on_layered(inventory, |i, _| Ok(inventory_name(i)));
            if let Ok((d, layered)) = named {
                parts.push(("inventory", d));
                for (c, d) in layered.iter().flat_map(|l| l.components()) {
                    parts.push((c.name(), d));
                }
            }
            parts
        }
    };
    for (part, then) in before.parts() {
        if let Some((_, now)) = now.iter().find(|(p, now)| *p == part && *now != then) {
            let line = format!("E_DECISION_STALE part={part} decided={then} found={now}");
            reasons.push(line.into());
        }
    }
    let name = |i: &openpar_plan::Image| format!("{}:{}", i.holder, i.role);
    for i in &wanted.images {
        let (name, want) = (name(i), i.digest);
        match images.iter().find(|(n, _)| *n == name) {
            Some((_, found)) if *found == want => {}
            Some((_, found)) => {
                let line = format!("E_IMAGE_CHANGED {name} decided={want} found={found}");
                reasons.push(line.into());
            }
            None => reasons.push(format!("E_IMAGE_MISSING {name} {want}").into()),
        }
    }
    for (at, (given, _)) in images.iter().enumerate() {
        let twice = images[..at].iter().any(|(n, _)| n == given);
        if twice || !wanted.images.iter().any(|i| name(i) == *given) {
            reasons.push(format!("E_IMAGE_UNEXPECTED {given:?}").into());
        }
    }
    if !reasons.is_empty() {
        return Err(close(reasons));
    }
    Ok(format!(
        "decision {}\nimages checked={}\n\
         The decision still holds for these files. They are descriptions, so this says nothing \
         about the machine as it is now.\nNo hardware changes. Not a launch approval.\n",
        before.digest(),
        wanted.images.len()
    ))
}

/// Two trials look at every core, and two at every claimed extent, once for
/// each partition. The others look at every partition once for each partition.
fn pay_for_trials(plan: &ValidatedPlan, left: &mut Budget) -> Result<()> {
    let extents: usize = plan.claims().iter().map(|c| c.memory().len()).sum();
    let partitions = plan.partitions().count();
    let trials = Capability::ALL.len();
    let things = 4 * (plan.inventory().cores().len() + extents) + trials * partitions;
    let steps = things * partitions;
    if left.take(steps as u64) {
        Ok(())
    } else {
        Err(convert(&[Finding::BudgetExhausted]))
    }
}

fn rehearse(inventory: &str, intent: &str, defect: Option<&str>) -> Result<String> {
    let defects = match defect {
        None => vec![],
        Some(name) => match Capability::ALL.into_iter().find(|c| c.name() == name) {
            Some(c) => vec![c],
            None => return one(format!("E_USAGE unknown capability {name}")),
        },
    };
    let model = Model {
        defects,
        blind: vec![],
    };
    plan(inventory, intent, |_, plan, _, left| {
        pay_for_trials(&plan, left)?;
        let mut out = String::new();
        let mut failed: Vec<Reason> = vec![];
        for c in Capability::ALL {
            let outcome = probe(plan, &model, c).outcome;
            let _ = writeln!(out, "model {c} {}", outcome.name());
            if outcome == Outcome::Failed {
                failed.push(format!("E_REHEARSAL_FAILED capability={c}").into());
            }
        }
        if !failed.is_empty() {
            return Err(failed);
        }
        Ok(out + "Model rehearsal finished. This is evidence about the model only.\n")
    })
}

fn canonical(inventory: &str) -> Result<String> {
    on_layered(inventory, |i, layers| {
        let mut out = String::new();
        let _ = match layers {
            None => i.canonical(&mut out),
            Some(_) => i.canonical_layered(&mut out),
        };
        Ok(out)
    })
}

/// Names a file by what it means if it is one of ours, else by its bytes.
fn identify(path: &OsStr) -> Result<String> {
    let mut head = [0; 64];
    let mut file = open(path)?;
    let read = file.read(&mut head).map_err(|e| io(path, &e))?;
    let first = String::from_utf8_lossy(&head[..read]).into_owned();
    // A comment may come first, so look for any of our header rows.
    let ours = first.trim_start().starts_with("openpar-") || first.starts_with('#');
    if ours {
        // A script can also start like this, in any size and encoding.
        let text = load(path).unwrap_or_default();
        let kind = text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .find(|l| !l.is_empty())
            .unwrap_or("");
        match kind {
            "openpar-inventory 2" => {
                return on_inventory(&text, |i| {
                    Ok(format!("inventory {}\n", inventory_digest(i)))
                });
            }
            "openpar-inventory 3" | "openpar-inventory 4" => {
                return on_layered(&text, |i, layers| {
                    let (d, layered) = inventory_name(i);
                    let construction = layers.map_or(2, |l| l.construction().number());
                    let mut out = format!("inventory {d}\nconstruction {construction}\n");
                    for (c, d) in layered.iter().flat_map(|l| l.components()) {
                        let _ = writeln!(out, "{} {d}", c.name());
                    }
                    Ok(out)
                });
            }
            "openpar-intent 2" => {
                let intent = document(&text).map_err(|e| vec![e.into()])?;
                return match intent.digest() {
                    Some(d) => Ok(format!("intent {d}\n")),
                    None => one("E_PARSE a name is not a label"),
                };
            }
            "openpar-profile 3" => {
                let file = ProfileFile::parse(&text).map_err(|e| vec![e.into()])?;
                return match on_profile(&file, |_| None, |p| evidence_digest(&p)) {
                    // An admission adds what the model showed, and calls that evidence.
                    Some(d) => Ok(format!("profile {d}\n")),
                    None => one("E_PARSE a name is not a label"),
                };
            }
            _ => {}
        }
    }
    Ok(format!("artifact {}\n", artifact(path)?))
}

/// Hash of the bytes of a file of any size.
fn artifact(path: &OsStr) -> Result<Digest> {
    let mut file = open(path)?;
    let mut hash = Sha256::default();
    let mut buffer = vec![0; 1 << 16];
    loop {
        match file.read(&mut buffer).map_err(|e| io(path, &e))? {
            0 => break,
            n => hash.update(&buffer[..n]),
        }
    }
    Ok(hash.finish())
}

fn assess(inventory: &str, profile: Option<&str>) -> Result<String> {
    let profile = profile.map(ProfileFile::parse).transpose();
    let profile = profile.map_err(|e| vec![e.into()])?;
    on_layered(inventory, |i, layers| {
        let mut out = assess::report(i, profile.as_ref());
        if let Some(layers) = layers {
            out.push_str(&assess::layers(layers));
        }
        Ok(out)
    })
}

/// Format 2, 3 or 4 (the default), by the construction of identities that
/// records made from it will name.
fn import(facts: &str, label: &str, format: u32) -> Result<String> {
    let inventory = match format {
        2 => openpar_capture::import_legacy(facts, label),
        3 => openpar_capture::import_construction3(facts, label),
        _ => openpar_capture::import(facts, label),
    };
    let inventory = inventory.map_err(|reasons| {
        let reasons: Vec<Reason> = reasons.into_iter().map(Reason::from).collect();
        close(reasons)
    })?;
    // What was written has to be a good inventory, and canonical.
    canonical(&inventory)
}

fn extract(directory: &OsStr, legacy: bool) -> Result<String> {
    let options = openpar_capture::linux::Options { legacy };
    openpar_capture::linux::extract_with(directory.as_ref(), options)
        .map_err(|reasons| close(reasons.into_iter().map(Reason::from).collect()))
}

fn provenance(first: &OsStr, second: Option<&OsStr>) -> Result<String> {
    openpar_capture::linux::provenance_report(first.as_ref(), second.map(AsRef::as_ref))
        .map_err(|reasons| close(reasons.into_iter().map(Reason::from).collect()))
}

/// Compares two inventories. Either one that cannot be read makes the input
/// invalid, with the reasons of each.
fn compare(first: &str, second: &str) -> Result<String> {
    let machine = MACHINE.load(Ordering::Relaxed);
    let (text, outcome) = compare_as(first, second, machine)?;
    STATUS.store(outcome.status(), Ordering::Relaxed);
    OWN_JSON.store(machine, Ordering::Relaxed);
    Ok(text)
}

fn compare_as(first: &str, second: &str, machine: bool) -> Result<(String, diff::Outcome)> {
    let mut reasons: Vec<Reason> = vec![];
    let mut side = |text: &str, which: &str| {
        let read = on_layered(text, |i, _| Ok(diff::Side::read(i)));
        read.map_err(|found| {
            reasons.push(format!("E_DIFF_INVALID inventory={which}").into());
            reasons.extend(found);
        })
        .ok()
    };
    let (a, b) = (side(first, "a"), side(second, "b"));
    let (Some(a), Some(b)) = (a, b) else {
        return Err(close(reasons));
    };
    let comparison = diff::compare(&a, &b);
    let text = if machine {
        comparison.json()
    } else {
        comparison.text()
    };
    Ok((text, comparison.outcome))
}

fn io(path: &OsStr, e: &std::io::Error) -> Vec<Reason> {
    vec![format!("E_FILE {}: {e}", path.to_string_lossy()).into()]
}
fn open(path: &OsStr) -> Result<fs::File> {
    fs::File::open(path).map_err(|e| io(path, &e))
}
fn load(path: &OsStr) -> Result<String> {
    let mut text = String::new();
    open(path)?
        .take(format::MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| io(path, &e))?;
    if text.len() as u64 > format::MAX_FILE {
        return one(format!(
            "E_LIMIT file larger than {} bytes",
            format::MAX_FILE
        ));
    }
    Ok(text)
}

fn run(args: &[OsString]) -> Result<String> {
    let words: Vec<_> = args.iter().map(|a| a.to_str()).collect();
    match (words.as_slice(), args) {
        ([Some("simulate"), ..], [_, a, b]) => simulate(&load(a)?, &load(b)?),
        ([Some("resolve"), ..], [_, a, b]) => resolve(&load(a)?, &load(b)?),
        ([Some("verify"), ..], [_, a, b]) => verify(&load(a)?, &load(b)?, None),
        ([Some("verify"), ..], [_, a, b, c]) => verify(&load(a)?, &load(b)?, Some(&load(c)?)),
        ([Some("admit"), ..], [_, a, b, c]) => admission(&load(a)?, &load(b)?, &load(c)?),
        ([Some("decide"), ..], [_, a, b, c]) => decide(&load(a)?, &load(b)?, &load(c)?),
        ([Some("revalidate"), ..], [_, a, b, c, d, images @ ..]) => {
            let images: Result<Vec<_>> = images
                .iter()
                .map(|i| {
                    let Some((name, path)) = i.to_str().and_then(|i| i.split_once('=')) else {
                        return one("E_USAGE an image is given as HOLDER:ROLE=FILE");
                    };
                    Ok((name.to_string(), artifact(OsStr::new(path))?))
                })
                .collect();
            revalidate(&load(a)?, &load(b)?, &load(c)?, &load(d)?, &images?)
        }
        ([Some("rehearse"), ..], [_, a, b]) => rehearse(&load(a)?, &load(b)?, None),
        ([Some("rehearse"), _, _, Some(d)], [_, a, b, _]) => {
            rehearse(&load(a)?, &load(b)?, Some(d))
        }
        ([Some("assess"), ..], [_, a]) => assess(&load(a)?, None),
        ([Some("assess"), ..], [_, a, b]) => assess(&load(a)?, Some(&load(b)?)),
        ([Some("canonical"), ..], [_, a]) => canonical(&load(a)?),
        ([Some("diff"), ..], [_, a, b]) => compare(&load(a)?, &load(b)?),
        ([Some("identify"), ..], [_, a]) => identify(a),
        ([Some("extract"), Some("--legacy-capture"), _], [_, _, a]) => extract(a, true),
        ([Some("extract"), ..], [_, a]) => extract(a, false),
        ([Some("provenance"), ..], [_, a]) => provenance(a, None),
        ([Some("provenance"), ..], [_, a, b]) => provenance(a, Some(b)),
        ([Some("import"), _, Some(label)], [_, a, _]) => import(&load(a)?, label, 4),
        ([Some("import"), Some("--legacy-inventory"), _, Some(label)], [_, _, a, _]) => {
            import(&load(a)?, label, 2)
        }
        ([Some("import"), Some("--construction"), Some("3"), _, Some(label)], [_, _, _, a, _]) => {
            import(&load(a)?, label, 3)
        }
        _ => one(USAGE),
    }
}

/// A summary line of `assess`: its topic, the runtime it is about, and the
/// verdict. `summary runtime NAME limits: ...` has the topic runtime-limits.
fn summary(line: &str) -> Option<(String, Option<&str>, &str)> {
    let (head, verdict) = line.strip_prefix("summary ")?.split_once(": ")?;
    match head.split(' ').collect::<Vec<_>>()[..] {
        [topic] => Some((topic.to_string(), None, verdict)),
        ["runtime", name, part] => Some((format!("runtime-{part}"), Some(name), verdict)),
        _ => None,
    }
}

/// One object for each line: the reasons or the report, then the result.
/// Summary lines of `assess` become objects of their own.
fn json(result: &Result<String>) -> String {
    let mut out = String::new();
    match result {
        Ok(report) if OWN_JSON.load(Ordering::Relaxed) => out.push_str(report),
        Ok(report) => {
            for line in report.lines() {
                match summary(line) {
                    Some((topic, runtime, verdict)) => {
                        let runtime = runtime
                            .map(|r| format!(",\"runtime\":{}", quote(r)))
                            .unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"summary\",\"topic\":{}{runtime},\"verdict\":{}}}",
                            quote(&topic),
                            quote(verdict)
                        );
                    }
                    None => {
                        let _ = writeln!(out, "{{\"type\":\"report\",\"text\":{}}}", quote(line));
                    }
                }
            }
        }
        Err(reasons) => {
            for r in reasons {
                let _ = writeln!(out, "{}", r.json());
            }
        }
    }
    let _ = writeln!(
        out,
        "{{\"type\":\"result\",\"accepted\":{}}}",
        result.is_ok()
    );
    out
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).collect::<Vec<_>>();
    let mut machine = false;
    let mut wrong = false;
    loop {
        match args.first().and_then(|a| a.to_str()) {
            Some("--json") => {
                machine = true;
                args.remove(0);
            }
            // Reads format 4 inventories that state no completeness as their
            // records were read before completeness was recorded, to
            // reproduce those results; never by default.
            Some("--legacy-completeness") => {
                format::LEGACY_COMPLETENESS.set(true);
                args.remove(0);
            }
            Some("--work") => {
                args.remove(0);
                let steps = args.first().and_then(|a| format::number(a.to_str()?));
                match steps {
                    Some(steps) => {
                        WORK.store(steps, Ordering::Relaxed);
                        args.remove(0);
                    }
                    None => {
                        wrong = true;
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    MACHINE.store(machine, Ordering::Relaxed);
    let result = if wrong { one(USAGE) } else { run(&args) };
    if machine {
        print!("{}", json(&result));
    } else {
        match &result {
            Ok(report) => print!("{report}"),
            Err(reasons) => {
                for r in reasons {
                    eprintln!("{}", r.text());
                }
            }
        }
    }
    match result {
        Ok(_) => ExitCode::from(STATUS.load(Ordering::Relaxed)),
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod diff_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod topology_tests;
