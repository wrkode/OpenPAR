// SPDX-License-Identifier: Apache-2.0
//! Inventories of format 3, their identities and their comparison.
use super::*;
use crate::tests::{fixture, golden};
use std::collections::BTreeSet;

const BASE: &str = fixture!("diff/base.inv");

/// Two partitions of one core each, which the base laptop can hold.
fn small_plan() -> String {
    fixture!("plan/two-nics.plan").replace("core-count 2", "core-count 1")
}

/// Every comparison fixture, against the base.
const CASES: &[(&str, &str)] = &[
    ("contradictory", fixture!("diff/contradictory.inv")),
    ("declared", fixture!("diff/declared.inv")),
    ("device-added", fixture!("diff/device-added.inv")),
    ("device-removed", fixture!("diff/device-removed.inv")),
    ("firmware", fixture!("diff/firmware.inv")),
    ("incomplete", fixture!("diff/incomplete.inv")),
    ("invalid-duplicate", fixture!("diff/invalid-duplicate.inv")),
    ("kernel", fixture!("diff/kernel.inv")),
    ("kernel-sees-more", fixture!("diff/kernel-sees-more.inv")),
    ("label", fixture!("diff/label.inv")),
    ("legacy", fixture!("diff/legacy.inv")),
    ("offline", fixture!("diff/offline.inv")),
    ("operational", fixture!("diff/operational.inv")),
    (
        "provenance-unknown",
        fixture!("diff/provenance-unknown.inv"),
    ),
    ("renumbered", fixture!("diff/renumbered.inv")),
    ("reordered", fixture!("diff/reordered.inv")),
    ("tool", fixture!("diff/tool.inv")),
];

fn outcome(a: &str, b: &str) -> Option<diff::Outcome> {
    compare_as(a, b, false).ok().map(|(_, o)| o)
}

/// The components whose identity differs, and whether the combined one does.
fn changed(a: &str, b: &str) -> (BTreeSet<String>, bool) {
    let (text, _) = compare_as(a, b, false).unwrap();
    let mut parts = BTreeSet::new();
    let mut combined = false;
    for line in text.lines() {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["identity", "inventory", "changed"] => combined = true,
            ["identity", part, "changed"] => {
                parts.insert(part.to_string());
            }
            _ => {}
        }
    }
    (parts, combined)
}

#[test]
fn golden_comparisons() {
    let mut out = String::new();
    for (name, text) in CASES {
        let _ = writeln!(out, "== {name}");
        match compare_as(BASE, text, false) {
            Ok((report, o)) => {
                let _ = writeln!(out, "{report}exit {}", o.status());
            }
            Err(reasons) => {
                for r in reasons {
                    let _ = writeln!(out, "{}", r.text());
                }
                out.push_str("exit 1\n");
            }
        }
    }
    golden("diff.txt", Ok(out));
    let json = compare_as(BASE, fixture!("diff/kernel-sees-more.inv"), true);
    golden("diff-kernel-sees-more.json", json.map(|(t, _)| t));
}

/// Which identities each kind of change touches, as docs/specifications/resource-model.md
/// states. A change of one thing may be seen in several components; the
/// comparison lists each and says nothing about which caused which.
#[test]
fn each_change_touches_the_documented_components() {
    let expect: &[(&str, &[&str], bool)] = &[
        ("reordered", &[], false),
        ("renumbered", &[], false),
        ("label", &[], true),
        ("firmware", &["firmware"], true),
        ("kernel", &["discovery"], true),
        ("tool", &["discovery"], true),
        ("provenance-unknown", &["discovery"], true),
        (
            "kernel-sees-more",
            &["discovery", "operational", "topology"],
            true,
        ),
        ("operational", &["operational", "topology"], true),
        (
            "device-added",
            &["firmware", "operational", "topology"],
            true,
        ),
        (
            "device-removed",
            &["firmware", "operational", "topology"],
            true,
        ),
        ("incomplete", &["firmware", "operational", "topology"], true),
        ("offline", &["operational", "topology"], true),
        ("contradictory", &["topology"], true),
        ("declared", &["topology"], true),
    ];
    for (name, parts, combined) in expect {
        let text = CASES.iter().find(|(n, _)| n == name).unwrap().1;
        let want: BTreeSet<String> = parts.iter().map(|p| p.to_string()).collect();
        assert_eq!(changed(BASE, text), (want, *combined), "{name}");
    }
}

#[test]
fn outcomes_and_exit_status() {
    use diff::Outcome::*;
    let of = |name: &str| outcome(BASE, CASES.iter().find(|(n, _)| *n == name).unwrap().1);
    for name in ["reordered", "renumbered"] {
        assert_eq!(of(name), Some(Identical), "{name}");
    }
    for name in [
        "label",
        "firmware",
        "kernel",
        "tool",
        "operational",
        "device-removed",
    ] {
        assert_eq!(of(name), Some(Different), "{name}");
    }
    for name in ["incomplete", "offline", "provenance-unknown", "legacy"] {
        assert_eq!(of(name), Some(Incomparable), "{name}");
    }
    assert_eq!(of("invalid-duplicate"), None);
    let codes = |r: Result<(String, diff::Outcome)>| -> Vec<String> {
        let reasons = r.unwrap_err();
        reasons
            .iter()
            .map(|r| r.line.split(' ').next().unwrap().to_string())
            .collect()
    };
    let bad = fixture!("diff/invalid-duplicate.inv");
    assert_eq!(codes(compare_as(bad, BASE, false))[0], "E_DIFF_INVALID");
    // Both sides are read, and both are reported.
    let both = codes(compare_as(bad, "nonsense", false));
    assert_eq!(both.iter().filter(|c| *c == "E_DIFF_INVALID").count(), 2);
    assert_eq!(
        (
            Identical.status(),
            Different.status(),
            Incomparable.status()
        ),
        (0, 2, 3)
    );
}

/// Two inventories of format 2 are compared under construction 2, with every
/// row unclassified, because format 2 does not say where a row comes from.
#[test]
fn legacy_inventories_compare_with_each_other_only() {
    let legacy = fixture!("diff/legacy.inv");
    let (text, o) = compare_as(legacy, legacy, false).unwrap();
    assert_eq!(o, diff::Outcome::Identical);
    assert!(text.starts_with("comparison identical construction 2\n"));
    let other = legacy.replace("feature vt-d yes", "feature vt-d no");
    let (text, o) = compare_as(legacy, &other, false).unwrap();
    assert_eq!(o, diff::Outcome::Different);
    assert!(
        text.contains("change unclassified fact:vt-d changed\n"),
        "{text}"
    );
    assert!(!text.contains("identity topology"));
    let (text, o) = compare_as(legacy, BASE, false).unwrap();
    assert_eq!(o, diff::Outcome::Incomparable);
    assert!(text.contains("construction 2/3") && !text.contains("change "));
}

/// The inventory identity of construction 3 is never the digest of
/// construction 2, even for the same facts: no record can be read under the
/// other construction.
#[test]
fn constructions_never_coincide() {
    let facts = fixture!("capture/laptop-ungrouped-graphics.facts");
    let new = import(facts, "synthetic-laptop", 4).unwrap();
    let old = import(facts, "synthetic-laptop", 2).unwrap();
    let digest = |text: &str| identify_text(text).lines().next().unwrap().to_string();
    assert_ne!(digest(&new), digest(&old));
    let parts = identify_text(&new);
    let all: Vec<&str> = parts
        .lines()
        .map(|l| l.split(' ').nth(1).unwrap())
        .collect();
    assert_eq!(all.len(), 6);
    assert!(all.contains(&"4"));
    // All different, so that no component can stand for another.
    let digests: BTreeSet<_> = all.iter().filter(|d| d.starts_with("sha256:")).collect();
    assert_eq!(digests.len(), 5);
}

fn identify_text(text: &str) -> String {
    on_layered(text, |i, _| {
        let (d, layered) = inventory_name(i);
        let mut out = format!("inventory {d}\n");
        if let Some(l) = layered {
            let _ = writeln!(out, "construction {}", l.construction.number());
            for (c, d) in l.components() {
                let _ = writeln!(out, "{} {d}", c.name());
            }
        }
        Ok(out)
    })
    .unwrap()
}

/// A declaration is never an observed fact: admission cannot use it, and
/// assess says that it is only declared.
#[test]
fn a_declaration_never_becomes_an_observation() {
    let declared = fixture!("diff/declared.inv");
    let needs = |inv: &str| {
        let model =
            fixture!("profile/model.profile").replace("synthetic-single", "synthetic-laptop");
        let profile = format!("{model}needs vmx\n");
        admission(inv, &small_plan(), &profile)
            .map_err(|r| r.into_iter().map(|r| r.line).collect::<Vec<_>>())
    };
    let base = needs(BASE).unwrap_err().join("\n");
    let refused = needs(declared).unwrap_err().join("\n");
    assert!(!base.contains("vmx"), "{base}");
    assert!(refused.contains("vmx"), "{refused}");
    // Repeating the declaration in another category does not help either.
    let twice = declared.replace(
        "feature vt-d-setting",
        "feature vmx-again yes declared hardware-advertisement by b on c via d\nfeature vt-d-setting",
    );
    assert!(needs(&twice).unwrap_err().join("\n").contains("vmx"));
    // The same name observed and declared at once is a contradiction.
    let both = format!("{BASE}feature vmx yes declared hardware-advertisement by a on b via c\n");
    let codes = |r: Result<String>| -> Vec<String> {
        r.unwrap_err()
            .iter()
            .map(|r| r.line.split(' ').next().unwrap().to_string())
            .collect()
    };
    assert_eq!(codes(assess(&both, None)), ["E_FACT_CONTRADICTORY"]);
    // No file can state physically qualified behavior.
    let qualified = format!("{BASE}feature trial yes observed physically-qualified\n");
    assert_eq!(codes(assess(&qualified, None)), ["E_FACT_UNQUALIFIABLE"]);
}

/// The evidence of each category stands alone. Agreement of categories that
/// are not physically qualified never makes one, and observations of the
/// discovery environment say nothing about the runtime of a plan.
#[test]
fn evidence_is_judged_per_category() {
    let report = assess(BASE, None).unwrap();
    for line in [
        "need interrupt-remapping hardware-advertisement: supports",
        "need interrupt-remapping firmware-description: supports",
        "need interrupt-remapping runtime-observation: other-system",
        "need interrupt-remapping physically-qualified: unavailable",
        "qualified-for-hardware interrupt-remapping: no",
        "qualified-for-hardware dma-remapping: no",
    ] {
        assert!(report.contains(line), "{line}\n{report}");
    }
    assert!(!report.contains("conflict"));
    let report = assess(fixture!("diff/contradictory.inv"), None).unwrap();
    assert!(report.contains("need interrupt-remapping hardware-advertisement: contradicts"));
    assert!(report.contains("conflict interrupt-remapping: categories disagree"));
    let report = assess(fixture!("diff/firmware.inv"), None).unwrap();
    assert!(report.contains("layers firmware-description observed=2 declared=1"));
}

/// A processor that is switched off could be the sibling of any core, so
/// nothing is placed. The machine can still be assessed and compared.
#[test]
fn offline_processors_rule_out_placement() {
    let offline = fixture!("diff/offline.inv");
    let codes = |r: Result<String>| -> Vec<String> {
        r.unwrap_err()
            .iter()
            .map(|r| r.line.split(' ').next().unwrap().to_string())
            .collect()
    };
    let plan = &small_plan();
    assert_eq!(codes(simulate(offline, plan)), ["E_PROCESSORS_INCOMPLETE"]);
    assert_eq!(codes(resolve(offline, plan)), ["E_PROCESSORS_INCOMPLETE"]);
    let good = resolve(BASE, plan).unwrap();
    assert_eq!(
        codes(verify(offline, &good, None)),
        ["E_PROCESSORS_INCOMPLETE"]
    );
    assert!(assess(offline, None)
        .unwrap()
        .contains("layers processors=incomplete offline=1"));
    let listed = offline.replace("offline 3", "offline 2");
    assert_eq!(codes(assess(&listed, None)), ["E_OFFLINE_LISTED"]);
    let complete = offline.replace("processors unknown", "processors complete");
    assert_eq!(codes(assess(&complete, None)), ["E_OFFLINE_COMPLETE"]);
}

/// SplitMix64, as in the property tests of the planner.
pub(crate) struct Dice(pub(crate) u64);
impl Dice {
    pub(crate) fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
}

/// Replaces one word of one row that is not the header with a word that
/// another row of the same file uses at the same place, or deletes the row.
fn mutate(text: &str, dice: &mut Dice) -> String {
    let rows: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    let at = 1 + dice.roll(rows.len() as u64 - 1) as usize;
    let mut words: Vec<String> = rows[at].split(' ').map(String::from).collect();
    let mut out: Vec<String> = rows.iter().map(|r| r.to_string()).collect();
    if dice.roll(4) == 0 {
        out.remove(at);
    } else {
        let w = dice.roll(words.len() as u64) as usize;
        let donors: Vec<&str> = rows
            .iter()
            .filter_map(|r| r.split(' ').nth(w))
            .filter(|d| *d != words[w])
            .collect();
        if let Some(d) = donors.get(dice.roll(donors.len().max(1) as u64) as usize) {
            words[w] = d.to_string();
        }
        out[at] = words.join(" ");
    }
    out.join("\n") + "\n"
}

/// Over random edits of the base: the outcome is identical exactly when the
/// combined identity is unchanged; every component reported as changed has
/// at least one item and every item lies in a changed component; the result
/// is the same twice, and swapping the sides swaps added and removed.
#[test]
fn comparisons_agree_with_identities() {
    let mut dice = Dice(0x0d1f_f000);
    let mut compared = 0;
    for _ in 0..600 {
        let other = mutate(BASE, &mut dice);
        let Ok((text, o)) = compare_as(BASE, &other, false) else {
            continue;
        };
        compared += 1;
        let (parts, combined) = changed(BASE, &other);
        assert_eq!(o == diff::Outcome::Identical, !combined, "{other}");
        let items: BTreeSet<String> = text
            .lines()
            .filter(|l| l.starts_with("change ") || l.starts_with("incomparable "))
            .filter_map(|l| l.split(' ').nth(1).map(String::from))
            .filter(|c| c != "platform")
            .collect();
        assert_eq!(items, parts, "{text}");
        assert_eq!(compare_as(BASE, &other, false).unwrap().0, text);
        let (back, o2) = compare_as(&other, BASE, false).unwrap();
        assert_eq!(o, o2);
        let swap = |l: &str| {
            l.replace(" added", " X")
                .replace(" removed", " added")
                .replace(" X", " removed")
                .replace(" moved-in", " Y")
                .replace(" moved-out", " moved-in")
                .replace(" Y", " moved-out")
        };
        let there: BTreeSet<String> = text
            .lines()
            .filter(|l| l.starts_with("change ") && !l.starts_with("change platform"))
            .map(swap)
            .collect();
        let here: BTreeSet<String> = back
            .lines()
            .filter(|l| l.starts_with("change ") && !l.starts_with("change platform"))
            .map(String::from)
            .collect();
        assert_eq!(there, here);
    }
    assert!(compared > 150, "{compared}");
}

/// Order of rows and the names of groups never change an identity.
#[test]
fn equivalent_inventories_have_equal_identities() {
    let mut dice = Dice(7);
    let rows: Vec<&str> = BASE.lines().filter(|l| !l.starts_with('#')).collect();
    for _ in 0..50 {
        let mut body: Vec<&str> = rows[1..].to_vec();
        for i in (1..body.len()).rev() {
            body.swap(i, dice.roll(i as u64 + 1) as usize);
        }
        let text = format!("{}\n{}\n", rows[0], body.join("\n"));
        let (_, o) = compare_as(BASE, &text, false).unwrap();
        assert_eq!(o, diff::Outcome::Identical);
    }
}

/// A decision record names its construction. One that this program does not
/// know is refused, not read as a known one.
#[test]
fn unknown_constructions_are_refused() {
    let plan = small_plan();
    let model = fixture!("profile/model.profile").replace("synthetic-single", "synthetic-laptop");
    let d = decide(BASE, &plan, &model);
    let Ok(d) = d else {
        // The base needs no admission for this; only the record's format is tested.
        let text = "openpar-admission 2\nconstruction 5\n";
        assert!(format::decision(text)
            .unwrap_err()
            .starts_with("E_IDENTITY_CONSTRUCTION"));
        return;
    };
    let other = d.replace("construction 4", "construction 5");
    let e = format::decision(&other).unwrap_err();
    assert!(e.starts_with("E_IDENTITY_CONSTRUCTION"), "{e}");
    assert!(format::decision(&d).is_ok());
    let text = "openpar-admission 2\nconstruction 5\n";
    assert!(format::decision(text)
        .unwrap_err()
        .starts_with("E_IDENTITY_CONSTRUCTION"));
}

/// Defects found earlier, each kept from coming back.
#[test]
fn review_findings_stay_fixed() {
    use diff::Outcome::*;
    // 1. A fact row repeated exactly is one fact, for every source.
    let twice = format!("{BASE}feature vmx yes observed hardware-advertisement\n");
    assert_eq!(outcome(BASE, &twice), Some(Identical));
    // 2. An unknown discovery setting is the same as one not recorded.
    let unknown = BASE.replace(
        "discovery kernel 6.1.0-synthetic",
        "discovery kernel unknown",
    );
    let absent = BASE.replace("discovery kernel 6.1.0-synthetic\n", "");
    assert_eq!(outcome(&unknown, &absent), Some(Identical));
    // 3. A fact whose category changed is a change of provenance in both
    // components, not unknown on one side.
    let moved = BASE.replace(
        "feature vmx yes observed hardware-advertisement",
        "feature vmx yes observed firmware-description",
    );
    let (text, o) = compare_as(BASE, &moved, false).unwrap();
    assert_eq!(o, Different, "{text}");
    assert!(text.contains("change topology fact:vmx moved-out provenance\n"));
    assert!(text.contains("change firmware fact:vmx moved-in provenance\n"));
    // 4. A domain of a core that a side with an incomplete processor list
    // does not show is not removed.
    let domain = "domain failure node:0 core:1 reported\n";
    let with = format!("{BASE}{domain}");
    let without = fixture!("diff/offline.inv")
        .replace("cpu 2 core 1 socket 0 node 0 kind uniform\n", "")
        .replace("cache 1 data 32768 core:1 core:1\n", "")
        .replace("cache 3 unified 4194304 core:0 core:1\n", "")
        .replace("offline 3", "offline 2\noffline 3");
    let (text, _) = compare_as(&with, &without, false).unwrap();
    assert!(
        text.contains("incomparable topology domain:failure:core:1 processor-list-incomplete"),
        "{text}"
    );
    // 5. A runtime observation of the discovery environment meets no need of
    // a profile.
    let model = fixture!("profile/model.profile").replace("synthetic-single", "synthetic-laptop");
    let profile = format!("{model}needs interrupt-remapping-active\n");
    let refused = admission(BASE, &small_plan(), &profile).unwrap_err();
    let codes: Vec<_> = refused.iter().map(|r| r.line.clone()).collect();
    let other = "E_FEATURE_OTHER_SYSTEM feature=interrupt-remapping-active".to_string();
    assert!(codes.contains(&other), "{codes:?}");
    // Reported with the core's own reasons, not instead of them.
    assert!(codes.iter().any(|c| c.starts_with("E_DEVICE_UNCONTAINED")));
}

/// The comparison of two environments: a value that one
/// side does not know, a missing domain or cache row while its member stays,
/// and an aspect that one environment did not observe, are never changes.
#[test]
fn unknown_and_unobserved_are_not_changes() {
    use diff::Outcome::*;
    let unknown = BASE.replace(
        "device 0000:03:00.0 class 020000 parent 0000:00:1c.0 firmware-dma no remapped yes",
        "device 0000:03:00.0 class 020000 parent 0000:00:1c.0 firmware-dma no remapped unknown",
    );
    let (text, o) = compare_as(BASE, &unknown, false).unwrap();
    assert_eq!(o, Incomparable, "{text}");
    assert!(
        text.contains("incomparable operational device:0000:03:00.0:remapped unknown-on-one-side")
    );
    // A fact stated on one side only: unknown on the other, never removed.
    let no_fact = BASE.replace("feature ept yes observed hardware-advertisement\n", "");
    let (text, _) = compare_as(BASE, &no_fact, false).unwrap();
    assert!(
        text.contains("incomparable topology fact:ept unknown-on-one-side"),
        "{text}"
    );
    let no_domain = BASE.replace(
        "domain reset device:0000:03:00.0 device:0000:03:00.0 inferred\n",
        "",
    );
    let (text, _) = compare_as(BASE, &no_domain, false).unwrap();
    assert!(
        text.contains("incomparable topology domain:reset:device:0000:03:00.0 unknown-on-one-side"),
        "{text}"
    );
    let no_cache = BASE.replace("cache 1 data 32768 core:1 core:1\n", "");
    let (text, _) = compare_as(BASE, &no_cache, false).unwrap();
    assert!(
        text.contains("incomparable topology cache:1:data:core:1 unknown-on-one-side"),
        "{text}"
    );
    // Caches that the other environment did not observe at all.
    let unobserved = format!(
        "{}completeness cache-topology not-observed\n",
        BASE.replace("cache 1 data 32768 core:1 core:1\n", "")
    );
    let (text, _) = compare_as(BASE, &unobserved, false).unwrap();
    assert!(
        text.contains("incomparable topology cache:1:data:core:1 not-observed-in-this-environment"),
        "{text}"
    );
    // A removed device still takes its domains with it.
    let (text, _) = compare_as(BASE, fixture!("diff/device-removed.inv"), false).unwrap();
    assert!(
        text.contains("change topology domain:dma:device:0000:04:00.0 removed"),
        "{text}"
    );
}

/// The discovery environment: linux or uefi, and never UEFI as a kernel.
#[test]
fn environments_are_explicit() {
    let codes = |r: Result<String>| -> Vec<String> {
        r.unwrap_err()
            .iter()
            .map(|r| r.line.split(' ').next().unwrap().to_string())
            .collect()
    };
    let linux = format!("{BASE}discovery environment linux\n");
    assert!(assess(&linux, None).is_ok());
    let other = format!("{BASE}discovery environment windows\n");
    assert_eq!(codes(assess(&other, None)), ["E_ENVIRONMENT_UNKNOWN"]);
    // The base has a kernel; firmware is not one.
    let uefi = format!("{BASE}discovery environment uefi\n");
    assert_eq!(codes(assess(&uefi, None)), ["E_FACT_CONTRADICTORY"]);
    // One aspect described twice, differently, contradicts itself.
    let twice = format!("{BASE}completeness memory observed\ncompleteness memory derived\n");
    assert_eq!(codes(assess(&twice, None)), ["E_FACT_CONTRADICTORY"]);
    // Unknown is the same as not recorded: records from before it existed.
    let unknown = format!("{BASE}discovery environment unknown\n");
    assert_eq!(
        compare_as(BASE, &unknown, false).unwrap().1,
        diff::Outcome::Identical
    );
    // Placement needs what it rests on observed; derived is not enough. An
    // inventory that states completeness at all has to state all four
    // aspects: one not stated, or stated unknown, is unknown.
    let lines = |text: &str| match resolve(text, &small_plan()) {
        Ok(_) => vec![],
        Err(reasons) => reasons.into_iter().map(|r| r.line).collect::<Vec<_>>(),
    };
    let derived = format!("{BASE}completeness core-topology derived\n");
    assert_eq!(
        lines(&derived),
        [
            "E_COVERAGE_INSUFFICIENT aspect=processor-enumeration",
            "E_COVERAGE_INSUFFICIENT aspect=core-topology",
            "E_COVERAGE_INSUFFICIENT aspect=smt-topology",
            "E_COVERAGE_INSUFFICIENT aspect=memory",
        ]
    );
    let one = format!("{BASE}completeness core-topology observed\n");
    assert_eq!(lines(&one).len(), 3, "the three not stated");
    let all = |memory: &str| {
        format!(
            "{BASE}completeness processor-enumeration observed\n\
             completeness core-topology observed\ncompleteness smt-topology observed\n\
             completeness memory {memory}\n"
        )
    };
    assert!(resolve(&all("observed"), &small_plan()).is_ok());
    assert_eq!(
        lines(&all("unknown")),
        ["E_COVERAGE_INSUFFICIENT aspect=memory"]
    );
    assert_eq!(
        lines(&all("declared")),
        ["E_COVERAGE_INSUFFICIENT aspect=memory"]
    );
}

/// Derived evidence: a derived feature meets a need only when
/// its rule reproduces it from the inventory's own observations.
#[test]
fn derived_features_need_their_premises() {
    let model = fixture!("profile/model.profile").replace("synthetic-single", "synthetic-laptop");
    let codes = |inv: &str, need: &str| -> Vec<String> {
        let profile = format!("{model}needs {need}\n");
        match admission(inv, &small_plan(), &profile) {
            Ok(_) => vec![],
            Err(r) => r
                .iter()
                .map(|r| r.line.split(' ').next().unwrap().to_string())
                .collect(),
        }
    };
    let derived = format!("{BASE}feature interrupt-remapping yes derived\n");
    assert!(!codes(&derived, "interrupt-remapping").contains(&"E_FEATURE_UNDERIVED".into()));
    // Without the hardware's own statement the rule gives unknown.
    let bare = derived.replace(
        "feature interrupt-remapping-detected yes observed hardware-advertisement\n",
        "",
    );
    assert!(codes(&bare, "interrupt-remapping").contains(&"E_FEATURE_UNDERIVED".into()));
    // A premise that is only declared is no premise.
    let declared = derived.replace(
        "feature interrupt-remapping-detected yes observed hardware-advertisement",
        "feature interrupt-remapping-detected yes declared hardware-advertisement by a on b via c",
    );
    assert!(codes(&declared, "interrupt-remapping").contains(&"E_FEATURE_UNDERIVED".into()));
    // Stated against its own premises: the inventory contradicts itself.
    let against = format!("{BASE}feature interrupt-remapping no derived\n");
    assert_eq!(codes(&against, "vmx"), ["E_FACT_CONTRADICTORY"]);
    // A comparison of sources that the inventory does not hold has no rule.
    assert!(codes(BASE, "checked-memory").contains(&"E_FEATURE_UNDERIVED".into()));
    assert!(!codes(BASE, "vmx").contains(&"E_FEATURE_UNDERIVED".into()));
    // Format 2 keeps its meaning: features there have no source.
    let legacy = fixture!("diff/legacy.inv");
    let profile = format!(
        "{}needs interrupt-remapping\n",
        fixture!("profile/model.profile").replace("synthetic-single", "synthetic-laptop")
    );
    let refused = admission(legacy, &small_plan(), &profile)
        .err()
        .unwrap_or_default();
    assert!(!refused
        .iter()
        .any(|r| r.line.starts_with("E_FEATURE_UNDERIVED")));
}

/// A node or a processor's place on a side that did not observe NUMA or the
/// core topology in full is no change and no removal.
#[test]
fn nodes_and_places_follow_their_aspects() {
    let two = BASE.replacen("\nnode 0\n", "\nnode 0\nnode 1\n", 1);
    let derived = format!("{BASE}completeness numa derived\n");
    let (text, _) = compare_as(&two, &derived, false).unwrap();
    assert!(
        text.contains("incomparable topology node:1 not-observed-in-this-environment"),
        "{text}"
    );
    let moved = BASE.replace(
        "cpu 3 core 1 socket 0 node 0",
        "cpu 3 core 7 socket 0 node 0",
    );
    let derived = format!("{moved}completeness core-topology derived\n");
    let (text, _) = compare_as(BASE, &derived, false).unwrap();
    assert!(
        text.contains("incomparable topology cpu:3 not-observed-in-this-environment"),
        "{text}"
    );
}

/// docs/concepts/evidence.md: firmware that describes no DMA remapping (no DMAR in a complete
/// list of tables) is a firmware description, and nothing more. It never
/// becomes a statement about what the hardware advertises, and admission
/// for hardware stays impossible either way.
#[test]
fn no_dmar_is_no_claim_about_the_hardware() {
    let none = BASE.replace(
        "feature vt-d yes observed firmware-description",
        "feature vt-d no observed firmware-description",
    );
    let report = assess(&none, None).unwrap();
    assert!(
        report.contains(
            "need dma-remapping firmware-description: contradicts, in this category only"
        ),
        "{report}"
    );
    assert!(
        report.contains("need dma-remapping hardware-advertisement: not-observed"),
        "{report}"
    );
    assert!(report.contains(
        "negative vt-d: observed firmware-description only; it says nothing of another category"
    ));
    assert!(report.contains("qualified-for-hardware dma-remapping: no"));
    // The same with the description present: still not qualified.
    let report = assess(BASE, None).unwrap();
    assert!(report.contains("qualified-for-hardware dma-remapping: no"));
    assert!(!report.contains("negative vt-d"));
}
