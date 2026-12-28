// SPDX-License-Identifier: Apache-2.0
//! The guarantees of a validated
//! or admitted plan are the core's, whoever calls it. These tests call the
//! core directly, without the command line, and require it to refuse what
//! no caller may skip: processors not all listed,
//! completeness not observed (stated otherwise, stated unknown or not stated),
//! a needed feature observed only in another system, and a derived feature
//! that its rule does not reproduce.
#[path = "../examples/common/mod.rs"]
mod common;
use common::*;
use openpar_core::capability::*;
use openpar_core::layers::{
    Aspect, Construction, Coverage, Evidence as Seen, Fact, Place, RawLayers, Source,
};
use openpar_core::*;

const SCOPE: Scope = Scope {
    runtime: "r",
    revision: "1",
    configuration: "c",
    platform: "p",
};

struct Layout<'f> {
    construction: Construction,
    processors: Completeness,
    coverage: Vec<(Aspect, Coverage)>,
    facts: Vec<Fact<'f>>,
    legacy: bool,
}

fn observed_all() -> Vec<(Aspect, Coverage)> {
    Aspect::PLACEMENT.map(|a| (a, Coverage::Observed)).to_vec()
}

fn layout(construction: Construction, coverage: Vec<(Aspect, Coverage)>) -> Layout<'static> {
    Layout {
        construction,
        processors: Completeness::Complete,
        coverage,
        facts: vec![],
        legacy: false,
    }
}

/// Builds the example machine with these layers, validates the example plan
/// on it and, if that passes, admits it for simulation with a profile that
/// supports everything and needs `needs`. Returns the grounds, the findings
/// of validation and the refusals of admission, as codes.
fn judge(l: Layout, needs: &[&str]) -> (Option<Grounds>, Vec<String>, Vec<String>) {
    let mut machine = MACHINE;
    let mut raw = machine.raw();
    let mut features: Vec<Feature> = l
        .facts
        .iter()
        .filter(|f| f.is_feature())
        .map(|f| Feature {
            name: f.name,
            state: f.state,
        })
        .collect();
    raw.features = &mut features;
    let inventory = raw.normalize(&mut |f| panic!("{f}")).unwrap();
    let mut facts = l.facts.clone();
    let mut coverage = l.coverage.clone();
    let mut places: Vec<Place> = (0..4)
        .map(|i| Place {
            cpu: CpuId(i),
            die: CpuId(0),
            numbering: None,
        })
        .collect();
    let four = l.construction == Construction::Four;
    let mut by_id = vec![Cpu::default(); 4];
    let raw = RawLayers {
        processors: l.processors,
        facts: &mut facts,
        coverage: &mut coverage,
        construction: l.construction,
        places: if four { &mut places } else { &mut [] },
        by_id: &mut by_id,
        ..RawLayers::default()
    };
    let inventory = inventory.layered(raw, &mut |f| panic!("{f}")).unwrap();
    let inventory = if l.legacy {
        inventory.under_legacy_completeness()
    } else {
        inventory
    };
    let grounds = inventory.grounds();
    let mut wants = EXAMPLE;
    let mut claims = wants.claims();
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let mut found = vec![];
    let mut scratch = vec![None; inventory.origins_needed()];
    let Some(plan) = plan.validate(&inventory, &mut scratch, &mut |f| {
        found.push(f.code().to_string())
    }) else {
        return (Some(grounds), found, vec![]);
    };
    assert!(found.is_empty());
    let supported: Vec<Assertion> = Capability::ALL
        .map(|c| Assertion {
            capability: c,
            support: Support::Supported,
            observations: &[Observation {
                evidence: Evidence::Simulated,
                outcome: Outcome::Passed,
                provenance: Provenance::MODEL,
            }],
        })
        .to_vec();
    let case = Case {
        plan,
        requirements: &[],
        target: SCOPE,
        profile: Profile {
            scope: SCOPE,
            limits: Limits {
                features: needs,
                ..Limits::default()
            },
            assertions: &supported,
        },
        met: &[],
        described: Provenance::DECLARED,
        stage: Stage::Simulation,
    };
    let mut refused = vec![];
    let admitted = admit(case, &mut |r| refused.push(r.code().to_string()));
    assert_eq!(admitted.is_some(), refused.is_empty());
    (Some(grounds), vec![], refused)
}

fn codes(n: usize, code: &str) -> Vec<String> {
    vec![code.to_string(); n]
}

#[test]
fn processors_not_all_listed_are_refused_by_validation_itself() {
    let mut l = layout(Construction::Four, observed_all());
    l.processors = Completeness::Unknown;
    let (_, found, _) = judge(l, &[]);
    assert_eq!(found, ["E_PROCESSORS_INCOMPLETE"]);
}

#[test]
fn completeness_has_to_be_observed_for_all_four_aspects() {
    let (grounds, found, refused) = judge(layout(Construction::Four, observed_all()), &[]);
    assert_eq!(
        (grounds, found, refused),
        (Some(Grounds::Stated), vec![], vec![])
    );
    for aspect in Aspect::PLACEMENT {
        for coverage in [
            Coverage::Declared,
            Coverage::Derived,
            Coverage::Incomplete,
            Coverage::Unsupported,
            Coverage::NotObserved,
        ] {
            let mut all = observed_all();
            all.retain(|c| c.0 != aspect);
            all.push((aspect, coverage));
            let (_, found, _) = judge(layout(Construction::Four, all), &[]);
            assert_eq!(
                found,
                ["E_COVERAGE_INSUFFICIENT"],
                "{aspect:?} {coverage:?}"
            );
        }
        // Not stated: unknown, in either construction, once any aspect is.
        for construction in Construction::ALL {
            let mut all = observed_all();
            all.retain(|c| c.0 != aspect);
            let (_, found, _) = judge(layout(construction, all), &[]);
            assert_eq!(
                found,
                ["E_COVERAGE_INSUFFICIENT"],
                "{aspect:?} {construction:?}"
            );
        }
    }
}

/// Format 4 states completeness; one that states none is refused, unless
/// its user asks for legacy completeness, explicitly, to reproduce results
/// made before completeness was recorded. Format 3 without any statement is
/// a legacy format, and says so.
#[test]
fn stating_nothing_is_legacy_only_where_it_is_identified_as_legacy() {
    let (grounds, found, _) = judge(layout(Construction::Four, vec![]), &[]);
    assert_eq!(grounds, Some(Grounds::Stated));
    assert_eq!(found, codes(4, "E_COVERAGE_INSUFFICIENT"));
    let mut legacy = layout(Construction::Four, vec![]);
    legacy.legacy = true;
    let (grounds, found, _) = judge(legacy, &[]);
    assert_eq!((grounds, found), (Some(Grounds::Legacy), vec![]));
    // Asking for legacy changes nothing for an inventory that states any.
    let mut partial = layout(
        Construction::Four,
        vec![(Aspect::Memory, Coverage::Observed)],
    );
    partial.legacy = true;
    let (grounds, found, _) = judge(partial, &[]);
    assert_eq!(grounds, Some(Grounds::Stated));
    assert_eq!(found, codes(3, "E_COVERAGE_INSUFFICIENT"));
    let (grounds, found, _) = judge(layout(Construction::Three, vec![]), &[]);
    assert_eq!((grounds, found), (Some(Grounds::Legacy), vec![]));
}

#[test]
fn a_need_observed_only_in_the_discovery_environment_is_refused_by_admission() {
    let mut l = layout(Construction::Four, observed_all());
    l.facts = vec![Fact {
        name: "vmx",
        state: Known::Yes,
        source: Source::Observed(Seen::RuntimeObservation),
    }];
    let (_, found, refused) = judge(l, &["vmx"]);
    assert!(found.is_empty());
    assert_eq!(refused, ["E_FEATURE_OTHER_SYSTEM"]);
}

fn agree(premises: &[(&'static str, Seen)], state: Known) -> Vec<String> {
    let mut l = layout(Construction::Four, observed_all());
    l.facts = premises
        .iter()
        .map(|&(name, about)| Fact {
            name,
            state: Known::Yes,
            source: Source::Observed(about),
        })
        .collect();
    l.facts.push(Fact {
        name: "interrupt-remapping-sources-agree",
        state,
        source: Source::Derived,
    });
    judge(l, &["interrupt-remapping-sources-agree"]).2
}

/// Agreement needs something to agree. From no premises, or from
/// the firmware's description alone, it is not reproduced, so it cannot meet
/// a need; from the firmware and another source it is.
#[test]
fn agreement_from_no_premises_does_not_meet_a_need() {
    assert_eq!(agree(&[], Known::Yes), ["E_FEATURE_UNDERIVED"]);
    let firmware = ("interrupt-remapping-advertised", Seen::FirmwareDescription);
    let unit = ("interrupt-remapping-detected", Seen::HardwareAdvertisement);
    assert_eq!(agree(&[firmware], Known::Yes), ["E_FEATURE_UNDERIVED"]);
    assert_eq!(agree(&[unit], Known::Yes), ["E_FEATURE_UNDERIVED"]);
    assert!(agree(&[firmware, unit], Known::Yes).is_empty());
}

/// Layers are checked against one inventory and stay with it.
#[test]
fn layers_belong_to_the_inventory_they_were_checked_against() {
    let mut machine = MACHINE;
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    assert!(inventory.layers().is_none());
    assert_eq!(inventory.grounds(), Grounds::Legacy);
    let mut out = String::new();
    assert!(inventory
        .component(layers::Component::Topology, &mut out)
        .is_err());
    let inventory = inventory
        .layered(RawLayers::default(), &mut |f| panic!("{f}"))
        .unwrap();
    assert!(inventory.layers().is_some());
    assert!(
        inventory
            .layered(RawLayers::default(), &mut |_| {})
            .is_none(),
        "layers cannot be replaced"
    );
}
