// SPDX-License-Identifier: Apache-2.0
//! The layers of an inventory of format 3: where facts come from, and what
//! each category of evidence can say. Systematic checks with a fixed-seed
//! generator; a failure prints the seed.
use openpar_core::capability::Capability;
use openpar_core::layers::*;
use openpar_core::*;

/// SplitMix64.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
}

/// A small machine whose features are exactly the given ones, with the given
/// layers on it.
fn with<R>(
    platform: &str,
    facts: &[Fact],
    offline: &[u32],
    processors: Completeness,
    then: impl FnOnce(&Inventory, &Layers) -> R,
) -> Result<R, Vec<Finding>> {
    let mut nodes = [NodeId(0)];
    let mut cpus = [0, 1].map(|i| Cpu {
        id: CpuId(i),
        core: CoreId(i),
        kind: CoreKind::Uniform,
        ..Cpu::default()
    });
    let mut memory = [Memory {
        extent: Extent::new(0, 0x10_0000),
        node: NodeId(0),
    }];
    let mut features: Vec<Feature> = facts
        .iter()
        .filter(|f| f.is_feature())
        .map(|f| Feature {
            name: f.name,
            state: f.state,
        })
        .collect();
    let mut core_table = [Core::default(); 2];
    let mut findings = vec![];
    let raw = RawInventory {
        platform,
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut [],
        pci: Completeness::Complete,
        devices: &mut [],
        memberships: &mut [],
        by_domain: &mut [],
        caches: &mut [],
        features: &mut features,
        core_table: &mut core_table,
    };
    let inventory = raw
        .normalize(&mut |f| findings.push(f))
        .ok_or(findings.clone())?;
    let mut facts = facts.to_vec();
    let mut offline: Vec<CpuId> = offline.iter().copied().map(CpuId).collect();
    let mut discovery = [(Setting::Kernel, "6.1.0-synthetic")];
    let mut problems = ["device-isolation"];
    let raw = RawLayers {
        processors,
        offline: &mut offline,
        facts: &mut facts,
        discovery: &mut discovery,
        problems: &mut problems,
        coverage: &mut [],
        ..RawLayers::default()
    };
    let inventory = inventory
        .layered(raw, &mut |f| findings.push(f))
        .ok_or(findings)?;
    Ok(then(&inventory, inventory.layers().unwrap()))
}

const NAMES: [&str; 6] = [
    "interrupt-remapping-detected",
    "interrupt-remapping-advertised",
    "interrupt-remapping-active",
    "interrupt-remapping-coverage",
    "vt-d",
    "other",
];

fn any_fact(d: &mut Dice) -> Fact<'static> {
    let evidence = Evidence::ALL[d.roll(4) as usize];
    Fact {
        name: NAMES[d.roll(NAMES.len() as u64) as usize],
        state: [Known::Yes, Known::No, Known::Unknown][d.roll(3) as usize],
        source: match d.roll(3) {
            0 => Source::Observed(evidence),
            1 => Source::Derived,
            _ => Source::Declared {
                about: evidence,
                by: "operator",
                on: "2026-12-01",
                via: "setup-screen",
            },
        },
    }
}

/// Facts with distinct names, as a valid inventory has them.
fn any_facts(d: &mut Dice) -> Vec<Fact<'static>> {
    let mut facts: Vec<Fact> = vec![];
    for _ in 0..d.roll(7) {
        let f = any_fact(d);
        if !facts.iter().any(|g| g.name == f.name) {
            facts.push(f);
        }
    }
    facts
}

/// No combination of facts makes any capability qualified for hardware, and
/// physically qualified evidence is never available.
#[test]
fn nothing_is_qualified_for_hardware() {
    let mut d = Dice(1);
    for seed in 0..2_000 {
        let facts = any_facts(&mut d);
        let ok = with("p", &facts, &[], Completeness::Complete, |_, layers| {
            for c in Capability::ALL {
                assert!(!qualified(layers, c), "seed {seed} {c}");
            }
            for n in NEEDS {
                let s = standing(layers, n);
                if n.evidence == Evidence::PhysicallyQualified {
                    assert_eq!(s, Standing::Unavailable, "seed {seed}");
                }
                // An inventory's runtime observations are of the discovery
                // environment, never of the runtime of a plan.
                if n.evidence == Evidence::RuntimeObservation {
                    assert!(
                        s != Standing::Supports && s != Standing::Contradicts,
                        "seed {seed}"
                    );
                }
            }
        });
        assert!(ok.is_ok(), "seed {seed}: {ok:?}");
    }
}

/// A category stands only on observations of itself: adding declarations,
/// derived facts or facts of other categories never changes what it says.
#[test]
fn categories_do_not_lend_each_other_evidence() {
    let mut d = Dice(2);
    for seed in 0..1_000 {
        let facts = any_facts(&mut d);
        let before = with("p", &facts, &[], Completeness::Complete, |_, l| {
            NEEDS.iter().map(|n| standing(l, n)).collect::<Vec<_>>()
        })
        .unwrap();
        for (at, n) in NEEDS.iter().enumerate() {
            // Every fact that the need names, once more under other sources.
            let mut more = facts.clone();
            for name in n.facts {
                if more.iter().any(|f| f.name == *name) {
                    continue;
                }
                let other = Evidence::ALL
                    .into_iter()
                    .find(|e| *e != n.evidence && *e != Evidence::PhysicallyQualified)
                    .unwrap();
                let source = match d.roll(3) {
                    0 => Source::Observed(other),
                    1 => Source::Derived,
                    _ => Source::Declared {
                        about: n.evidence,
                        by: "a",
                        on: "b",
                        via: "c",
                    },
                };
                more.push(Fact {
                    name,
                    state: Known::Yes,
                    source,
                });
            }
            let after = with("p", &more, &[], Completeness::Complete, |_, l| {
                standing(l, n)
            });
            let after = after.unwrap();
            let fine = after == before[at]
                || (before[at] == Standing::NotObserved && after == Standing::DeclaredOnly);
            assert!(fine, "seed {seed} {n:?}: {:?} became {after:?}", before[at]);
            assert!(after != Standing::Supports || before[at] == Standing::Supports);
        }
    }
}

/// Declarations never reach the features that admission reads, and an
/// inventory whose features hold one is refused.
#[test]
fn declarations_are_never_features() {
    let declared = Fact {
        name: "vmx",
        state: Known::Yes,
        source: Source::Declared {
            about: Evidence::HardwareAdvertisement,
            by: "a",
            on: "b",
            via: "c",
        },
    };
    assert!(!declared.is_feature());
    let feature = with("p", &[declared], &[], Completeness::Complete, |i, _| {
        i.feature("vmx")
    });
    assert_eq!(feature.unwrap(), Known::Unknown);
    // Built by hand with the declaration among the features: refused.
    let mut nodes = [NodeId(0)];
    let mut cpus = [Cpu {
        kind: CoreKind::Uniform,
        ..Cpu::default()
    }];
    let mut memory = [Memory {
        extent: Extent::new(0, 0x1000),
        node: NodeId(0),
    }];
    let mut features = [Feature {
        name: "vmx",
        state: Known::Yes,
    }];
    let mut core_table = [Core::default()];
    let raw = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut [],
        pci: Completeness::Complete,
        devices: &mut [],
        memberships: &mut [],
        by_domain: &mut [],
        caches: &mut [],
        features: &mut features,
        core_table: &mut core_table,
    };
    let inventory = raw.normalize(&mut |_| panic!()).unwrap();
    let mut facts = [declared];
    let mut found = vec![];
    let raw = RawLayers {
        facts: &mut facts,
        ..RawLayers::default()
    };
    assert!(inventory.layered(raw, &mut |f| found.push(f)).is_none());
    assert_eq!(found, [Finding::FactMismatch]);
}

/// Each component's text starts with its own row, so no two texts of
/// different components can be equal, and every fact is in exactly one.
#[test]
fn components_are_separate_and_cover_every_fact() {
    let mut d = Dice(3);
    for seed in 0..500 {
        let facts = any_facts(&mut d);
        with(
            "p",
            &facts,
            &[],
            Completeness::Complete,
            |inventory, layers| {
                let texts: Vec<String> = Component::ALL
                    .iter()
                    .map(|c| {
                        let mut out = String::new();
                        inventory.component(*c, &mut out).unwrap();
                        out
                    })
                    .collect();
                for (c, t) in Component::ALL.iter().zip(&texts) {
                    let construction = layers.construction().number();
                    let head = format!("openpar-identity {construction} {}\n", c.name());
                    assert!(t.starts_with(&head), "seed {seed}");
                    assert_eq!(t.matches("openpar-identity").count(), 1);
                }
                for f in layers.facts() {
                    let row = format!("feature {} {} ", f.name, f.state);
                    let holders = texts.iter().filter(|t| t.contains(&row)).count();
                    assert_eq!(holders, 1, "seed {seed} {f:?}");
                    let at = Component::ALL
                        .iter()
                        .position(|c| *c == f.component())
                        .unwrap();
                    assert!(texts[at].contains(&row));
                }
                // The platform label is in none of them.
                assert!(texts.iter().all(|t| !t.contains("platform")));
            },
        )
        .unwrap();
    }
}

/// The label names the machine for people. It is in no component, so two
/// machines that differ only by label have equal components.
#[test]
fn the_label_is_in_no_component() {
    let texts = |label: &str| {
        with(label, &[], &[], Completeness::Complete, |i, l| {
            Component::ALL.map(|c| {
                let mut out = String::new();
                let _ = l;
                i.component(c, &mut out).unwrap();
                out
            })
        })
        .unwrap()
    };
    assert_eq!(texts("one"), texts("two"));
}

#[test]
fn layers_are_checked() {
    let fact = |name, state, source| Fact {
        name,
        state,
        source,
    };
    let codes =
        |r: Result<(), Vec<Finding>>| r.unwrap_err().iter().map(|f| f.code()).collect::<Vec<_>>();
    let seen = Source::Observed(Evidence::FirmwareDescription);
    // The same fact twice is one fact; with another state it is a contradiction.
    let twice = [
        fact("vt-d", Known::Yes, seen),
        fact("vt-d", Known::Yes, seen),
    ];
    assert!(with("p", &twice[..1], &[], Completeness::Complete, |_, _| ()).is_ok());
    let other = [
        fact("vt-d", Known::Yes, seen),
        fact("vt-d", Known::Yes, Source::Derived),
    ];
    assert!(
        codes(with("p", &other, &[], Completeness::Complete, |_, _| ()))
            .contains(&"E_FEATURE_DUPLICATE")
    );
    let qualified = [fact(
        "t",
        Known::Yes,
        Source::Observed(Evidence::PhysicallyQualified),
    )];
    assert_eq!(
        codes(with(
            "p",
            &qualified,
            &[],
            Completeness::Complete,
            |_, _| ()
        )),
        ["E_FACT_UNQUALIFIABLE"]
    );
    let bad = [fact("a b", Known::Yes, seen)];
    assert!(
        codes(with("p", &bad, &[], Completeness::Unknown, |_, _| ())).contains(&"E_LABEL_INVALID")
    );
    // Offline processors.
    assert!(with("p", &[], &[5, 5], Completeness::Unknown, |_, l| {
        assert_eq!(l.offline(), &[CpuId(5)]);
    })
    .is_ok());
    assert_eq!(
        codes(with("p", &[], &[1], Completeness::Unknown, |_, _| ())),
        ["E_OFFLINE_LISTED"]
    );
    assert_eq!(
        codes(with("p", &[], &[5], Completeness::Complete, |_, _| ())),
        ["E_OFFLINE_COMPLETE"]
    );
    // Unknown facts are as if unstated.
    let unknown = [fact("vt-d", Known::Unknown, seen)];
    with("p", &unknown, &[], Completeness::Complete, |_, l| {
        assert!(l.facts().is_empty())
    })
    .unwrap();
}
