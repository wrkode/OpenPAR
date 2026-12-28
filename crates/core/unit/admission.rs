// SPDX-License-Identifier: Apache-2.0
//! Admission rules. Only evidence of the right kind, for the right scope,
//! with every condition met, lets a plan through.
#[path = "../examples/common/mod.rs"]
mod common;
use common::*;
use openpar_core::capability::*;
use openpar_core::*;

const SCOPE: Scope = Scope {
    runtime: "r",
    revision: "1",
    configuration: "c",
    platform: "p",
};
/// The only record that counts for hardware. Only these tests can make one,
/// because they are part of the crate and built with `cfg(test)`.
const TRIAL: Provenance = Provenance {
    origin: Origin::Laboratory,
    integrity: Integrity::Authenticated(Authentication::FOR_TESTS),
    applies: Applicability::ThisPlatform,
    freshness: Freshness::Current,
};
const PASSED: &[Observation] = &[seen(Evidence::Simulated, Outcome::Passed)];

const fn seen(evidence: Evidence, outcome: Outcome) -> Observation {
    let provenance = match evidence {
        Evidence::HardwareObserved => TRIAL,
        Evidence::Simulated => Provenance::MODEL,
        _ => Provenance::DECLARED,
    };
    Observation {
        evidence,
        outcome,
        provenance,
    }
}
fn says<'a>(
    capability: Capability,
    support: Support<'a>,
    observations: &'a [Observation],
) -> Assertion<'a> {
    Assertion {
        capability,
        support,
        observations,
    }
}
fn all_supported<'a>() -> Vec<Assertion<'a>> {
    Capability::ALL
        .map(|c| says(c, Support::Supported, PASSED))
        .to_vec()
}
fn part(id: u32) -> Subject {
    Subject::Holder(Holder::Partition(id))
}

fn run(
    assertions: &[Assertion],
    requirements: &[Requirement],
    met: &[Met],
    stage: Stage,
    target: Scope,
) -> Vec<String> {
    let mut machine = MACHINE;
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    let mut wants = EXAMPLE;
    let mut claims = wants.claims();
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let plan = plan
        .validate(
            &inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| panic!("{f}"),
        )
        .unwrap();
    let mut refusals = vec![];
    let case = Case {
        plan,
        requirements,
        target,
        profile: Profile {
            scope: SCOPE,
            limits: Limits::default(),
            assertions,
        },
        met,
        described: TRIAL,
        stage,
    };
    let admitted = admit(case, &mut |r| refusals.push(r.to_string()));
    assert_eq!(admitted.is_some(), refusals.is_empty());
    if let Some(a) = admitted {
        assert_eq!(a.stage(), stage);
        assert_eq!(*a.scope(), target);
        assert_eq!(a.requirements(), requirements);
    }
    refusals
}
fn simple(assertions: &[Assertion], requirements: &[Requirement]) -> Vec<String> {
    run(assertions, requirements, &[], Stage::Simulation, SCOPE)
}
fn need(capability: Capability, subject: Subject) -> Requirement {
    Requirement {
        capability,
        subject,
    }
}
/// Replaces what the profile says about one capability.
fn with<'a>(a: Assertion<'a>) -> Vec<Assertion<'a>> {
    let mut all = all_supported();
    all.retain(|o| o.capability != a.capability);
    all.push(a);
    all
}

#[test]
fn everything_supported_is_admitted() {
    let all: Vec<_> = Capability::ALL
        .iter()
        .flat_map(|&c| {
            [
                need(c, part(1)),
                need(c, part(2)),
                need(c, Subject::Platform),
            ]
        })
        .collect();
    assert!(simple(&all_supported(), &all).is_empty());
}
#[test]
fn every_capability_blocks_when_unsupported_unknown_or_unmentioned() {
    for c in Capability::ALL {
        let r = [need(c, part(1))];
        let hits = |refusals: Vec<String>, code: &str| {
            assert!(!refusals.is_empty(), "{c}");
            assert!(refusals.iter().all(|r| r.starts_with(code)), "{refusals:?}");
        };
        hits(
            simple(&with(says(c, Support::Unsupported, PASSED)), &r),
            "E_CAPABILITY_UNSUPPORTED",
        );
        hits(
            simple(&with(says(c, Support::Unknown, PASSED)), &r),
            "E_CAPABILITY_UNKNOWN",
        );
        let mut silent = all_supported();
        silent.retain(|a| a.capability != c);
        hits(simple(&silent, &r), "E_CAPABILITY_UNKNOWN");
    }
}
#[test]
fn baseline_applies_to_every_partition_without_being_asked() {
    for c in Capability::BASELINE {
        let refusals = simple(&with(says(c, Support::Unknown, PASSED)), &[]);
        assert_eq!(
            refusals,
            [1, 2].map(|n| format!(
                "E_CAPABILITY_UNKNOWN capability={c} subject=partition:{n} because=baseline"
            ))
        );
    }
    let other = Capability::GuestReboot;
    assert!(simple(&with(says(other, Support::Unknown, &[])), &[]).is_empty());
}
/// The rule that matters most: a build is never evidence that anything works.
#[test]
fn evidence_kinds_per_stage() {
    let c = Capability::OperatorRelaunch;
    let r = [need(c, part(1))];
    let hw = [seen(Evidence::HardwareObserved, Outcome::Passed)];
    let base: Vec<_> = Capability::ALL
        .map(|c| says(c, Support::Supported, &hw))
        .to_vec();
    for stage in [Stage::Simulation, Stage::Hardware] {
        for e in Evidence::ALL {
            let o = [seen(e, Outcome::Passed)];
            let mut profile = base.clone();
            profile.retain(|a| a.capability != c);
            profile.push(says(c, Support::Supported, &o));
            let enough = match stage {
                Stage::Simulation => [Evidence::Simulated, Evidence::HardwareObserved].contains(&e),
                Stage::Hardware => e == Evidence::HardwareObserved,
            };
            let refusals = run(&profile, &r, &[], stage, SCOPE);
            assert_eq!(refusals.is_empty(), enough, "{e:?} {stage:?}");
            assert_eq!(stage.accepts(e), enough);
            assert!(!stage.accepts(Evidence::Built));
        }
    }
    // Weak kinds do not add up.
    let many = [
        Evidence::Documented,
        Evidence::SourceReviewed,
        Evidence::Built,
        Evidence::Simulated,
    ]
    .map(|e| seen(e, Outcome::Passed));
    let mut profile = base;
    profile.retain(|a| a.capability != c);
    profile.push(says(c, Support::Supported, &many));
    assert_eq!(
        run(&profile, &r, &[], Stage::Hardware, SCOPE),
        ["E_EVIDENCE_INSUFFICIENT capability=operator-relaunch subject=partition:1 because=requested stage=hardware"]
    );
}
#[test]
fn failures_block_and_inconclusive_never_counts() {
    let c = Capability::FaultContainment;
    let r = [need(c, part(2))];
    let failed = [
        seen(Evidence::Simulated, Outcome::Passed),
        seen(Evidence::SourceReviewed, Outcome::Failed),
    ];
    assert_eq!(
        simple(&with(says(c, Support::Supported, &failed)), &r),
        ["E_OBSERVED_FAILURE capability=fault-containment subject=partition:2 because=requested evidence=source-reviewed"]
    );
    let vague = [seen(Evidence::Simulated, Outcome::Inconclusive)];
    assert_eq!(
        simple(&with(says(c, Support::Supported, &vague)), &r),
        ["E_EVIDENCE_INSUFFICIENT capability=fault-containment subject=partition:2 because=requested stage=simulation"]
    );
    let both = [
        seen(Evidence::Simulated, Outcome::Inconclusive),
        seen(Evidence::Simulated, Outcome::Passed),
    ];
    assert!(simple(&with(says(c, Support::Supported, &both)), &r).is_empty());
}
#[test]
fn conditions_are_checked_per_subject() {
    let c = Capability::PrivateMemory;
    let profile = with(says(c, Support::Conditional(&["a", "b"]), PASSED));
    let met = |n, condition| Met {
        subject: part(n),
        condition,
        trust: Trust::Assumed,
    };
    let some = [met(1, "a"), met(1, "b"), met(2, "a")];
    assert_eq!(
        run(&profile, &[], &some, Stage::Simulation, SCOPE),
        ["E_CONDITION_UNMET capability=private-memory subject=partition:2 because=baseline condition=b"]
    );
    let all = [some[0], some[1], some[2], met(2, "b")];
    assert!(run(&profile, &[], &all, Stage::Simulation, SCOPE).is_empty());
    // An assumption is enough for a simulation and never for hardware.
    let hw = [seen(Evidence::HardwareObserved, Outcome::Passed)];
    let mut profile = Capability::ALL.map(|c| says(c, Support::Supported, &hw));
    for a in profile.iter_mut().filter(|a| a.capability == c) {
        a.support = Support::Conditional(&["a", "b"]);
    }
    let refused = run(&profile, &[], &all, Stage::Hardware, SCOPE);
    assert_eq!(refused.len(), 4);
    assert!(refused.iter().all(|r| r.starts_with("E_CONDITION_UNMET")));
    let verified = all.map(|m| Met {
        trust: Trust::Verified,
        ..m
    });
    assert!(run(&profile, &[], &verified, Stage::Hardware, SCOPE).is_empty());
    let empty = with(says(c, Support::Conditional(&[]), PASSED));
    assert_eq!(simple(&empty, &[]).len(), 2);
    assert!(simple(&empty, &[])[0].starts_with("E_CONDITION_MISSING"));
}
#[test]
fn scope_must_match_exactly() {
    for changed in [
        Scope {
            runtime: "x",
            ..SCOPE
        },
        Scope {
            revision: "2",
            ..SCOPE
        },
        Scope {
            configuration: "x",
            ..SCOPE
        },
        Scope {
            platform: "x",
            ..SCOPE
        },
    ] {
        let refusals = run(&all_supported(), &[], &[], Stage::Simulation, changed);
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].starts_with("E_SCOPE_MISMATCH"));
    }
}
/// A profile and target that agree with each other, but not with the machine
/// that the plan was checked against.
#[test]
fn the_inventory_decides_the_platform() {
    let mut machine = MACHINE;
    let mut raw = machine.raw();
    raw.platform = "other";
    let inventory = raw.normalize(&mut |f| panic!("{f}")).unwrap();
    let mut wants = EXAMPLE;
    let mut claims = wants.claims();
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let plan = plan
        .validate(
            &inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| panic!("{f}"),
        )
        .unwrap();
    let assertions = all_supported();
    let case = Case {
        plan,
        requirements: &[],
        target: SCOPE,
        profile: Profile {
            scope: SCOPE,
            limits: Limits::default(),
            assertions: &assertions,
        },
        met: &[],
        described: TRIAL,
        stage: Stage::Simulation,
    };
    let mut refusals = vec![];
    assert!(admit(case, &mut |r| refusals.push(r.to_string())).is_none());
    assert_eq!(
        refusals,
        ["E_SCOPE_MISMATCH wanted=r@1/c/other found=r@1/c/p"]
    );
}
#[test]
fn odd_questions_are_refused() {
    for subject in [part(9), Subject::Holder(Holder::Monitor)] {
        let refusals = simple(&all_supported(), &[need(Capability::GuestReboot, subject)]);
        assert_eq!(
            refusals,
            [format!(
                "E_SUBJECT_UNKNOWN capability=guest-reboot subject={subject}"
            )]
        );
    }
    let mut twice = all_supported();
    twice.push(says(Capability::DmaRemapping, Support::Unsupported, &[]));
    assert_eq!(
        simple(&twice, &[]),
        ["E_ASSERTION_DUPLICATE capability=dma-remapping"]
    );
}
#[test]
fn order_of_inputs_does_not_show() {
    let mut r = vec![
        need(Capability::GuestReboot, part(2)),
        need(Capability::DmaRemapping, part(1)),
        need(Capability::HostIndependence, Subject::Platform),
        need(Capability::GuestReboot, part(9)),
        need(Capability::DmaRemapping, part(8)),
    ];
    let mut profile: Vec<_> = Capability::ALL
        .map(|c| says(c, Support::Unsupported, &[]))
        .to_vec();
    let first = simple(&profile, &r);
    r.reverse();
    r.push(r[0]);
    profile.reverse();
    assert_eq!(simple(&profile, &r), first);
    assert_eq!(first.len(), 9);
}

// --- devices, limits and features ---

#[derive(Clone, Copy)]
struct Setup {
    pci: Completeness,
    /// DMA domain of the card. Nothing means that the row is missing.
    dma: Option<Domain>,
    remapped: Known,
    basis: Basis,
    with_card: bool,
    owned: bool,
    limits: (Option<u64>, Option<u64>),
    needs: &'static [&'static str],
    stage: Stage,
}
const SETUP: Setup = Setup {
    pci: Completeness::Complete,
    dma: Some(Domain::Label(0)),
    remapped: Known::Yes,
    basis: Basis::Observed,
    with_card: true,
    owned: true,
    limits: (None, None),
    needs: &[],
    stage: Stage::Simulation,
};
const CARD: PciAddress = PciAddress::new(0, 1, 0, 0);

fn with_devices(setup: &Setup, support: impl Fn(Capability) -> Support<'static>) -> Vec<String> {
    let mut machine = MACHINE;
    let mut raw = machine.raw();
    let mut devices = [Device {
        address: CARD,
        class: 0x02_0000,
        firmware_dma: Known::No,
        remapped: setup.remapped,
        ..Device::default()
    }];
    let mut domains = DomainKind::ISOLATION.map(|kind| Membership {
        kind,
        resource: Resource::Device(CARD),
        domain: match kind {
            DomainKind::Dma => setup.dma.unwrap_or(Domain::Unknown),
            _ => Domain::Label(0),
        },
        basis: setup.basis,
    });
    let mut scratch = domains;
    let mut features = [
        Feature {
            name: "there",
            state: Known::Yes,
        },
        Feature {
            name: "gone",
            state: Known::No,
        },
    ];
    raw.pci = setup.pci;
    raw.features = &mut features;
    if setup.with_card {
        raw.devices = &mut devices;
        raw.memberships = &mut domains;
        raw.by_domain = &mut scratch;
    }
    let inventory = raw.normalize(&mut |f| panic!("{f}")).unwrap();
    let mut example = EXAMPLE;
    let mut owned = [CARD];
    let count = usize::from(setup.with_card && setup.owned);
    let [monitor, _, second] = example.claims();
    let mut cores = [CoreId(1)];
    let mut memory = [Extent::new(0x400_0000, 0x4000_0000)];
    let first = Claim::new(
        Holder::Partition(1),
        &mut cores,
        &mut memory,
        &mut owned[..count],
        Wants::default(),
    );
    let mut claims = [monitor, first, second];
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let plan = plan
        .validate(
            &inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| panic!("{f}"),
        )
        .unwrap();
    let hardware = [seen(Evidence::HardwareObserved, Outcome::Passed)];
    let assertions = Capability::ALL.map(|c| says(c, support(c), &hardware));
    let case = Case {
        plan,
        requirements: &[],
        target: SCOPE,
        profile: Profile {
            scope: SCOPE,
            limits: Limits {
                processors: setup.limits.0,
                segments: setup.limits.1,
                features: setup.needs,
            },
            assertions: &assertions,
        },
        met: &[],
        described: TRIAL,
        stage: setup.stage,
    };
    let mut refusals = vec![];
    let _ = admit(case, &mut |r| refusals.push(r.to_string()));
    refusals
}
fn all_fine(_: Capability) -> Support<'static> {
    Support::Supported
}

/// Nobody has to ask. Owning a device is enough.
#[test]
fn a_device_brings_its_own_requirements() {
    assert!(with_devices(&SETUP, all_fine).is_empty());
    for c in Capability::FOR_DEVICES {
        let without = |x| {
            if x == c {
                Support::Unknown
            } else {
                Support::Supported
            }
        };
        let refused = with_devices(&SETUP, without);
        let own =
            format!("E_CAPABILITY_UNKNOWN capability={c} subject=partition:1 because=owns-device");
        assert!(refused.contains(&own), "{refused:?}");
        assert!(!refused.iter().any(|r| r.contains("partition:2")));
    }
}
/// A card that nobody owns can still write to memory.
#[test]
fn devices_need_dma_remapping_even_if_nobody_owns_them() {
    let no_dma = |x| {
        if x == Capability::DmaRemapping {
            Support::Unsupported
        } else {
            Support::Supported
        }
    };
    let platform =
        ["E_CAPABILITY_UNSUPPORTED capability=dma-remapping subject=platform because=devices-present"];
    let unowned = Setup {
        owned: false,
        ..SETUP
    };
    assert_eq!(with_devices(&unowned, no_dma), platform);
    // An incomplete list may hide such a card.
    let hidden = Setup {
        with_card: false,
        pci: Completeness::Unknown,
        ..SETUP
    };
    assert_eq!(
        with_devices(&hidden, no_dma),
        ["E_DEVICES_UNLISTED", platform[0]]
    );
    let no_interrupts = |x| match x {
        Capability::InterruptRemapping => Support::Unsupported,
        _ => Support::Supported,
    };
    assert_eq!(
        with_devices(&unowned, no_interrupts),
        ["E_CAPABILITY_UNSUPPORTED capability=interrupt-remapping subject=platform because=devices-present"]
    );
    let none = Setup {
        with_card: false,
        ..SETUP
    };
    assert!(with_devices(&none, no_dma).is_empty());
}
/// The hardware has to be able to stop a device that no partition owns. What the
/// runtime can do in general does not help if no remapping unit covers it.
#[test]
fn a_device_without_a_boundary_blocks_everybody() {
    let free = Setup {
        owned: false,
        ..SETUP
    };
    assert!(with_devices(&free, all_fine).is_empty());
    for (dma, contained) in [(Some(Domain::Unisolated), "no"), (None, "unknown")] {
        let found = with_devices(&Setup { dma, ..free }, all_fine);
        let want =
            format!("E_DEVICE_UNCONTAINED device=0000:01:00.0 kind=dma contained={contained}");
        assert_eq!(found, [want]);
    }
    for (remapped, contained) in [(Known::No, "no"), (Known::Unknown, "unknown")] {
        let found = with_devices(&Setup { remapped, ..free }, all_fine);
        let want = format!(
            "E_DEVICE_UNCONTAINED device=0000:01:00.0 kind=interrupt contained={contained}"
        );
        assert_eq!(found, [want]);
    }
    // Owning the device does not filter its interrupts.
    for remapped in [Known::No, Known::Unknown] {
        let found = with_devices(&Setup { remapped, ..SETUP }, all_fine);
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("E_DEVICE_UNCONTAINED"));
    }
    // On hardware a guess is not a boundary.
    let guess = Setup {
        basis: Basis::Inferred,
        stage: Stage::Hardware,
        ..free
    };
    assert_eq!(with_devices(&guess, all_fine).len(), 1);
    let open = Setup {
        pci: Completeness::Unknown,
        with_card: false,
        ..SETUP
    };
    assert_eq!(with_devices(&open, all_fine), ["E_DEVICES_UNLISTED"]);
}
#[test]
fn a_feature_is_stated_once() {
    let check = |other| {
        let mut machine = MACHINE;
        let mut raw = machine.raw();
        let state = |state| Feature { name: "f", state };
        let mut features = [state(Known::Yes), state(other)];
        raw.features = &mut features;
        let mut found = vec![];
        let seen = raw.normalize(&mut |f| found.push(f.code()));
        (seen.map(|i| i.features().len()), found)
    };
    assert_eq!(check(Known::No), (None, vec!["E_FEATURE_DUPLICATE"]));
    // To say nothing is no contradiction, and leaves no trace.
    assert_eq!(check(Known::Unknown), (Some(1), vec![]));
}
#[test]
fn hardware_needs_an_observed_reset() {
    let run = |basis, stage| {
        with_devices(
            &Setup {
                basis,
                stage,
                ..SETUP
            },
            all_fine,
        )
    };
    for basis in [Basis::Inferred, Basis::Reported, Basis::Observed] {
        assert!(run(basis, Stage::Simulation).is_empty());
    }
    assert!(run(Basis::Observed, Stage::Hardware).is_empty());
    assert_eq!(
        run(Basis::Reported, Stage::Hardware),
        ["E_BASIS_TOO_WEAK holder=partition:1 device=0000:01:00.0 kind=reset found=reported wanted=observed"]
    );
    assert_eq!(run(Basis::Inferred, Stage::Hardware).len(), 3);
}
#[test]
fn runtime_limits_and_features() {
    let limited = |processors, segments| {
        let limits = (processors, segments);
        with_devices(&Setup { limits, ..SETUP }, all_fine)
    };
    assert!(limited(Some(4), Some(1)).is_empty());
    assert_eq!(
        limited(Some(3), Some(0)),
        [
            "E_LIMIT_EXCEEDED limit=processors allowed=3 found=4",
            "E_LIMIT_EXCEEDED limit=segments allowed=0 found=1"
        ]
    );
    let needs = &["there", "gone", "unheard-of"];
    assert_eq!(
        with_devices(&Setup { needs, ..SETUP }, all_fine),
        [
            "E_FEATURE_ABSENT feature=gone",
            "E_FEATURE_UNKNOWN feature=unheard-of"
        ]
    );
}
#[test]
fn every_refusal_can_be_explained() {
    let refusal = Refusal::Unsupported {
        requirement: need(Capability::GuestReboot, part(3)),
        cause: Cause::Requested,
    };
    let d = refusal.details();
    assert_eq!(d.code, "E_CAPABILITY_UNSUPPORTED");
    assert_eq!(d.holder, Some(Holder::Partition(3)));
    assert_eq!(d.capability, Some(Capability::GuestReboot));
    let weak = Refusal::BasisTooWeak {
        holder: Holder::Partition(1),
        device: CARD,
        kind: DomainKind::Reset,
        found: Basis::Inferred,
        wanted: Basis::Observed,
    };
    let d = weak.details();
    assert_eq!(d.dependency, Some(DomainKind::Reset));
    assert_eq!(d.evidence, Some("only inferred"));
}

// --- provenance ---

fn every_provenance() -> Vec<Provenance> {
    let mut all = vec![];
    for &origin in Origin::ALL {
        let authenticated = Integrity::Authenticated(Authentication::FOR_TESTS);
        for &integrity in Integrity::ALL.iter().chain([&authenticated]) {
            for &applies in Applicability::ALL {
                for &freshness in Freshness::ALL {
                    all.push(Provenance {
                        origin,
                        integrity,
                        applies,
                        freshness,
                    });
                }
            }
        }
    }
    all
}
#[test]
fn trust_needs_every_part() {
    let trusted = |stage: Stage| -> Vec<Provenance> {
        let all = every_provenance().into_iter();
        all.filter(|p| stage.trusts(p).is_ok()).collect()
    };
    assert_eq!(every_provenance().len(), 108);
    assert_eq!(trusted(Stage::Hardware), [TRIAL]);
    assert_eq!(trusted(Stage::Simulation), [TRIAL, Provenance::MODEL]);
    // One thing is named that is lacking.
    for (change, lacking) in [
        (
            Provenance {
                origin: Origin::Declared,
                ..TRIAL
            },
            "origin",
        ),
        (
            Provenance {
                integrity: Integrity::Intact,
                ..TRIAL
            },
            "integrity",
        ),
        (
            Provenance {
                applies: Applicability::OtherPlatform,
                ..TRIAL
            },
            "applicability",
        ),
        (
            Provenance {
                freshness: Freshness::Stale,
                ..TRIAL
            },
            "freshness",
        ),
        (Provenance::MODEL, "origin"),
    ] {
        assert_eq!(Stage::Hardware.trusts(&change), Err(lacking));
    }
}
/// The same observation, judged only by where it comes from.
#[test]
fn an_untrusted_record_never_admits_and_a_failure_always_counts() {
    let run = |provenance, outcome, stage, described| {
        let one = [Observation {
            evidence: Evidence::HardwareObserved,
            outcome,
            provenance,
        }];
        let assertions = Capability::ALL.map(|c| says(c, Support::Supported, &one));
        let mut machine = MACHINE;
        let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
        let mut example = EXAMPLE;
        let mut claims = example.claims();
        let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
        let plan = plan
            .validate(
                &inventory,
                &mut vec![None; inventory.origins_needed()],
                &mut |f| panic!("{f}"),
            )
            .unwrap();
        let case = Case {
            plan,
            requirements: &[],
            target: SCOPE,
            profile: Profile {
                scope: SCOPE,
                limits: Limits::default(),
                assertions: &assertions,
            },
            met: &[],
            described,
            stage,
        };
        let mut found = vec![];
        let admitted = admit(case, &mut |r| found.push(r.code())).is_some();
        (admitted, found)
    };
    for p in every_provenance() {
        for stage in [Stage::Simulation, Stage::Hardware] {
            let trusted = stage.trusts(&p).is_ok();
            let (admitted, found) = run(p, Outcome::Passed, stage, TRIAL);
            assert_eq!(admitted, trusted, "{p:?}");
            assert!(found.iter().all(|c| *c == "E_EVIDENCE_UNTRUSTED"));
            let (admitted, found) = run(p, Outcome::Failed, stage, TRIAL);
            assert!(!admitted && found.contains(&"E_OBSERVED_FAILURE"), "{p:?}");
        }
        // A description of unknown origin does for a simulation only.
        let (admitted, found) = run(TRIAL, Outcome::Passed, Stage::Hardware, p);
        assert_eq!(admitted, p == TRIAL);
        assert!(admitted || found == ["E_INVENTORY_UNTRUSTED"]);
        assert!(run(TRIAL, Outcome::Passed, Stage::Simulation, p).0);
    }
}
#[test]
fn the_rules_are_all_sources_of_the_core() {
    let mut files: Vec<_> = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    let listed: Vec<_> = RULES.iter().map(|(name, _)| *name).collect();
    assert_eq!(listed, files);
}

/// The type system keeps other crates from making an [`Authentication`]. This
/// looks for the one way inside this crate: its private constructor outside
/// the block for tests. It is a second check, not the boundary.
#[test]
fn only_tests_can_authenticate() {
    let made = |source: &str| source.matches("Self(Sealed)").count();
    for (name, source) in RULES {
        let tests = source.find("#[cfg(test)]\nimpl Authentication");
        match (*name, tests) {
            ("provenance.rs", Some(at)) => {
                assert_eq!(made(&source[..at]), 0);
                assert_eq!(made(&source[at..]), 1);
            }
            _ => assert_eq!(made(source), 0, "{name}"),
        }
    }
    assert_eq!(Integrity::ALL.len(), Level::ALL.len() - 1);
    assert!(Integrity::ALL
        .iter()
        .all(|i| i.level() != Level::Authenticated));
}
