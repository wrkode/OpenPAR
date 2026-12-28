// SPDX-License-Identifier: Apache-2.0
//! What a runtime claims, how well that is known, and whether it is enough.
//!
//! Support and evidence are separate axes. Support is what a runtime is said to
//! do. Evidence is how anyone knows. Admission needs both.
use crate::budget::Meter;
use crate::{
    is_label, Applicability, Basis, Budget, Category, Completeness, Details, Domain, DomainKind,
    Finding, Freshness, Holder, Known, Level, Origin, PciAddress, Provenance, Resource, Thing,
    ValidatedPlan,
};
use core::fmt;

/// Guarantees that a plan can depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    ExclusiveCpu,
    PrivateMemory,
    DmaRemapping,
    InterruptRemapping,
    IndependentLaunch,
    IndependentShutdown,
    /// An operator restarts one partition while the others keep running.
    OperatorRelaunch,
    /// A guest reboots itself and comes back without affecting the others.
    GuestReboot,
    FaultContainment,
    DeviceResetContainment,
    /// No resident general-purpose operating system is needed.
    HostIndependence,
}

impl Capability {
    pub const ALL: [Self; 11] = [
        Self::ExclusiveCpu,
        Self::PrivateMemory,
        Self::DmaRemapping,
        Self::InterruptRemapping,
        Self::IndependentLaunch,
        Self::IndependentShutdown,
        Self::OperatorRelaunch,
        Self::GuestReboot,
        Self::FaultContainment,
        Self::DeviceResetContainment,
        Self::HostIndependence,
    ];
    /// Every partition needs these, whether or not the plan asks for them.
    pub const BASELINE: [Self; 2] = [Self::ExclusiveCpu, Self::PrivateMemory];
    /// The platform needs these if it has any device, owned or not.
    pub const WITH_DEVICES: [Self; 2] = [Self::DmaRemapping, Self::InterruptRemapping];
    /// A partition that owns a device needs these as well.
    pub const FOR_DEVICES: [Self; 3] = [
        Self::DmaRemapping,
        Self::InterruptRemapping,
        Self::DeviceResetContainment,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::ExclusiveCpu => "exclusive-cpu",
            Self::PrivateMemory => "private-memory",
            Self::DmaRemapping => "dma-remapping",
            Self::InterruptRemapping => "interrupt-remapping",
            Self::IndependentLaunch => "independent-launch",
            Self::IndependentShutdown => "independent-shutdown",
            Self::OperatorRelaunch => "operator-relaunch",
            Self::GuestReboot => "guest-reboot",
            Self::FaultContainment => "fault-containment",
            Self::DeviceResetContainment => "device-reset-containment",
            Self::HostIndependence => "host-independence",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support<'a> {
    Supported,
    /// Holds only while every named condition is met. An empty list is refused.
    Conditional(&'a [&'a str]),
    Unsupported,
    Unknown,
}

/// How something was learned. These are kinds, not steps of a ladder: none of
/// them implies another. The order is for sorting text and means nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    Documented,
    SourceReviewed,
    /// It compiled. This never shows that any capability works.
    Built,
    Simulated,
    HardwareObserved,
}

impl Evidence {
    pub const ALL: [Self; 5] = [
        Self::Documented,
        Self::SourceReviewed,
        Self::Built,
        Self::Simulated,
        Self::HardwareObserved,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Documented => "documented",
            Self::SourceReviewed => "source-reviewed",
            Self::Built => "built",
            Self::Simulated => "simulated",
            Self::HardwareObserved => "hardware-observed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// What was seen agrees with the capability working.
    Passed,
    /// What was seen contradicts it.
    Failed,
    /// Nothing could be concluded. Never counts as a pass.
    Inconclusive,
}

impl Outcome {
    pub const ALL: [Self; 3] = [Self::Passed, Self::Failed, Self::Inconclusive];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Observation {
    /// The method: how it was seen.
    pub evidence: Evidence,
    pub outcome: Outcome,
    pub provenance: Provenance,
}

/// Everything a claim depends on. Claims apply only where all four match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope<'a> {
    pub runtime: &'a str,
    pub revision: &'a str,
    pub configuration: &'a str,
    pub platform: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct Assertion<'a> {
    pub capability: Capability,
    pub support: Support<'a>,
    pub observations: &'a [Observation],
}

/// What a runtime needs or can handle, whatever the plan asks for. Nothing
/// means that no limit is known, not that there is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits<'a> {
    pub processors: Option<u64>,
    pub segments: Option<u64>,
    /// Platform features that must be present.
    pub features: &'a [&'a str],
}

#[derive(Clone, Copy, Debug)]
pub struct Profile<'a> {
    pub scope: Scope<'a>,
    pub limits: Limits<'a>,
    pub assertions: &'a [Assertion<'a>],
}

impl Profile<'_> {
    /// The claims and evidence about a runtime, in one form for each meaning.
    /// Fails if a name is not a label.
    pub fn canonical(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let s = &self.scope;
        let names = [s.runtime, s.revision, s.configuration, s.platform];
        let conditions = self.assertions.iter().flat_map(|a| match a.support {
            Support::Conditional(list) => list,
            _ => &[],
        });
        let mut all = names.iter().chain(self.limits.features).chain(conditions);
        if !all.all(|n| is_label(n)) {
            return Err(fmt::Error);
        }
        writeln!(out, "openpar-profile 3")?;
        writeln!(out, "runtime {}", s.runtime)?;
        writeln!(out, "revision {}", s.revision)?;
        writeln!(out, "configuration {}", s.configuration)?;
        writeln!(out, "platform {}", s.platform)?;
        if let Some(n) = self.limits.processors {
            writeln!(out, "limit processors {n}")?;
        }
        if let Some(n) = self.limits.segments {
            writeln!(out, "limit segments {n}")?;
        }
        ascending(self.limits.features, |f| writeln!(out, "needs {f}"))?;
        for capability in Capability::ALL {
            let about = || {
                self.assertions
                    .iter()
                    .filter(|a| a.capability == capability)
            };
            for a in about() {
                match a.support {
                    Support::Supported => writeln!(out, "support {capability} supported")?,
                    Support::Unsupported => writeln!(out, "support {capability} unsupported")?,
                    Support::Unknown => writeln!(out, "support {capability} unknown")?,
                    Support::Conditional(list) => {
                        write!(out, "support {capability} conditional")?;
                        ascending(list, |c| write!(out, " {c}"))?;
                        writeln!(out)?;
                    }
                }
            }
            let mut last = None;
            let all = || about().flat_map(|a| a.observations);
            while let Some(next) = all().filter(|o| last.is_none_or(|l| *o > l)).min() {
                let (how, outcome, p) = (next.evidence, next.outcome, next.provenance);
                write!(out, "observed {capability} {}", how.name())?;
                write!(out, " {} origin {}", outcome.name(), p.origin.name())?;
                write!(out, " integrity {}", p.integrity.name())?;
                write!(out, " applies {}", p.applies.name())?;
                writeln!(out, " freshness {}", p.freshness.name())?;
                last = Some(next);
            }
        }
        Ok(())
    }
}

/// Visits each distinct name once, lowest first.
fn ascending(names: &[&str], mut visit: impl FnMut(&str) -> fmt::Result) -> fmt::Result {
    let mut last = "";
    while let Some(next) = names.iter().filter(|n| **n > last).min() {
        visit(next)?;
        last = next;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    Platform,
    Holder(Holder),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Requirement {
    pub capability: Capability,
    pub subject: Subject,
}

/// Why a capability is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Every partition needs it.
    Baseline,
    /// The partition owns a device.
    OwnsDevice,
    /// The machine has devices, or might have some that are not listed. They
    /// can reach memory unless something stops them.
    DevicesPresent,
    Requested,
}

impl Cause {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::OwnsDevice => "owns-device",
            Self::DevicesPresent => "devices-present",
            Self::Requested => "requested",
        }
    }
}

/// Why a condition is believed to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Somebody said so. Good enough for a simulation only.
    Assumed,
    /// Read back from what will actually run.
    Verified,
}

/// A condition that holds for one subject. Anything not listed counts as not
/// met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Met<'a> {
    pub subject: Subject,
    pub condition: &'a str,
    pub trust: Trust,
}

/// What admission would permit. Evidence is judged per stage, and the sets are
/// fixed here so that no caller can accept a weaker kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Run in the simulation backend only.
    Simulation,
    /// Needed, but not sufficient, for any launch on a physical machine.
    Hardware,
}

impl Stage {
    pub const fn accepts(self, evidence: Evidence) -> bool {
        match self {
            Self::Simulation => {
                matches!(evidence, Evidence::Simulated | Evidence::HardwareObserved)
            }
            Self::Hardware => matches!(evidence, Evidence::HardwareObserved),
        }
    }
    /// The trust decision. Says what is lacking, if anything. Whether the method
    /// counts at all is asked by [`Self::accepts`].
    ///
    /// For hardware only an authenticated record of the laboratory will do, made
    /// on this platform and still current. Nothing can authenticate a record
    /// yet, so nothing is trusted for hardware today.
    pub fn trusts(self, p: &Provenance) -> Result<(), &'static str> {
        if !self.basis(p.origin, p.integrity.level()) {
            let known = match p.origin {
                Origin::Declared => "origin",
                Origin::Model if self == Self::Hardware => "origin",
                Origin::Model | Origin::Laboratory => "integrity",
            };
            return Err(known);
        }
        if p.applies != Applicability::ThisPlatform {
            return Err("applicability");
        }
        if p.freshness != Freshness::Current {
            return Err("freshness");
        }
        Ok(())
    }
    /// Which origin and protection a stage relies on, by name. A record can
    /// only have the level `authenticated` if it holds an [`Authentication`],
    /// and no code can make one yet.
    ///
    /// [`Authentication`]: crate::Authentication
    const fn basis(self, origin: Origin, level: Level) -> bool {
        let hardware = matches!((origin, level), (Origin::Laboratory, Level::Authenticated));
        let model = matches!(self, Self::Simulation)
            && matches!((origin, level), (Origin::Model, Level::Direct));
        hardware || model
    }
    /// The weakest basis on which a device boundary may rest. An advertised
    /// reset says what software may try, so hardware needs a reset that was
    /// seen to stay local.
    pub const fn needs(self, kind: DomainKind) -> Basis {
        match (self, kind) {
            (Self::Simulation, _) => Basis::Inferred,
            (Self::Hardware, DomainKind::Reset) => Basis::Observed,
            (Self::Hardware, _) => Basis::Reported,
        }
    }
    /// The admission policy of this stage, as text to be hashed. The tables are
    /// for people. `rules` is a digest of the sources that apply them, because
    /// a table cannot show every rule.
    pub fn policy(self, rules: &dyn fmt::Display, out: &mut dyn fmt::Write) -> fmt::Result {
        writeln!(out, "openpar-policy 2")?;
        writeln!(out, "rules {rules}")?;
        writeln!(out, "stage {}", self.name())?;
        for e in Evidence::ALL.into_iter().filter(|e| self.accepts(*e)) {
            writeln!(out, "accepts {}", e.name())?;
        }
        for &origin in Origin::ALL {
            for &level in Level::ALL {
                if self.basis(origin, level) {
                    writeln!(out, "trusts {} {}", origin.name(), level.name())?;
                }
            }
        }
        for kind in DomainKind::ISOLATION {
            writeln!(out, "boundary {kind} {}", self.needs(kind))?;
        }
        for c in Capability::ALL {
            if Capability::BASELINE.contains(&c) {
                writeln!(out, "partition-needs {c}")?;
            }
            if Capability::WITH_DEVICES.contains(&c) {
                writeln!(out, "platform-with-devices-needs {c}")?;
            }
            if Capability::FOR_DEVICES.contains(&c) {
                writeln!(out, "device-needs {c}")?;
            }
        }
        let assumed = match self {
            Self::Simulation => "accepted",
            Self::Hardware => "refused",
        };
        writeln!(out, "assumed-conditions {assumed}")
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Simulation => "simulation",
            Self::Hardware => "hardware",
        }
    }
}

/// Why a runtime was refused. Codes are stable, like those of findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal<'a> {
    ScopeMismatch {
        wanted: Scope<'a>,
        found: Scope<'a>,
    },
    /// The profile speaks about the same capability twice.
    AssertionDuplicate {
        capability: Capability,
    },
    /// The requirement names a holder that is not a partition of the plan.
    SubjectUnknown {
        requirement: Requirement,
    },
    Unsupported {
        requirement: Requirement,
        cause: Cause,
    },
    /// Declared unknown, or not mentioned at all.
    Unknown {
        requirement: Requirement,
        cause: Cause,
    },
    ConditionMissing {
        requirement: Requirement,
        cause: Cause,
    },
    ConditionUnmet {
        requirement: Requirement,
        cause: Cause,
        condition: &'a str,
    },
    /// No passing observation of a kind that this stage accepts.
    EvidenceInsufficient {
        requirement: Requirement,
        cause: Cause,
        stage: Stage,
    },
    /// It was seen to work in a way that counts, but the record cannot be relied
    /// on.
    EvidenceUntrusted {
        requirement: Requirement,
        cause: Cause,
        stage: Stage,
        lacking: &'static str,
    },
    /// Nothing shows that the description belongs to this machine as it is now.
    InventoryUntrusted {
        stage: Stage,
        lacking: &'static str,
    },
    /// Somebody saw it fail. A pass elsewhere does not cancel that.
    ObservedFailure {
        requirement: Requirement,
        cause: Cause,
        evidence: Evidence,
    },
    /// A device boundary is known, but not well enough for this stage.
    BasisTooWeak {
        holder: Holder,
        device: PciAddress,
        kind: DomainKind,
        found: Basis,
        wanted: Basis,
    },
    /// The list of devices may have gaps, so nothing can be said about all.
    DevicesUnlisted,
    /// The hardware is not known to keep this device away from what it does not
    /// own.
    DeviceUncontained {
        device: PciAddress,
        kind: DomainKind,
        contained: Known,
    },
    /// The check did not finish. It says nothing about the runtime.
    BudgetExhausted,
    /// Comes last. There were more reasons.
    ReasonsTruncated,
    LimitExceeded {
        limit: &'static str,
        allowed: u64,
        found: u64,
    },
    FeatureAbsent {
        feature: &'a str,
    },
    FeatureUnknown {
        feature: &'a str,
    },
    /// The inventory has observed the needed feature only in the running
    /// discovery environment, which says nothing about the runtime of the
    /// plan (decided here, not by a front end).
    FeatureOtherSystem {
        feature: &'a str,
    },
    /// The needed feature is stated as derived, and its rule does not
    /// reproduce it from the inventory's own observations.
    FeatureUnderived {
        feature: &'a str,
    },
}

impl Refusal<'_> {
    pub const CODES: &'static [&'static str] = &[
        "E_SCOPE_MISMATCH",
        "E_ASSERTION_DUPLICATE",
        "E_SUBJECT_UNKNOWN",
        "E_CAPABILITY_UNSUPPORTED",
        "E_CAPABILITY_UNKNOWN",
        "E_CONDITION_MISSING",
        "E_CONDITION_UNMET",
        "E_EVIDENCE_INSUFFICIENT",
        "E_OBSERVED_FAILURE",
        "E_BASIS_TOO_WEAK",
        "E_LIMIT_EXCEEDED",
        "E_FEATURE_ABSENT",
        "E_FEATURE_UNKNOWN",
        "E_DEVICES_UNLISTED",
        "E_DEVICE_UNCONTAINED",
        "E_BUDGET_EXHAUSTED",
        "E_REASONS_TRUNCATED",
        "E_EVIDENCE_UNTRUSTED",
        "E_INVENTORY_UNTRUSTED",
        "E_FEATURE_OTHER_SYSTEM",
        "E_FEATURE_UNDERIVED",
    ];
    pub const fn code(&self) -> &'static str {
        Self::CODES[match self {
            Self::ScopeMismatch { .. } => 0,
            Self::AssertionDuplicate { .. } => 1,
            Self::SubjectUnknown { .. } => 2,
            Self::Unsupported { .. } => 3,
            Self::Unknown { .. } => 4,
            Self::ConditionMissing { .. } => 5,
            Self::ConditionUnmet { .. } => 6,
            Self::EvidenceInsufficient { .. } => 7,
            Self::ObservedFailure { .. } => 8,
            Self::BasisTooWeak { .. } => 9,
            Self::LimitExceeded { .. } => 10,
            Self::FeatureAbsent { .. } => 11,
            Self::FeatureUnknown { .. } => 12,
            Self::DevicesUnlisted => 13,
            Self::DeviceUncontained { .. } => 14,
            Self::BudgetExhausted => 15,
            Self::ReasonsTruncated => 16,
            Self::EvidenceUntrusted { .. } => 17,
            Self::InventoryUntrusted { .. } => 18,
            Self::FeatureOtherSystem { .. } => 19,
            Self::FeatureUnderived { .. } => 20,
        }]
    }

    /// Nothing for the note that reasons were left out.
    pub const fn category(&self) -> Option<Category> {
        Some(match self {
            Self::ReasonsTruncated => return None,
            Self::BudgetExhausted => Category::BudgetExhausted,
            Self::SubjectUnknown { .. } => Category::InvalidRequest,
            Self::Unsupported { .. }
            | Self::ObservedFailure { .. }
            | Self::LimitExceeded { .. }
            | Self::FeatureAbsent { .. }
            | Self::DeviceUncontained {
                contained: Known::No,
                ..
            } => Category::UnsupportedCapability,
            Self::ScopeMismatch { .. }
            | Self::AssertionDuplicate { .. }
            | Self::Unknown { .. }
            | Self::ConditionMissing { .. }
            | Self::ConditionUnmet { .. }
            | Self::EvidenceInsufficient { .. }
            | Self::EvidenceUntrusted { .. }
            | Self::InventoryUntrusted { .. }
            | Self::BasisTooWeak { .. }
            | Self::DevicesUnlisted
            | Self::DeviceUncontained { .. }
            | Self::FeatureUnknown { .. }
            | Self::FeatureOtherSystem { .. }
            | Self::FeatureUnderived { .. } => Category::InsufficientEvidence,
        })
    }

    pub const fn explanation(&self) -> &'static str {
        match self {
            Self::ScopeMismatch { .. } => "The claims are about another runtime, revision, configuration or platform.",
            Self::AssertionDuplicate { .. } => "The profile makes two statements about the same capability.",
            Self::SubjectUnknown { .. } => "The requirement is about something that is not a partition of the plan.",
            Self::Unsupported { .. } => "The runtime is known not to provide this.",
            Self::Unknown { .. } => "It is not known whether the runtime provides this. Unknown counts as no.",
            Self::ConditionMissing { .. } => "Support is conditional, but the profile does not name a condition.",
            Self::ConditionUnmet { .. } => "Support depends on a condition that is not known to hold.",
            Self::EvidenceInsufficient { .. } => "No passing observation is of a kind that counts here. Documents, source review and successful builds never do.",
            Self::EvidenceUntrusted { .. } => "A record says that it was seen to work. The record cannot be relied on here, because of where it comes from, what protects it, where it was made or how old it is.",
            Self::InventoryUntrusted { .. } => "Nothing shows that the inventory describes this machine as it is now.",
            Self::ObservedFailure { .. } => "It was seen to fail. A pass elsewhere does not cancel that.",
            Self::BasisTooWeak { .. } => "The device boundary is known, but not well enough for this stage.",
            Self::BudgetExhausted => Finding::BudgetExhausted.explanation(),
            Self::ReasonsTruncated => Finding::ReasonsTruncated.explanation(),
            Self::DevicesUnlisted => "The list of devices may be incomplete. A device that is missing from it could reach every partition.",
            Self::DeviceUncontained { .. } => "It is not known that the hardware can keep this device away from memory or processors of others.",
            Self::LimitExceeded { .. } => "The machine is larger than the runtime can handle.",
            Self::FeatureAbsent { .. } => "The runtime needs a platform feature that is absent.",
            Self::FeatureUnknown { .. } => "The runtime needs a platform feature, and it is not known whether it is present.",
            Self::FeatureOtherSystem { .. } => "The profile needs a feature that the inventory has only observed in the running discovery environment. That shows how that system ran, not what the runtime of the plan provides.",
            Self::FeatureUnderived { .. } => "The profile needs a feature that the inventory states as derived, but its rule does not reproduce it from the inventory's own observations, or it has no rule.",
        }
    }

    pub fn details(&self) -> Details {
        let mut d = Details {
            code: self.code(),
            category: self.category(),
            explanation: self.explanation(),
            ..Details::default()
        };
        let mut about = |r: &Requirement| {
            d.capability = Some(r.capability);
            if let Subject::Holder(h) = r.subject {
                d.holder = Some(h);
            }
        };
        match self {
            Self::SubjectUnknown { requirement }
            | Self::Unsupported { requirement, .. }
            | Self::Unknown { requirement, .. }
            | Self::ConditionMissing { requirement, .. }
            | Self::ConditionUnmet { requirement, .. } => about(requirement),
            Self::EvidenceInsufficient { requirement, .. } => {
                about(requirement);
                d.evidence = Some("no accepted observation");
            }
            Self::EvidenceUntrusted { requirement, .. } => {
                about(requirement);
                d.evidence = Some("only untrusted observations");
            }
            Self::InventoryUntrusted { .. } => d.evidence = Some("untrusted inventory"),
            Self::ObservedFailure {
                requirement,
                evidence,
                ..
            } => {
                about(requirement);
                d.evidence = Some(match evidence {
                    Evidence::Documented => "documented failure",
                    Evidence::SourceReviewed => "failure found by source review",
                    Evidence::Built => "build failure",
                    Evidence::Simulated => "failure seen in simulation",
                    Evidence::HardwareObserved => "failure observed on hardware",
                });
            }
            Self::AssertionDuplicate { capability } => d.capability = Some(*capability),
            Self::BasisTooWeak {
                holder,
                device,
                kind,
                found,
                ..
            } => {
                d.holder = Some(*holder);
                d.thing = Some(Thing::Resource(Resource::Device(*device)));
                d.dependency = Some(*kind);
                d.evidence = Some(match found {
                    Basis::Inferred => "only inferred",
                    Basis::Reported => "only reported",
                    Basis::Observed => "observed",
                });
            }
            Self::DeviceUncontained { device, kind, .. } => {
                d.thing = Some(Thing::Resource(Resource::Device(*device)));
                d.dependency = Some(*kind);
            }
            Self::ScopeMismatch { .. }
            | Self::DevicesUnlisted
            | Self::BudgetExhausted
            | Self::ReasonsTruncated
            | Self::LimitExceeded { .. }
            | Self::FeatureAbsent { .. }
            | Self::FeatureUnknown { .. }
            | Self::FeatureOtherSystem { .. }
            | Self::FeatureUnderived { .. } => {}
        }
        d
    }
}

/// A validated plan whose requirements a profile satisfied at one stage.
#[derive(Clone, Copy, Debug)]
pub struct Admitted<'a> {
    plan: ValidatedPlan<'a>,
    stage: Stage,
    scope: Scope<'a>,
    requirements: &'a [Requirement],
}

impl<'a> Admitted<'a> {
    pub fn plan(&self) -> &ValidatedPlan<'a> {
        &self.plan
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    /// The only runtime, revision, configuration and platform this covers.
    pub fn scope(&self) -> &Scope<'a> {
        &self.scope
    }
    /// What was asked for in addition to the baseline.
    pub fn requirements(&self) -> &'a [Requirement] {
        self.requirements
    }
}

/// The question put to [`admit`].
#[derive(Clone, Copy, Debug)]
pub struct Case<'a> {
    pub plan: ValidatedPlan<'a>,
    /// In addition to the baseline, which is always required.
    pub requirements: &'a [Requirement],
    pub target: Scope<'a>,
    pub profile: Profile<'a>,
    pub met: &'a [Met<'a>],
    /// Where the inventory comes from. A simulation may use any description.
    pub described: Provenance,
    pub stage: Stage,
}

/// Admits the plan only if every requirement is supported, every condition is
/// met and the evidence fits the stage. Reports all refusals. There are no
/// warnings and no partial admission.
pub fn admit<'a>(case: Case<'a>, sink: &mut dyn FnMut(Refusal<'a>)) -> Option<Admitted<'a>> {
    admit_within(case, &mut Budget::default(), sink)
}

/// Like [`admit`], with a budget of the caller. A check that stopped early
/// never admits anything.
pub fn admit_within<'a>(
    case: Case<'a>,
    budget: &mut Budget,
    sink: &mut dyn FnMut(Refusal<'a>),
) -> Option<Admitted<'a>> {
    let mut meter = Meter::new(budget, sink);
    let profile = case.profile;
    if profile.scope != case.target {
        meter.report(Refusal::ScopeMismatch {
            wanted: case.target,
            found: profile.scope,
        });
        return None;
    }
    let machine = case.plan.inventory().platform();
    if machine != case.target.platform {
        meter.report(Refusal::ScopeMismatch {
            wanted: Scope {
                platform: machine,
                ..case.target
            },
            found: case.target,
        });
        return None;
    }
    if case.stage == Stage::Hardware {
        if let Err(lacking) = case.stage.trusts(&case.described) {
            let stage = case.stage;
            meter.report(Refusal::InventoryUntrusted { stage, lacking });
        }
    }
    for capability in Capability::ALL {
        let spoken = profile
            .assertions
            .iter()
            .filter(|a| a.capability == capability);
        if spoken.count() > 1 {
            meter.report(Refusal::AssertionDuplicate { capability });
        }
    }
    let inventory = case.plan.inventory();
    for (limit, allowed, found) in [
        (
            "processors",
            profile.limits.processors,
            inventory.cpus().len(),
        ),
        ("segments", profile.limits.segments, inventory.segments()),
    ] {
        let found = found as u64;
        if let Some(allowed) = allowed.filter(|a| *a < found) {
            meter.report(Refusal::LimitExceeded {
                limit,
                allowed,
                found,
            });
        }
    }
    for &feature in profile.limits.features {
        match inventory.feature(feature) {
            Known::Yes => {}
            Known::No => meter.report(Refusal::FeatureAbsent { feature }),
            Known::Unknown => meter.report(Refusal::FeatureUnknown { feature }),
        }
    }
    // Every device can write to memory and send interrupts, also one that nobody
    // owns. The runtime can stop them only if the hardware can.
    let devices = inventory.pci() == Completeness::Unknown || inventory.endpoints().count() > 0;
    if inventory.pci() == Completeness::Unknown {
        meter.report(Refusal::DevicesUnlisted);
    }
    let claims = case.plan.claims().len();
    for d in inventory.endpoints() {
        if !meter.work(1 + claims) {
            return None;
        }
        let device = d.address;
        // The plan has checked the DMA domains of owned devices already.
        let mut partitions = case.plan.partitions();
        let owned = partitions.any(|c| c.devices().binary_search(&device).is_ok());
        let dma = inventory.membership(DomainKind::Dma, Resource::Device(device));
        let enough = case.stage.needs(DomainKind::Dma);
        let dma = match dma.filter(|m| m.basis >= enough).map(|m| m.domain) {
            _ if owned => Known::Yes,
            Some(Domain::Led(_)) => Known::Yes,
            Some(Domain::Unisolated) => Known::No,
            _ => Known::Unknown,
        };
        for (kind, contained) in [(DomainKind::Dma, dma), (DomainKind::Interrupt, d.remapped)] {
            if contained != Known::Yes {
                meter.report(Refusal::DeviceUncontained {
                    device,
                    kind,
                    contained,
                });
            }
        }
    }
    // Walk subjects and capabilities in canonical order, so neither the order
    // nor repetition of requirements shows in the result.
    let platform = core::iter::once(Subject::Platform);
    let partitions = case.plan.partitions().map(|c| Subject::Holder(c.holder()));
    for subject in platform.chain(partitions.clone()) {
        for capability in Capability::ALL {
            let requirement = Requirement {
                capability,
                subject,
            };
            let owner = match subject {
                Subject::Platform => None,
                Subject::Holder(h) => case.plan.claim(h),
            };
            if !meter.work(1 + case.requirements.len()) {
                return None;
            }
            let cause = if owner.is_some() && Capability::BASELINE.contains(&capability) {
                Cause::Baseline
            } else if owner.is_some_and(|c| !c.devices().is_empty())
                && Capability::FOR_DEVICES.contains(&capability)
            {
                Cause::OwnsDevice
            } else if owner.is_none() && Capability::WITH_DEVICES.contains(&capability) && devices {
                Cause::DevicesPresent
            } else if case.requirements.contains(&requirement) {
                Cause::Requested
            } else {
                continue;
            };
            if meter.stopped() {
                return None;
            }
            judge(&case, requirement, cause, &mut meter);
        }
    }
    for c in case.plan.partitions() {
        if !meter.work(3 * c.devices().len()) {
            return None;
        }
        for (&device, kind) in c
            .devices()
            .iter()
            .flat_map(|d| DomainKind::ISOLATION.map(|k| (d, k)))
        {
            let wanted = case.stage.needs(kind);
            let found = inventory.membership(kind, Resource::Device(device));
            if let Some(found) = found.map(|m| m.basis).filter(|b| *b < wanted) {
                meter.report(Refusal::BasisTooWeak {
                    holder: c.holder(),
                    device,
                    kind,
                    found,
                    wanted,
                });
            }
        }
    }
    let known = |s| s == Subject::Platform || partitions.clone().any(|p| p == s);
    let mut last = None;
    // Quadratic in requirements, and each looks for a partition.
    let steps = case.requirements.len();
    if !meter.work(steps.saturating_mul(steps + claims)) {
        return None;
    }
    while let Some(&requirement) = case.requirements.iter().filter(|r| Some(*r) > last).min() {
        if !known(requirement.subject) {
            meter.report(Refusal::SubjectUnknown { requirement });
        }
        last = case.requirements.iter().find(|r| **r == requirement);
    }
    // What a need may rest on, from the layers bound to this inventory
    //: an observation of the discovery environment says nothing
    // about the runtime of the plan, and a derived feature counts only when
    // its rule reproduces it here.
    if let Some(layers) = inventory.layers() {
        use crate::layers::{derivable, Evidence as Seen, Source};
        let runtime = Source::Observed(Seen::RuntimeObservation);
        for &feature in profile.limits.features {
            let Some(fact) = layers.fact(feature) else {
                continue;
            };
            if fact.source == runtime {
                meter.report(Refusal::FeatureOtherSystem { feature });
            }
            if fact.source == Source::Derived && !derivable(layers, fact) {
                meter.report(Refusal::FeatureUnderived { feature });
            }
        }
    }
    meter.passed().then_some(Admitted {
        plan: case.plan,
        stage: case.stage,
        scope: case.target,
        requirements: case.requirements,
    })
}

fn judge<'a>(
    case: &Case<'a>,
    requirement: Requirement,
    cause: Cause,
    meter: &mut Meter<'_, '_, Refusal<'a>>,
) {
    let Some(assertion) = case
        .profile
        .assertions
        .iter()
        .find(|a| a.capability == requirement.capability)
    else {
        return meter.report(Refusal::Unknown { requirement, cause });
    };
    match assertion.support {
        Support::Unknown => return meter.report(Refusal::Unknown { requirement, cause }),
        Support::Unsupported => return meter.report(Refusal::Unsupported { requirement, cause }),
        Support::Conditional([]) => meter.report(Refusal::ConditionMissing { requirement, cause }),
        Support::Conditional(conditions) => {
            if !meter.work(conditions.len().saturating_mul(1 + case.met.len())) {
                return;
            }
            for &condition in conditions {
                let holds = case.met.iter().any(|m| {
                    m.subject == requirement.subject
                        && m.condition == condition
                        && (m.trust == Trust::Verified || case.stage == Stage::Simulation)
                });
                if !holds {
                    meter.report(Refusal::ConditionUnmet {
                        requirement,
                        cause,
                        condition,
                    });
                }
            }
        }
        Support::Supported => {}
    }
    let seen = assertion.observations;
    // A failure counts whoever reports it. Only a pass has to be trusted.
    for evidence in Evidence::ALL {
        let failed = |o: &Observation| o.evidence == evidence && o.outcome == Outcome::Failed;
        if seen.iter().any(failed) {
            meter.report(Refusal::ObservedFailure {
                requirement,
                cause,
                evidence,
            });
        }
    }
    let stage = case.stage;
    let mut lacking = None;
    for o in seen {
        if o.outcome != Outcome::Passed || !stage.accepts(o.evidence) {
            continue;
        }
        match stage.trusts(&o.provenance) {
            Ok(()) => return,
            // The least by name, so that the order of records does not show.
            Err(what) => lacking = Some(lacking.map_or(what, |other| what.min(other))),
        }
    }
    meter.report(match lacking {
        Some(lacking) => Refusal::EvidenceUntrusted {
            requirement,
            cause,
            stage,
            lacking,
        },
        None => Refusal::EvidenceInsufficient {
            requirement,
            cause,
            stage,
        },
    });
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}
impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Platform => f.write_str("platform"),
            Self::Holder(h) => h.fmt(f),
        }
    }
}
impl fmt::Display for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "capability={} subject={}", self.capability, self.subject)
    }
}
impl fmt::Display for Scope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let Self {
            runtime,
            revision,
            configuration,
            platform,
        } = self;
        write!(f, "{runtime}@{revision}/{configuration}/{platform}")
    }
}
impl fmt::Display for Refusal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.code())?;
        match self {
            Self::ScopeMismatch { wanted, found } => write!(f, " wanted={wanted} found={found}"),
            Self::AssertionDuplicate { capability } => write!(f, " capability={capability}"),
            Self::SubjectUnknown { requirement } => write!(f, " {requirement}"),
            Self::Unsupported { requirement, cause }
            | Self::Unknown { requirement, cause }
            | Self::ConditionMissing { requirement, cause } => {
                write!(f, " {requirement} because={}", cause.name())
            }
            Self::ConditionUnmet {
                requirement,
                cause,
                condition,
            } => write!(
                f,
                " {requirement} because={} condition={condition}",
                cause.name()
            ),
            Self::EvidenceInsufficient {
                requirement,
                cause,
                stage,
            } => write!(
                f,
                " {requirement} because={} stage={}",
                cause.name(),
                stage.name()
            ),
            Self::EvidenceUntrusted {
                requirement,
                cause,
                stage,
                lacking,
            } => write!(
                f,
                " {requirement} because={} stage={} lacking={lacking}",
                cause.name(),
                stage.name()
            ),
            Self::InventoryUntrusted { stage, lacking } => {
                write!(f, " stage={} lacking={lacking}", stage.name())
            }
            Self::ObservedFailure {
                requirement,
                cause,
                evidence,
            } => write!(
                f,
                " {requirement} because={} evidence={}",
                cause.name(),
                evidence.name()
            ),
            Self::BasisTooWeak {
                holder,
                device,
                kind,
                found,
                wanted,
            } => write!(
                f,
                " holder={holder} device={device} kind={kind} found={found} wanted={wanted}"
            ),
            Self::LimitExceeded {
                limit,
                allowed,
                found,
            } => write!(f, " limit={limit} allowed={allowed} found={found}"),
            Self::DevicesUnlisted | Self::BudgetExhausted | Self::ReasonsTruncated => Ok(()),
            Self::DeviceUncontained {
                device,
                kind,
                contained,
            } => write!(f, " device={device} kind={kind} contained={contained}"),
            Self::FeatureAbsent { feature }
            | Self::FeatureUnknown { feature }
            | Self::FeatureOtherSystem { feature }
            | Self::FeatureUnderived { feature } => write!(f, " feature={feature}"),
        }
    }
}
