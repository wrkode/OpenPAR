// SPDX-License-Identifier: Apache-2.0
//! Operation requests and what they are bound to (docs/specifications/partition-operations.md, rules 3 and 4).
//!
//! An authorization names one operation on one partition, the admitted plan,
//! the boot, the partition's state version when it was issued, a number used
//! once, and the last tick at which it may be used. Nothing about its origin
//! matters: a request from the operator console and the same request relayed by
//! a partition are treated alike, and no partition has authority by position
//! or by name. Authority comes from the authorization alone.
//!
//! How an authorization is protected (signatures, keys) is outside the model;
//! here it is taken to be unforgeable, and that is an assumption (see
//! docs/specifications/partition-models.md).

/// Index of a partition in the order of the plan's holders. Carries no rank.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Part(pub u8);

/// Operations a management request may ask for. A guest's own reboot and
/// shutdown are not among them: they come from the guest, for itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Operation {
    Start,
    Stop,
    Restart,
    Recover,
}

impl Operation {
    pub const ALL: [Self; 4] = [Self::Start, Self::Stop, Self::Restart, Self::Recover];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Recover => "recover",
        }
    }
}

/// Where a request arrived. Recorded, and deliberately never consulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Source {
    Console,
    /// Relayed by a partition, for example a management partition.
    Partition(Part),
}

/// Identity of the admitted plan, abstracted to a number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct PlanId(pub u64);

/// Identity of the current boot, abstracted to a number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct BootId(pub u64);

/// The one logical sequencing authority that issues numbers for a scope
/// (docs/specifications/authorities.md, section 5): a prototype has one, configured at bootstrap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Sequencer(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Authorization {
    /// Who numbered it. The [`crate::lifecycle`] model predates sequencers and does
    /// not read this field; the [`crate::progress`] model refuses any other sequencer.
    pub sequencer: Sequencer,
    pub operation: Operation,
    pub part: Part,
    pub plan: PlanId,
    pub boot: BootId,
    /// The partition's state version that the authorization was issued for.
    pub version: u32,
    /// Used once. Each partition's numbers have to increase.
    pub nonce: u64,
    /// Last tick at which it is valid.
    pub until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Request {
    pub authorization: Authorization,
    pub source: Source,
}

/// Why a request was refused. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// The management endpoint is down.
    NoEndpoint,
    UnknownPartition,
    /// Another plan or another boot.
    WrongBinding,
    Expired,
    /// An older number than one already used for this partition.
    Replayed,
    /// The partition changed since the authorization was issued.
    Stale,
    /// An operation on this partition is in progress.
    Busy,
    /// Not possible from the partition's present state.
    WrongPhase,
    /// Quarantined: only a reconfiguration, which is a new plan, returns it.
    Quarantined,
    /// Refused at execution, by the revalidation step.
    Revalidation,
    /// A bounded budget of the partition is used up (progress model: operation instance
    /// numbers). Only a new boot or a reconfiguration renews it.
    Exhausted,
    /// Numbered by another sequencing authority than the one configured.
    WrongSequencer,
    /// The monitor's logical clock is not trusted: nothing that needs
    /// freshness is accepted.
    NoFreshness,
    /// A number at or below an acknowledged revocation.
    Revoked,
    /// Containment of an instance that no longer occupies the partition.
    WrongInstance,
    /// Platform recovery bound to another failure, or to evidence that is not
    /// the current post-failure observation.
    WrongEvidence,
}

impl Refusal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoEndpoint => "no-endpoint",
            Self::UnknownPartition => "unknown-partition",
            Self::WrongBinding => "wrong-binding",
            Self::Expired => "expired",
            Self::Replayed => "replayed",
            Self::Stale => "stale",
            Self::Busy => "busy",
            Self::WrongPhase => "wrong-phase",
            Self::Quarantined => "quarantined",
            Self::Revalidation => "revalidation",
            Self::Exhausted => "exhausted",
            Self::WrongSequencer => "wrong-sequencer",
            Self::NoFreshness => "no-freshness",
            Self::Revoked => "revoked",
            Self::WrongInstance => "wrong-instance",
            Self::WrongEvidence => "wrong-evidence",
        }
    }
}
