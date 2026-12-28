// SPDX-License-Identifier: Apache-2.0
//! Where a statement comes from, kept apart from what it says.
//!
//! Every part is recorded on its own, because none follows from another. The
//! decision whether to rely on a statement is not recorded at all. It is made
//! by [`Stage::trusts`] each time, so that no file can contain it.
//!
//! [`Stage::trusts`]: crate::capability::Stage::trusts

macro_rules! names {
    ($(#[$doc:meta])* $name:ident { $($(#[$item:meta])* $value:ident = $text:literal,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$item])* $value,)* }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$value),*];
            pub const fn name(self) -> &'static str {
                match self { $(Self::$value => $text,)* }
            }
            pub fn named(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.name() == name)
            }
        }
    };
}

names! {
    /// Who says that it was seen.
    Origin {
        /// A person or a file. Everything that is only written down starts here.
        Declared = "declared",
        /// A record that a tool made during a trial in the laboratory.
        Laboratory = "laboratory",
        /// The model of this project, run by the one who asks.
        Model = "model",
    }
}
names! {
    /// How well a record is protected, as a name. It says what a rule asks
    /// for. A record holds an [`Integrity`], which is what a rule gets.
    Level {
        Unverified = "unverified",
        Intact = "intact",
        Direct = "direct",
        Authenticated = "authenticated",
    }
}

/// What protects the record on its way from the origin to this check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Integrity {
    Unverified,
    /// A checksum shows that nothing was changed by accident. Anybody who
    /// changes a record can make a new checksum.
    Intact,
    /// It never left this process.
    Direct,
    /// Cryptographically tied to its origin. It holds an [`Authentication`],
    /// which no code can make today, see there.
    Authenticated(Authentication),
}

impl Integrity {
    /// Every value that can be made. `Authenticated` is not among them.
    pub const ALL: &'static [Self] = &[Self::Unverified, Self::Intact, Self::Direct];
    pub const fn level(self) -> Level {
        match self {
            Self::Unverified => Level::Unverified,
            Self::Intact => Level::Intact,
            Self::Direct => Level::Direct,
            Self::Authenticated(_) => Level::Authenticated,
        }
    }
    pub const fn name(self) -> &'static str {
        self.level().name()
    }
}

/// That a record was authenticated. Hardware admission needs one, so this
/// type is the boundary that keeps it unavailable.
///
/// The only field has a type that is private to this module. The compiler
/// therefore refuses to let any other crate make a value: parsers, importers,
/// the model and the command line cannot, whatever they read. Inside this
/// crate only its own tests make one, under `cfg(test)`, which is never set
/// when another crate is built. A test also searches the sources of this
/// crate, as a second check and not as the boundary.
///
/// ```compile_fail
/// // No other crate can name the field, so none can make a value.
/// let forged = openpar_core::Authentication(todo!());
/// ```
///
/// Unsafe code could forge any value. Every library of the workspace forbids it.
/// The only unsafe code is in the privileged interfaces of the UEFI probe, the
/// boot stage and the monitor. None of them names this type, and a test
/// searches those files too.
///
/// Authenticated records of physical experiments do not exist yet. Until a
/// design for them is accepted and implemented, nothing gets a constructor
/// here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Authentication(Sealed);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Sealed;

#[cfg(test)]
impl Authentication {
    pub(crate) const FOR_TESTS: Self = Self(Sealed);
}

names! {
    Applicability {
        /// Seen on the machine in question.
        ThisPlatform = "this-platform",
        OtherPlatform = "other-platform",
        Unknown = "unknown",
    }
}
names! {
    /// Whether anything that the result depends on may have changed since.
    Freshness {
        Current = "current",
        Stale = "stale",
        Unknown = "unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Provenance {
    pub origin: Origin,
    pub integrity: Integrity,
    pub applies: Applicability,
    pub freshness: Freshness,
}

impl Provenance {
    /// Somebody said so. The least that can be known about a statement.
    pub const DECLARED: Self = Self {
        origin: Origin::Declared,
        integrity: Integrity::Unverified,
        applies: Applicability::Unknown,
        freshness: Freshness::Unknown,
    };
    /// Just seen in the model by whoever asks.
    pub const MODEL: Self = Self {
        origin: Origin::Model,
        integrity: Integrity::Direct,
        applies: Applicability::ThisPlatform,
        freshness: Freshness::Current,
    };
}
