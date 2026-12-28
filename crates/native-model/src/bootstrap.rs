// SPDX-License-Identifier: Apache-2.0
//! The experimental bootstrap contract, and the inert monitor
//! placeholder. Safe Rust, also linked into the boot stage. Nothing here boots
//! anything.
//!
//! **Why a contract of its own.** Hardware admission is impossible by design
//! (docs/specifications/partition-operations.md): no authenticated record of a physical experiment can
//! be built, so no plan is ever admitted for hardware. The boot stage still
//! needs an input that says which plan, inventory and images to use. That input
//! must not be an admission and must not be mistakable for one. It is an
//! **experimental bootstrap manifest**:
//!
//! - its own header, `openpar-experimental-bootstrap 1`; any text that begins
//!   as a decision record (`openpar-admission`) is refused before anything
//!   else is read;
//! - `purpose emulation-only` and `admission none`, both required, verbatim;
//! - `environment qemu-ovmf`, the only environment it allows; the boot stage
//!   must also confirm it from discovery before acting on the manifest
//!   ([boot-stage specification](../../docs/specifications/boot-stage.md), section 3);
//! - digests of the plan and inventory encodings, which the boot stage checks and
//!   validates with `openpar-core`'s ownership check (validation, never
//!   admission);
//! - the sequencing authority's identity (docs/specifications/authorities.md, section 5);
//! - the monitor image's digest and its kind, `inert` or `executable`; under
//!   version 1 only `inert` is accepted.
//!
//! Every line is required, in order, once; nothing else is allowed.
//!
//! **Version 2** (monitor specification, section 2; `Phase::N1C`, after the word
//! `n1c` on the wire): a manifest for entering a monitor has its own header, `openpar-experimental-bootstrap 2`,
//! followed by the line `phase n1c`, then the same lines as above. It requires
//! an **executable** monitor and refuses the inert placeholder; a
//! version 1 manifest still requires the inert placeholder and refuses an
//! executable monitor. Neither accepts a hardware admission record. The phase
//! is read from the header ([`phase_of`]); a manifest is parsed only for the
//! phase it names.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const HEADER: &str = "openpar-experimental-bootstrap 1";
/// The header of a bootstrap version 2 manifest, and the line that follows it.
pub const HEADER_N1C: &str = "openpar-experimental-bootstrap 2";
pub const PHASE_N1C: &str = "phase n1c";

/// A digest as 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub fn of(data: &[u8]) -> Self {
        Self(openpar_digest::Digest::of(data).0)
    }
    fn parse(text: &str) -> Option<Self> {
        if text.len() != 64
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut out = [0; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(out))
    }
    fn text(&self) -> String {
        let mut s = String::new();
        for b in self.0 {
            for nibble in [b >> 4, b & 15] {
                s.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
            }
        }
        s
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorKind {
    /// The placeholder of a version 1 manifest: never entered.
    Inert,
    Executable,
}

/// Which manifest version is read, named after the words on the wire. Version
/// 1 (`n1b`) accepts only an inert monitor, version 2 (`n1c`) only an executable
/// one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    N1B,
    N1C,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub plan: Digest,
    pub inventory: Digest,
    pub sequencer: u32,
    pub monitor: Digest,
    pub monitor_kind: MonitorKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// A decision record, or anything that begins like one.
    AdmissionRecord,
    Header,
    /// A required line is missing, out of order, or another line is present.
    Line(usize),
    /// `purpose` other than `emulation-only`.
    Purpose,
    /// `admission` other than `none`.
    Admission,
    /// An environment other than `qemu-ovmf`.
    Environment,
    DigestText(usize),
    Sequencer,
    /// An executable monitor where the phase allows only the placeholder, or
    /// the placeholder where it needs an executable monitor.
    MonitorNotAllowed,
}

const KEYS: [&str; 7] = [
    "purpose",
    "admission",
    "environment",
    "plan",
    "inventory",
    "sequencer",
    "monitor",
];

/// The canonical text.
pub fn encode(m: &Manifest) -> String {
    let kind = match m.monitor_kind {
        MonitorKind::Inert => "inert",
        MonitorKind::Executable => "executable",
    };
    let mut s = String::new();
    for line in [
        HEADER.to_string(),
        "purpose emulation-only".to_string(),
        "admission none".to_string(),
        "environment qemu-ovmf".to_string(),
        alloc::format!("plan {}", m.plan.text()),
        alloc::format!("inventory {}", m.inventory.text()),
        alloc::format!("sequencer {}", m.sequencer),
        alloc::format!("monitor {} {kind}", m.monitor.text()),
    ] {
        s.push_str(&line);
        s.push('\n');
    }
    s
}

/// The canonical text of a bootstrap version 2 manifest: [`HEADER_N1C`], [`PHASE_N1C`],
/// then the lines of [`encode`].
pub fn encode_n1c(m: &Manifest) -> String {
    let n1b = encode(m);
    let rest = n1b.split_once('\n').map_or("", |(_, r)| r);
    alloc::format!("{HEADER_N1C}\n{PHASE_N1C}\n{rest}")
}

/// The phase a manifest names by its header, if any. An admission record
/// names none.
pub fn phase_of(text: &str) -> Option<Phase> {
    match text.split('\n').next() {
        Some(HEADER) => Some(Phase::N1B),
        Some(HEADER_N1C) => Some(Phase::N1C),
        _ => None,
    }
}

/// Reads a manifest for a phase. Refuses anything that is not exactly the
/// canonical form.
pub fn parse(text: &str, phase: Phase) -> Result<Manifest, ManifestError> {
    use ManifestError::*;
    if text.trim_start().starts_with("openpar-admission") {
        return Err(AdmissionRecord);
    }
    let mut lines = text.split('\n');
    let header = match phase {
        Phase::N1B => lines.next() == Some(HEADER),
        Phase::N1C => lines.next() == Some(HEADER_N1C) && lines.next() == Some(PHASE_N1C),
    };
    if !header {
        return Err(Header);
    }
    let mut values: Vec<&str> = Vec::new();
    for (i, key) in KEYS.iter().enumerate() {
        let line = lines.next().ok_or(Line(i + 1))?;
        let value = line
            .strip_prefix(key)
            .and_then(|v| v.strip_prefix(' '))
            .ok_or(Line(i + 1))?;
        values.push(value);
    }
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(Line(KEYS.len() + 1));
    }
    if values[0] != "emulation-only" {
        return Err(Purpose);
    }
    if values[1] != "none" {
        return Err(Admission);
    }
    if values[2] != "qemu-ovmf" {
        return Err(Environment);
    }
    let plan = Digest::parse(values[3]).ok_or(DigestText(4))?;
    let inventory = Digest::parse(values[4]).ok_or(DigestText(5))?;
    let sequencer = values[5]
        .parse::<u32>()
        .ok()
        .filter(|s| values[5] == s.to_string())
        .ok_or(Sequencer)?;
    let (monitor, kind) = values[6].split_once(' ').ok_or(Line(7))?;
    let monitor = Digest::parse(monitor).ok_or(DigestText(7))?;
    let monitor_kind = match kind {
        "inert" => MonitorKind::Inert,
        "executable" => MonitorKind::Executable,
        _ => return Err(Line(7)),
    };
    if phase == Phase::N1B && monitor_kind != MonitorKind::Inert {
        return Err(MonitorNotAllowed);
    }
    if phase == Phase::N1C && monitor_kind != MonitorKind::Executable {
        return Err(MonitorNotAllowed);
    }
    Ok(Manifest {
        plan,
        inventory,
        sequencer,
        monitor,
        monitor_kind,
    })
}

/// The inert monitor placeholder: 4096 bytes, a header saying what it is, and
/// zeros. It contains no instruction and is never entered.
pub const INERT_MAGIC: &[u8; 8] = b"OPARINRT";
pub const INERT_TEXT: &[u8] =
    b" openpar inert monitor placeholder 1: not executable, never entered\n";
pub const INERT_SIZE: usize = 4096;

pub fn inert_monitor() -> Vec<u8> {
    let mut v = Vec::with_capacity(INERT_SIZE);
    v.extend_from_slice(INERT_MAGIC);
    v.extend_from_slice(INERT_TEXT);
    v.resize(INERT_SIZE, 0);
    v
}

/// Whether an image is exactly the placeholder.
pub fn is_inert(image: &[u8]) -> bool {
    image == inert_monitor().as_slice()
}

/// What the boot stage does with the monitor image, by the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Load it, check it, never enter it; stop after leaving boot services.
    NeverEnter,
    /// Version 2: enter it.
    Enter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    DigestMismatch,
    /// An image the manifest calls inert that is not the placeholder, or the
    /// placeholder called executable.
    KindMismatch,
}

/// The boot stage's decision about the monitor image, before anything is
/// changed: an inert image is never entered, whatever else is true.
pub fn entry(manifest: &Manifest, image: &[u8]) -> Result<Entry, EntryError> {
    if Digest::of(image) != manifest.monitor {
        return Err(EntryError::DigestMismatch);
    }
    match (manifest.monitor_kind, is_inert(image)) {
        (MonitorKind::Inert, true) => Ok(Entry::NeverEnter),
        (MonitorKind::Executable, false) => Ok(Entry::Enter),
        _ => Err(EntryError::KindMismatch),
    }
}
