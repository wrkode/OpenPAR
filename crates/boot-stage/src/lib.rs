// SPDX-License-Identifier: Apache-2.0
//! OpenPAR: the experimental boot stage's **safe logic**.
//!
//! Declared component "boot stage safe logic" of
//! docs/development/unsafe-policy.md: this crate forbids `unsafe`. Everything the
//! boot stage decides is here, behind the [`Platform`] trait, so that it runs
//! and is tested on the host with a simulated firmware. The firmware interface
//! (`src/firmware.rs`, the only `unsafe` code of the component) only collects
//! observations, reads files, prints, leaves boot services and halts.
//!
//! Scope: under QEMU with OVMF only; no hardware admission, no guest, no
//! virtualization extension. With a version 1 manifest the monitor image is an
//! inert placeholder and is never entered; with a version 2 manifest the boot
//! stage loads the experimental monitor and transfers to it.
//!
//! The flow, boot-stage specification section 6, before the first exit attempt
//! (boundary F0); every refusal returns to the boot manager:
//!
//! 1. read the manifest and parse it for the phase its header names (never an
//!    admission);
//! 2. confirm the environment: an accepted hypervisor signature and OVMF;
//! 3. read the inventory and plan encodings and the monitor image;
//! 4. check every digest;
//! 5. decide entry: an inert monitor is never entered;
//! 6. validate the plan with `openpar-core` (the one validator);
//! 7. compare the live machine with the inventory: processors and memory;
//! 8. prepare, encode and check the handover block; print it for the host.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use openpar_core::{Extent, Holder};
use openpar_native_model::authorization::{BootId, PlanId};
use openpar_native_model::bootstrap::{self, Digest, Entry, EntryError, ManifestError, Phase};
use openpar_native_model::bundle::{self, BundleError, Findings, InventoryBundle};
use openpar_native_model::handover::{self, HandoverError};
use openpar_native_model::handover_v2 as v2;
use openpar_native_model::handover_v3 as v3;

/// This program's name and version on every evidence line.
pub const NAME: &str = "openpar-boot-stage 2 n1-b n1-c1";

/// The files the boot stage reads from its own volume, 8.3 names.
pub const MANIFEST: &str = "MANIFEST.TXT";
pub const INVENTORY: &str = "INVENT.BIN";
pub const PLAN: &str = "PLAN.BIN";
pub const MONITOR: &str = "MONITOR.BIN";
/// The most bytes read from any one file.
pub const FILE_LIMIT: usize = 1 << 20;

/// One UEFI memory descriptor, as the firmware interface hands it over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub kind: u32,
    pub start: u64,
    pub pages: u64,
}

/// Memory types that are RAM a plan may claim: loader and boot services code
/// and data, and conventional memory (UEFI memory types 1, 2, 3, 4 and 7).
pub const fn usable(kind: u32) -> bool {
    matches!(kind, 1 | 2 | 3 | 4 | 7)
}

/// Hypervisor signatures (CPUID leaf 0x40000000) that are accepted: TCG's and
/// KVM's. The second does not show that the machine is QEMU.
pub const EMULATORS: [&[u8; 12]; 2] = [b"TCGTCGTCGTCG", b"KVMKVMKVM\0\0\0"];
/// The firmware vendor of OVMF.
pub const OVMF_VENDOR: &str = "EDK II";

/// What the boot stage needs from firmware before it leaves boot services.
pub trait Platform {
    /// One line of evidence on the console.
    fn say(&mut self, line: &str);
    /// A file of the boot stage's own volume, at most [`FILE_LIMIT`] bytes;
    /// `None` when it is missing, unreadable or larger.
    fn read(&mut self, name: &str) -> Option<Vec<u8>>;
    fn firmware_vendor(&self) -> String;
    /// The CPUID hypervisor signature, if the hypervisor bit is set.
    fn hypervisor(&self) -> Option<[u8; 12]>;
    /// A copy of the MADT, found through the ACPI 2.0 RSDP and the XSDT.
    fn madt(&mut self) -> Option<Vec<u8>>;
    /// The current UEFI memory map.
    fn memory(&mut self) -> Option<Vec<Region>>;
    /// 64 bits from the processor's hardware random source (RDSEED),
    /// or `None` if it is absent or keeps failing.
    fn boot_seed(&mut self) -> Option<u64> {
        None
    }
    /// The bootstrap processor's APIC ID and whether x2APIC is
    /// supported, from CPUID.
    fn processor(&self) -> (u32, bool) {
        (0, false)
    }
    /// Allocate these pages at exactly this address (loader data).
    fn allocate_at(&mut self, _start: u64, _pages: u64) -> bool {
        false
    }
    /// Allocate one page wholly below `limit` (loader data).
    fn allocate_below(&mut self, _limit: u64) -> Option<u64> {
        None
    }
    /// Write bytes into memory this program allocated; false if the
    /// range is not wholly inside one of its allocations.
    fn write(&mut self, _address: u64, _bytes: &[u8]) -> bool {
        false
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    NoMadt,
    MadtInvalid,
    /// The enabled processors' identifiers differ from the inventory's.
    Processors {
        listed: usize,
        found: usize,
    },
    NoMemoryMap,
    /// Memory map entries that overlap: the map cannot be trusted.
    MapOverlaps,
    /// An inventory extent that is not RAM in this boot's memory map.
    Memory {
        start: u64,
        end: u64,
    },
    /// The bootstrap processor is not in the inventory.
    Bootstrap,
}

/// Why the boot stage refuses, before any exit attempt (boundary F0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Missing(&'static str),
    Manifest(ManifestError),
    Environment,
    Digest(&'static str),
    Bundle(&'static str, BundleError),
    Ownership(Findings),
    Discovery(Mismatch),
    Entry(EntryError),
    Handover(HandoverError),
    /// Only an inert monitor may be used with a version 1 manifest.
    NotInert,
    /// No acceptable boot instance identity.
    Identity,
    /// The monitor image is not a loadable image for its memory.
    Image(ImageError),
    /// Memory the transfer needs could not be allocated.
    Unavailable(&'static str),
    /// Writing into allocated memory failed.
    Load,
    /// The version 2 block failed its own check, or is too long.
    Handover2(v2::Error),
    /// The version 3 block failed its own check, or is too long.
    Handover3(v3::Error),
}

impl Refusal {
    pub fn text(&self) -> String {
        match self {
            Refusal::Missing(f) => format!("missing {f}"),
            Refusal::Manifest(e) => format!("manifest {e:?}"),
            Refusal::Environment => "environment not-qemu-ovmf".into(),
            Refusal::Digest(f) => format!("digest {f}"),
            Refusal::Bundle(f, e) => format!("encoding {f} {e:?}"),
            Refusal::Ownership(f) => {
                let mut t = format!("ownership findings={}", f.count);
                for c in &f.codes {
                    t.push(' ');
                    t.push_str(c);
                }
                t
            }
            Refusal::Discovery(m) => format!("discovery {m:?}"),
            Refusal::Entry(e) => format!("entry {e:?}"),
            Refusal::Handover(e) => format!("handover {e:?}"),
            Refusal::NotInert => "monitor not-inert".into(),
            Refusal::Identity => "identity unavailable".into(),
            Refusal::Image(e) => format!("image {e:?}"),
            Refusal::Unavailable(what) => format!("unavailable {what}"),
            Refusal::Load => "load".into(),
            Refusal::Handover2(e) => format!("handover {e:?}"),
            Refusal::Handover3(e) => format!("handover {e:?}"),
        }
    }
}

/// Everything ready for the firmware transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    pub block: Vec<u8>,
    pub entry: Entry,
    /// What the transfer to the monitor needs after the exit.
    pub transfer: Option<Transfer>,
}

/// The transfer to the monitor, prepared before the exit. Only plain
/// values: nothing here refers to the boot stage's heap once copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub entry: u64,
    pub block_address: u64,
    pub block_length: u64,
    pub boot: u64,
    /// The normalized map in the block, for [`final_check`] after the exit.
    pub map: Vec<(v2::MapKind, Extent)>,
    /// Experiment C4 only: overwrite the bootstrap heap before the transfer.
    pub scrub_heap: bool,
    /// The experiment the monitor is to perform, passed in R8; 0 in
    /// a default build (no experiment).
    pub selector: u64,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for n in [b >> 4, b & 15] {
            s.push(char::from_digit(u32::from(n), 16).unwrap_or('0'));
        }
    }
    s
}

fn word(d: &Digest) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&d.0[..8]);
    u64::from_be_bytes(a)
}

/// Steps 1 to 8. Prints a line per step and, on success, the handover block
/// in hexadecimal for the host. Never changes anything outside its own memory.
pub fn prepare(p: &mut impl Platform) -> Result<Ready, Refusal> {
    p.say(NAME);
    let manifest_bytes = p.read(MANIFEST).ok_or(Refusal::Missing(MANIFEST))?;
    let text = core::str::from_utf8(&manifest_bytes)
        .map_err(|_| Refusal::Manifest(ManifestError::Header))?;
    if bootstrap::phase_of(text) == Some(Phase::N1C) {
        return prepare_n1c(p, &manifest_bytes, text);
    }
    let manifest = bootstrap::parse(text, Phase::N1B).map_err(Refusal::Manifest)?;
    let manifest_digest = Digest::of(&manifest_bytes);
    p.say(&format!(
        "step manifest ok digest={}",
        hex(&manifest_digest.0)
    ));

    environment(p)?;
    let (inventory_bytes, plan_bytes, monitor) = inputs(p, &manifest)?;
    let entry = bootstrap::entry(&manifest, &monitor).map_err(Refusal::Entry)?;
    if entry != Entry::NeverEnter {
        return Err(Refusal::NotInert);
    }
    p.say("step digests ok");

    let inventory =
        bundle::decode_inventory(&inventory_bytes).map_err(|e| Refusal::Bundle(INVENTORY, e))?;
    let plan = bundle::decode_plan(&plan_bytes).map_err(|e| Refusal::Bundle(PLAN, e))?;
    let id = PlanId(word(&manifest.plan));
    let boot = BootId(word(&manifest_digest));
    let block = bundle::validate(&inventory, &plan, |valid| {
        let partitions = valid.partitions().count();
        (
            handover::encode(&handover::prepare(&valid, id, boot)),
            partitions,
        )
    })
    .map_err(Refusal::Ownership)?;
    let (block, partitions) = block;
    p.say(&format!("step ownership ok partitions={partitions}"));

    let madt = p.madt().ok_or(Refusal::Discovery(Mismatch::NoMadt))?;
    let regions = p
        .memory()
        .ok_or(Refusal::Discovery(Mismatch::NoMemoryMap))?;
    compare(&inventory, &madt, &regions).map_err(Refusal::Discovery)?;
    p.say(&format!(
        "step discovery ok processors={} extents={}",
        inventory.cpus.len(),
        inventory.memory.len()
    ));
    p.say("step entry never-enter");

    handover::decode(&block, id, boot).map_err(Refusal::Handover)?;
    p.say(&format!(
        "step handover ok bytes={} digest={}",
        block.len(),
        hex(&Digest::of(&block).0)
    ));
    for chunk in block.chunks(32) {
        p.say(&format!("handover-hex {}", hex(chunk)));
    }
    p.say("verdict ready-for-exit");
    Ok(Ready {
        block,
        entry,
        transfer: None,
    })
}

/// Step 3: an emulator's hypervisor and OVMF, or a refusal.
fn environment(p: &mut impl Platform) -> Result<(), Refusal> {
    let vendor = p.firmware_vendor();
    let hv = p.hypervisor();
    let emulated = hv.is_some_and(|h| EMULATORS.iter().any(|e| **e == h));
    if !(emulated && vendor.starts_with(OVMF_VENDOR)) {
        return Err(Refusal::Environment);
    }
    p.say("step environment ok emulator ovmf");
    Ok(())
}

/// The inventory, plan and monitor files' bytes.
type Files = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Step 4, first part: the inventory, plan and monitor files, the first two
/// checked against the manifest's digests (the monitor by [`bootstrap::entry`]).
fn inputs(p: &mut impl Platform, manifest: &bootstrap::Manifest) -> Result<Files, Refusal> {
    let inventory_bytes = p.read(INVENTORY).ok_or(Refusal::Missing(INVENTORY))?;
    let plan_bytes = p.read(PLAN).ok_or(Refusal::Missing(PLAN))?;
    let monitor = p.read(MONITOR).ok_or(Refusal::Missing(MONITOR))?;
    if Digest::of(&inventory_bytes) != manifest.inventory {
        return Err(Refusal::Digest(INVENTORY));
    }
    if Digest::of(&plan_bytes) != manifest.plan {
        return Err(Refusal::Digest(PLAN));
    }
    Ok((inventory_bytes, plan_bytes, monitor))
}

/// Step 6: the live machine against the inventory. Processors: the enabled
/// MADT identifiers equal the inventory's processor identifiers. Memory: every
/// inventory extent is RAM in this boot's memory map.
pub fn compare(
    inventory: &InventoryBundle,
    madt: &[u8],
    regions: &[Region],
) -> Result<(), Mismatch> {
    let mut found = Vec::new();
    openpar_tables::madt(madt, &mut |e| {
        if let openpar_tables::MadtEntry::Processor {
            apic,
            enabled: true,
            ..
        } = e
        {
            found.push(apic);
        }
    })
    .map_err(|_| Mismatch::MadtInvalid)?;
    found.sort_unstable();
    found.dedup();
    let mut listed: Vec<u32> = inventory.cpus.iter().map(|c| c.id.0).collect();
    listed.sort_unstable();
    listed.dedup();
    if found != listed {
        return Err(Mismatch::Processors {
            listed: listed.len(),
            found: found.len(),
        });
    }
    // The map itself: no two entries may overlap, whatever their order.
    let mut all: Vec<(u64, u64)> = regions
        .iter()
        .map(|r| {
            (
                r.start,
                r.start.saturating_add(r.pages.saturating_mul(4096)),
            )
        })
        .collect();
    all.sort_unstable();
    if all.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(Mismatch::MapOverlaps);
    }
    // Usable RAM as merged ranges.
    let mut ram: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| usable(r.kind))
        .filter_map(|r| Some((r.start, r.start.checked_add(r.pages.checked_mul(4096)?)?)))
        .collect();
    ram.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ram {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    for m in &inventory.memory {
        let (s, e) = (m.extent.start, m.extent.end);
        if !merged.iter().any(|&(a, b)| a <= s && e <= b) {
            return Err(Mismatch::Memory { start: s, end: e });
        }
    }
    Ok(())
}

/// How the program ends. Each terminal state after the first exit attempt
/// leaves its code in RAX while the processor halts, where the harness reads
/// it from outside; nothing else can be observed then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Terminal {
    /// Boot services left; the inert monitor is not entered; halted (F2).
    Exited = 0x4e31_b000_0000_0001,
    /// Both exit attempts failed; halted (F1).
    ExitFailed = 0x4e31_b000_0000_0002,
    /// The map of the successful exit differs from the block's; the
    /// monitor is not entered; halted.
    MapChanged = 0x4e31_b000_0000_0003,
    /// A panic; halted wherever it happened.
    Panic = 0x4e31_b000_0000_00ff,
}

/// Whether a physical range may be read without side effects: every byte in a
/// region of the memory map that is RAM or holds firmware tables (types 0 to
/// 7, 9, 10), never device ranges, unusable, persistent or unaccepted memory.
pub fn readable(regions: &[Region], address: u64, length: usize) -> bool {
    let Some(end) = address.checked_add(length as u64) else {
        return false;
    };
    let mut at = address;
    while at < end {
        let next = regions.iter().find_map(|r| {
            let ok = matches!(r.kind, 0..=7 | 9 | 10);
            let stop = r.start.checked_add(r.pages.checked_mul(4096)?)?;
            (ok && r.start <= at && at < stop).then_some(stop)
        });
        match next {
            Some(stop) => at = stop,
            None => return false,
        }
    }
    address != 0
}

/// The descriptors of a raw UEFI memory map, `stride` bytes apart. `None`
/// for a map whose size or stride does not fit the descriptor layout.
pub fn regions(raw: &[u8], stride: usize) -> Option<Vec<Region>> {
    if stride < 40 || raw.len() % stride != 0 {
        return None;
    }
    let word = |b: &[u8], at: usize, n: usize| openpar_tables::word(b, at, n);
    raw.chunks_exact(stride)
        .map(|d| {
            Some(Region {
                kind: word(d, 0, 4)? as u32,
                start: word(d, 8, 8)?,
                pages: word(d, 24, 8)?,
            })
        })
        .collect()
}

/// UCS-2 text of at most `limit` units, as ASCII with `?` for the rest.
pub fn ascii(units: &[u16]) -> String {
    units
        .iter()
        .take_while(|&&u| u != 0)
        .map(|&u| {
            if (0x20..0x7f).contains(&u) {
                u as u8 as char
            } else {
                '?'
            }
        })
        .collect()
}

/// What to do after an `ExitBootServices` attempt (boundaries F1 and F2;
/// docs/specifications/boot-stage.md, U1, U2, U5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Obtain a fresh memory map and try once more.
    Retry,
    /// Stop for good: no return, no firmware call.
    Halt(Terminal),
}

/// The most attempts: the first, and one retry with a fresh map.
pub const ATTEMPTS: u8 = 2;

/// The decision after attempt `attempt` (counted from 1) ended `succeeded`.
pub const fn after_exit(attempt: u8, succeeded: bool) -> Next {
    if succeeded {
        Next::Halt(Terminal::Exited)
    } else if attempt < ATTEMPTS {
        Next::Retry
    } else {
        Next::Halt(Terminal::ExitFailed)
    }
}

/// Failure injection for the emulated experiments 7 and 8 only (feature
/// `emulation-experiments`): how many exit attempts get a memory map that
/// changed after it was read.
#[cfg(feature = "emulation-experiments")]
pub fn injected_stale_maps(text: &[u8]) -> u8 {
    match text {
        b"change-map-once\n" => 1,
        b"change-map-twice\n" => 2,
        _ => 0,
    }
}

/// Why a monitor image cannot be loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    /// Not a 64-bit little-endian x86-64 executable ELF file.
    NotElf,
    /// The program headers do not fit the file, or there are too many.
    Headers,
    /// A loadable segment that is empty, larger in the file than in memory,
    /// outside the file, not identity-placed, or overflowing.
    Segment,
    /// Loadable segments that overlap, or none.
    Overlap,
    /// The entry point is not in an executable segment.
    Entry,
    /// The image is not where its memory is: not page-aligned, larger than
    /// the contract's image area, or its footprint not inside one extent of
    /// the monitor's memory in the plan.
    Placement,
}

/// One loadable segment: `file` bytes of the image at `offset` go to
/// `address`; the rest of `size` is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub address: u64,
    pub offset: usize,
    pub file: usize,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub entry: u64,
    pub segments: Vec<Segment>,
    /// The first segment's page.
    pub base: u64,
}

/// The most program headers an image may have.
pub const SEGMENTS: usize = 16;

/// Reads a monitor image: a static x86-64 ELF executable whose loadable
/// segments are placed at their physical addresses. Bounded, and every
/// offset is checked against the file.
pub fn image(bytes: &[u8]) -> Result<Image, ImageError> {
    use ImageError as E;
    let w = |at: usize, n: usize| openpar_tables::word(bytes, at, n);
    let ident_ok = bytes.get(..7) == Some(b"\x7fELF\x02\x01\x01".as_slice());
    // Executable (2), x86-64 (62), version 1.
    if !ident_ok || w(16, 2) != Some(2) || w(18, 2) != Some(62) || w(20, 4) != Some(1) {
        return Err(E::NotElf);
    }
    let entry = w(24, 8).ok_or(E::NotElf)?;
    let phoff = w(32, 8).ok_or(E::NotElf)? as usize;
    let (phentsize, phnum) = (
        w(54, 2).ok_or(E::NotElf)?,
        w(56, 2).ok_or(E::NotElf)? as usize,
    );
    if phentsize != 56 || phnum > SEGMENTS {
        return Err(E::Headers);
    }
    let table_end = phnum.checked_mul(56).and_then(|n| n.checked_add(phoff));
    if table_end.is_none_or(|e| e > bytes.len()) {
        return Err(E::Headers);
    }
    let mut segments = Vec::new();
    let mut executable = Vec::new();
    for i in 0..phnum {
        let h = phoff + i * 56;
        let field = |at: usize, n: usize| w(h + at, n).ok_or(E::Headers);
        if field(0, 4)? != 1 {
            continue; // not PT_LOAD
        }
        let (flags, offset, vaddr, paddr) =
            (field(4, 4)?, field(8, 8)?, field(16, 8)?, field(24, 8)?);
        let (file, size) = (field(32, 8)?, field(40, 8)?);
        let in_file = offset
            .checked_add(file)
            .is_some_and(|e| e <= bytes.len() as u64);
        if size == 0
            || file > size
            || !in_file
            || vaddr != paddr
            || vaddr.checked_add(size).is_none()
        {
            return Err(E::Segment);
        }
        let s = Segment {
            address: vaddr,
            offset: offset as usize,
            file: file as usize,
            size,
        };
        if flags & 1 != 0 {
            executable.push(s);
        }
        segments.push(s);
    }
    segments.sort_by_key(|s| s.address);
    if segments.is_empty()
        || segments
            .windows(2)
            .any(|p| p[0].address + p[0].size > p[1].address)
    {
        return Err(E::Overlap);
    }
    if !executable
        .iter()
        .any(|s| s.address <= entry && entry < s.address + s.size)
    {
        return Err(E::Entry);
    }
    let base = segments[0].address & !(v2::PAGE - 1);
    Ok(Image {
        entry,
        segments,
        base,
    })
}

/// The contract's placement for an image, if its footprint lies inside one
/// of the monitor's extents and its segments inside the image area.
pub fn place(img: &Image, monitor: &[Extent]) -> Result<v2::Placement, ImageError> {
    let p = v2::placement(img.base, img.entry).ok_or(ImageError::Placement)?;
    let end = img
        .segments
        .iter()
        .map(|s| s.address + s.size)
        .max()
        .unwrap_or(0);
    let footprint_end = img
        .base
        .checked_add(v2::FOOTPRINT)
        .ok_or(ImageError::Placement)?;
    let fits = monitor
        .iter()
        .any(|m| m.start <= img.base && footprint_end <= m.end);
    if img.base % v2::PAGE != 0 || end > p.image.end || !fits {
        return Err(ImageError::Placement);
    }
    Ok(p)
}

/// Monitor entry failure injection, `emulation-experiments` builds only.
#[cfg(feature = "emulation-experiments")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Injection {
    None,
    /// C2: one byte of the block in the block area flipped.
    BlockCorrupt,
    /// C2: one byte fewer handed over than written.
    BlockTruncate,
    /// C2: a version 1 block written instead.
    BlockVersion1,
    /// C2: another boot instance handed over in the register.
    BootMismatch,
    /// C2: the block's address handed over one page into the area.
    BlockElsewhere,
    /// C3: the monitor's memory allocated once before, so that the real
    /// allocation fails.
    OccupyMonitor,
    /// C3: every free page below 1 MiB allocated before, so that the
    /// start-up page cannot be.
    OccupyStartup,
    /// C4: the bootstrap heap overwritten before the transfer.
    ScrubHeap,
    /// One processor listed twice with two cores in the version 3
    /// block, digest correct: contradictory ownership and identity.
    ContradictoryOwnership,
    /// For an experimental monitor, through R8: C5 and the bring-up
    /// failures (the monitor's `Experiment`, by number).
    Monitor(u64),
}

#[cfg(feature = "emulation-experiments")]
pub fn injection(text: &[u8]) -> Injection {
    match text {
        b"block-corrupt\n" => Injection::BlockCorrupt,
        b"block-truncate\n" => Injection::BlockTruncate,
        b"block-version-1\n" => Injection::BlockVersion1,
        b"boot-mismatch\n" => Injection::BootMismatch,
        b"block-elsewhere\n" => Injection::BlockElsewhere,
        b"occupy-monitor\n" => Injection::OccupyMonitor,
        b"occupy-startup\n" => Injection::OccupyStartup,
        b"scrub-heap\n" => Injection::ScrubHeap,
        b"contradictory-ownership\n" => Injection::ContradictoryOwnership,
        b"monitor-exception\n" => Injection::Monitor(1),
        b"ap-missing\n" => Injection::Monitor(2),
        b"ap-delayed\n" => Injection::Monitor(3),
        b"ap-late\n" => Injection::Monitor(4),
        b"ap-duplicate\n" => Injection::Monitor(5),
        b"ap-identity\n" => Injection::Monitor(6),
        b"ap-concurrent\n" => Injection::Monitor(7),
        b"ap-fault\n" => Injection::Monitor(8),
        b"exhaust-heap\n" => Injection::Monitor(9),
        b"flood-log\n" => Injection::Monitor(10),
        _ => Injection::None,
    }
}

/// An acceptable experimental boot instance identity: 64 bits from the
/// hardware random source, neither 0 nor all ones (what a failed or absent
/// source would most likely produce).
pub fn boot_instance(seed: Option<u64>) -> Result<u64, Refusal> {
    match seed {
        Some(v) if v != 0 && v != u64::MAX => Ok(v),
        _ => Err(Refusal::Identity),
    }
}

/// The processor table of the version 3 block. Every processor of
/// the inventory, with its core and socket (enabled: discovery showed they
/// are exactly the MADT's enabled ones), and every processor the MADT lists
/// but does not enable (unavailable).
pub fn processors(inventory: &InventoryBundle, madt: &[u8]) -> Option<Vec<v3::Processor>> {
    let mut list: Vec<v3::Processor> = inventory
        .cpus
        .iter()
        .map(|c| v3::Processor {
            apic: c.id.0,
            core: c.core.0,
            socket: c.socket.0,
            state: v3::State::Enabled,
        })
        .collect();
    let mut disabled = Vec::new();
    openpar_tables::madt(madt, &mut |e| {
        if let openpar_tables::MadtEntry::Processor {
            apic,
            enabled: false,
            ..
        } = e
        {
            disabled.push(apic);
        }
    })
    .ok()?;
    for apic in disabled {
        if !list.iter().any(|p| p.apic == apic) {
            list.push(v3::Processor {
                apic,
                core: v3::NONE,
                socket: v3::NONE,
                state: v3::State::Unavailable,
            });
        }
    }
    Some(list)
}

/// The local APIC's physical base from the MADT (offset 36, 32 bits).
pub fn lapic_base(madt: &[u8]) -> Option<u64> {
    openpar_tables::word(madt, 36, 4).filter(|&b| b != 0)
}

/// The steps of a transfer to the monitor before the exit: steps 1 to 7 as
/// above, then the boot instance, the monitor image, the allocations, the load, the final map, the
/// version 3 block in the block area, and the transfer's values.
fn prepare_n1c(p: &mut impl Platform, manifest_bytes: &[u8], text: &str) -> Result<Ready, Refusal> {
    let manifest = bootstrap::parse(text, Phase::N1C).map_err(Refusal::Manifest)?;
    let manifest_digest = Digest::of(manifest_bytes);
    p.say(&format!(
        "step manifest ok phase=n1c digest={}",
        hex(&manifest_digest.0)
    ));
    environment(p)?;
    let (inventory_bytes, plan_bytes, monitor) = inputs(p, &manifest)?;
    let entry = bootstrap::entry(&manifest, &monitor).map_err(Refusal::Entry)?;
    if entry != Entry::Enter {
        return Err(Refusal::NotInert);
    }
    p.say(&format!(
        "step digests ok monitor-image={}",
        hex(&manifest.monitor.0)
    ));
    #[cfg(feature = "emulation-experiments")]
    let inject = p
        .read("INJECT.TXT")
        .map_or(Injection::None, |t| injection(&t));
    let inventory =
        bundle::decode_inventory(&inventory_bytes).map_err(|e| Refusal::Bundle(INVENTORY, e))?;
    let plan = bundle::decode_plan(&plan_bytes).map_err(|e| Refusal::Bundle(PLAN, e))?;
    let id = PlanId(word(&manifest.plan));
    let monitor_memory: Vec<Extent> = plan
        .claims
        .iter()
        .filter(|c| c.holder == Holder::Monitor)
        .flat_map(|c| c.memory.iter().copied())
        .collect();
    let steps = bundle::validate(&inventory, &plan, |valid| {
        p.say(&format!(
            "step ownership ok partitions={}",
            valid.partitions().count()
        ));
        let madt = p.madt().ok_or(Refusal::Discovery(Mismatch::NoMadt))?;
        let regions = p
            .memory()
            .ok_or(Refusal::Discovery(Mismatch::NoMemoryMap))?;
        compare(&inventory, &madt, &regions).map_err(Refusal::Discovery)?;
        p.say(&format!(
            "step discovery ok processors={} extents={}",
            inventory.cpus.len(),
            inventory.memory.len()
        ));
        // The boot instance, from the processor's random source.
        let boot = boot_instance(p.boot_seed())?;
        p.say(&format!(
            "step identity plan={:016x} boot-instance={boot:016x} source=rdseed",
            id.0
        ));
        // The image and its placement in the monitor's memory.
        let img = image(&monitor).map_err(Refusal::Image)?;
        let placement = place(&img, &monitor_memory).map_err(Refusal::Image)?;
        // The monitor's memory and the start-up page, allocated now.
        #[cfg(feature = "emulation-experiments")]
        if inject == Injection::OccupyMonitor {
            for m in &monitor_memory {
                let _ = p.allocate_at(m.start, (m.end - m.start) / v2::PAGE);
            }
        }
        for m in &monitor_memory {
            if !p.allocate_at(m.start, (m.end - m.start) / v2::PAGE) {
                return Err(Refusal::Unavailable("monitor-memory"));
            }
        }
        #[cfg(feature = "emulation-experiments")]
        if inject == Injection::OccupyStartup {
            for _ in 0..256 {
                if p.allocate_below(v2::STARTUP_LIMIT).is_none() {
                    break;
                }
            }
        }
        let startup = p
            .allocate_below(v2::STARTUP_LIMIT)
            .ok_or(Refusal::Unavailable("startup-page"))?;
        for s in &img.segments {
            let mut bytes = monitor[s.offset..s.offset + s.file].to_vec();
            bytes.resize(s.size as usize, 0);
            if !p.write(s.address, &bytes) {
                return Err(Refusal::Load);
            }
        }
        p.say(&format!(
            "step monitor loaded base={:#x} entry={:#x} segments={} startup-page={startup:#x}",
            img.base,
            img.entry,
            img.segments.len()
        ));
        let (apic, x2apic) = p.processor();
        let bsp = inventory
            .cpus
            .iter()
            .find(|c| c.id.0 == apic)
            .map(|c| c.core.0)
            .ok_or(Refusal::Discovery(Mismatch::Bootstrap))?;
        let lapic = lapic_base(&madt).ok_or(Refusal::Discovery(Mismatch::MadtInvalid))?;
        // The map after the last allocation: the final allocation state.
        let last = p
            .memory()
            .ok_or(Refusal::Discovery(Mismatch::NoMemoryMap))?;
        let raw: Vec<(u32, u64, u64)> = last.iter().map(|r| (r.kind, r.start, r.pages)).collect();
        let map = v2::normalize(&raw).ok_or(Refusal::Discovery(Mismatch::MapOverlaps))?;
        let block = v2::prepare(
            &valid,
            id,
            BootId(boot),
            manifest_digest.0,
            manifest.monitor.0,
            placement,
            startup,
            bsp,
            lapic,
            x2apic,
            map.clone(),
        );
        // Contract version 3, the version 2 block and the processors.
        let table =
            processors(&inventory, &madt).ok_or(Refusal::Discovery(Mismatch::MadtInvalid))?;
        let block = v3::prepare(block, apic, table);
        let bytes = v3::encode(&block);
        if bytes.len() as u64 > v2::BLOCK_SIZE {
            return Err(Refusal::Handover3(v3::Error::Truncated));
        }
        let expect = v2::Expect {
            boot: BootId(boot),
            placement,
        };
        v3::decode(&bytes, &expect).map_err(Refusal::Handover3)?;
        #[allow(unused_mut)]
        let mut written = bytes.clone();
        #[cfg(feature = "emulation-experiments")]
        match inject {
            Injection::BlockCorrupt => written[bytes.len() / 2] ^= 1,
            Injection::BlockVersion1 => {
                written = handover::encode(&handover::prepare(&valid, id, BootId(boot)))
            }
            Injection::ContradictoryOwnership => {
                let mut other = block.clone();
                let mut twin = other.processors[0];
                twin.core = other.base.cores.last().copied().unwrap_or(twin.core);
                other.processors.push(twin);
                written = v3::encode(&other)
            }
            _ => {}
        }
        if !p.write(placement.block.start, &written) {
            return Err(Refusal::Load);
        }
        p.say(&format!(
            "step handover ok version=3 bytes={} digest={} block-area={:#x} processors={}",
            bytes.len(),
            hex(&Digest::of(&bytes).0),
            placement.block.start,
            block.processors.len()
        ));
        for chunk in bytes.chunks(32) {
            p.say(&format!("handover-hex {}", hex(chunk)));
        }
        #[allow(unused_mut)]
        let mut t = Transfer {
            entry: img.entry,
            block_address: placement.block.start,
            block_length: written.len() as u64,
            boot,
            map: block.base.map.clone(),
            scrub_heap: false,
            selector: 0,
        };
        #[cfg(feature = "emulation-experiments")]
        match inject {
            Injection::BlockTruncate => t.block_length -= 1,
            Injection::BootMismatch => t.boot ^= 1,
            Injection::BlockElsewhere => t.block_address += v2::PAGE,
            Injection::ScrubHeap => t.scrub_heap = true,
            Injection::Monitor(n) => t.selector = n,
            _ => {}
        }
        Ok((bytes, t))
    })
    .map_err(Refusal::Ownership)?;
    let (block, transfer) = steps?;
    p.say("step entry enter");
    p.say("verdict ready-for-transfer");
    Ok(Ready {
        block,
        entry,
        transfer: Some(transfer),
    })
}

/// After the successful exit attempt: the transfer may happen only if the
/// map of that attempt agrees with the block's (contract version 2).
pub fn final_check(t: &Transfer, last: &[Region]) -> bool {
    let raw: Vec<(u32, u64, u64)> = last.iter().map(|r| (r.kind, r.start, r.pages)).collect();
    v2::map_consistent(&t.map, &raw)
}
