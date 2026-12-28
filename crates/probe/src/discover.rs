// SPDX-License-Identifier: Apache-2.0
//! Native discovery under UEFI: from what firmware showed to facts in the
//! portable format (`openpar-capture 2`) that `openparctl import` reads
//! (docs/specifications/firmware-discovery.md).
//!
//! Nothing here touches firmware. `crates/probe/src/firmware.rs` collects the
//! observations, read-only, and hands them over as plain values and byte
//! slices; everything else is safe, bounded and testable on any host.
//!
//! Each aspect of the machine records how it was obtained, on its own:
//!
//! | Aspect | Source here | Recorded as |
//! |---|---|---|
//! | processor enumeration | MADT | observed |
//! | processor capabilities | CPUID of the bootstrap processor only | incomplete |
//! | core and SMT topology | MADT identifiers, cut by the bootstrap processor's CPUID leaf 0xB | derived |
//! | caches | not read | not-observed |
//! | NUMA | SRAT; without one, a single node is assumed | observed, or derived |
//! | memory | UEFI memory map | observed |
//! | PCI | the PCI Root Bridge I/O protocol | observed, or incomplete |
//! | remapping description | DMAR, or its absence from a complete root table | observed |
//! | hardware capabilities | remapping unit registers are not read | not-observed |
//! | operational state | not read; firmware may have set devices up | not-observed |
use core::fmt::{self, Write};
use openpar_tables::{self as tables, DmarEntry, MadtEntry, SratEntry};

/// The version of this discovery, as `tool-version`.
pub const VERSION: &str = "1";

/// Limits of the firmware path. They are smaller than those of `import`,
/// because everything has to fit in the working memory of a UEFI program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub processors: usize,
    pub functions: usize,
    pub descriptors: usize,
    pub tables: usize,
    pub table_bytes: usize,
    pub facts_bytes: usize,
}

pub const LIMITS: Limits = Limits {
    processors: 1_024,
    functions: 4_096,
    descriptors: 1_024,
    tables: 64,
    table_bytes: 1 << 20,
    facts_bytes: 1 << 20,
};

/// One UEFI memory descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub kind: u32,
    pub start: u64,
    pub pages: u64,
}

/// What the bootstrap processor said about itself through CPUID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid {
    /// Leaf 1, ECX bit 5.
    pub vmx: bool,
    /// Leaf 7, EDX bit 15.
    pub hybrid: bool,
    /// Its x2APIC identifier from leaf 0xB, if that leaf exists.
    pub apic: Option<u32>,
    /// Bits of the APIC identifier for the thread, and for everything below
    /// the package, from leaf 0x1F where it exists, else from leaf 0xB.
    pub smt_bits: Option<u32>,
    pub package_bits: Option<u32>,
    /// The bits of the die number, from the shift below the die level to the
    /// shift of the die level, when leaf 0x1F has a die level. Without one,
    /// each package is said to have one die: leaf 0xB cannot tell more.
    pub die_bits: Option<(u32, u32)>,
}

/// One PCI function as the Root Bridge I/O protocol read it. Every field
/// comes from a configuration read that succeeded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Function {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    /// Class, subclass and programming interface.
    pub class: u32,
    /// Header type without the multi-function bit: 1 is a bridge.
    pub header: u8,
    pub secondary: u8,
    pub subordinate: u8,
}

impl Function {
    /// A PCI-to-PCI or CardBus bridge: header type 1 or 2.
    pub fn is_bridge(&self) -> bool {
        self.header == 1 || self.header == 2
    }
}

/// The buses below one root bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Root {
    pub segment: u16,
    pub first: u8,
    pub last: u8,
}

/// The result of reading PCI configuration space through firmware.
#[derive(Clone, Copy, Debug, Default)]
pub struct Pci<'a> {
    /// The protocol was found at all.
    pub protocol: bool,
    pub roots: &'a [Root],
    pub functions: &'a [Function],
    /// Reads that failed. A failed read is never taken as an absent device.
    pub errors: u32,
    /// Root bridges whose bus range could not be read.
    pub unknown_roots: u32,
    /// More functions than the limit.
    pub truncated: bool,
}

/// One ACPI table, or why it could not be read.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    pub signature: [u8; 4],
    pub bytes: Result<&'a [u8], Fetch>,
}

/// Why firmware memory that a table should be in was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// The address is not in memory that the memory map describes.
    Unmapped,
    /// The table says it is longer than the limit.
    TooLarge,
    /// More tables than the limit.
    TooMany,
}

/// How the root of the ACPI tables was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acpi {
    /// No ACPI entry among the configuration tables.
    Absent,
    /// RSDP or root table could not be read.
    Broken(tables::Error),
    /// Every entry of the root table was fetched, or the reason why not is in
    /// its [`Table`].
    Read,
}

/// Everything that firmware showed, collected by the firmware interface.
pub struct Observations<'a> {
    /// The firmware vendor, as a label already.
    pub vendor: &'a str,
    pub firmware_revision: u32,
    /// Self-reported by this program, from the build.
    pub revision: &'a str,
    /// Configuration tables by name, such as `acpi-20` or `smbios3`.
    pub configuration: &'a [&'a str],
    /// More configuration tables than were read.
    pub configuration_truncated: bool,
    pub memory: Option<&'a [Region]>,
    pub acpi: Acpi,
    pub tables: &'a [Table<'a>],
    pub cpuid: Cpuid,
    pub pci: Pci<'a>,
}

/// Room lent by the caller.
pub struct Scratch<'a> {
    /// APIC identifiers, in the order given to processors.
    pub processors: &'a mut [u32],
}

/// Text in a buffer of fixed size. A prefix is kept for the rows that can
/// only be written at the end: the header, the result and the problems. When
/// the body does not fit, it is cut and the prefix says so; a cut row makes
/// the facts unreadable, so a cut export can never be read as complete.
pub struct Out<'a> {
    buffer: &'a mut [u8],
    used: usize,
    pub cut: bool,
}

/// Bytes kept at the start for the rows written last.
pub const PREFIX: usize = 1_024;

impl<'a> Out<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        let used = PREFIX.min(buffer.len());
        Out {
            buffer,
            used,
            cut: false,
        }
    }
    /// How many bytes the facts need.
    pub fn len(&self) -> usize {
        self.used
    }
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }
    pub fn bytes(&self) -> &[u8] {
        &self.buffer[..self.used]
    }
    fn prefix(&mut self, rows: &str) -> bool {
        let room = PREFIX.min(self.buffer.len());
        if rows.len() > room {
            return false;
        }
        self.buffer[..rows.len()].copy_from_slice(rows.as_bytes());
        // Empty rows are skipped by every reader.
        for b in &mut self.buffer[rows.len()..room] {
            *b = b'\n';
        }
        true
    }
}

impl Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.cut {
            return Err(fmt::Error);
        }
        let end = self.used + s.len();
        if end > self.buffer.len() {
            // Back to the end of the last whole row: a row cut short could
            // still read as a valid, different value.
            let start = PREFIX.min(self.buffer.len());
            let body = &self.buffer[start..self.used];
            self.used = start
                + body
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |at| at + 1);
            self.cut = true;
            return Err(fmt::Error);
        }
        self.buffer[self.used..end].copy_from_slice(s.as_bytes());
        self.used = end;
        Ok(())
    }
}

/// A small text in a fixed array, for the prefix.
struct Small<const N: usize> {
    text: [u8; N],
    used: usize,
}

impl<const N: usize> Small<N> {
    fn new() -> Self {
        Small {
            text: [0; N],
            used: 0,
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.used]).unwrap_or("")
    }
}

impl<const N: usize> Write for Small<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.used + s.len();
        if end > N {
            return Err(fmt::Error);
        }
        self.text[self.used..end].copy_from_slice(s.as_bytes());
        self.used = end;
        Ok(())
    }
}

/// Classes of problems, each recorded once.
#[derive(Default)]
struct Problems {
    seen: [Option<&'static str>; 24],
}

impl Problems {
    fn add(&mut self, class: &'static str) {
        if self.seen.contains(&Some(class)) {
            return;
        }
        if let Some(slot) = self.seen.iter_mut().find(|s| s.is_none()) {
            *slot = Some(class);
        }
    }
    fn any(&self) -> bool {
        self.seen.iter().any(Option::is_some)
    }
    fn all(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.seen.iter().flatten().copied()
    }
}

/// The nodes seen, each once.
struct Nodes {
    list: [u32; 64],
    count: usize,
}

impl Default for Nodes {
    fn default() -> Self {
        Nodes {
            list: [0; 64],
            count: 0,
        }
    }
}

impl Nodes {
    fn add(&mut self, n: u32, problems: &mut Problems) {
        if self.list[..self.count].contains(&n) {
            return;
        }
        if self.count == self.list.len() {
            problems.add("node-limit");
            return;
        }
        self.list[self.count] = n;
        self.count += 1;
    }
}

/// What discovery found, for the console and for the exit status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// 0 complete, 3 with problems, 4 cut short.
    pub exit: u8,
    pub processors: usize,
    pub functions: usize,
    pub regions: usize,
    pub tables: usize,
    pub bytes: usize,
}

fn table<'a>(obs: &Observations<'a>, signature: &[u8; 4]) -> Option<Result<&'a [u8], Fetch>> {
    obs.tables
        .iter()
        .find(|t| &t.signature == signature)
        .map(|t| t.bytes)
}

/// How firmware's root bridges compare with its own MCFG description
/// (docs/specifications/firmware-discovery.md, section 5). MCFG describes where
/// configuration space can be decoded, not which buses are in use, so buses
/// of an MCFG window that no root bridge declares are no discrepancy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciConsistency {
    /// Every segment that MCFG describes has a root bridge, and the buses of
    /// every root bridge lie inside an MCFG window of its segment.
    Consistent,
    /// The list of ACPI tables is complete and has no MCFG: firmware
    /// describes no configuration windows to compare with.
    NotDescribed,
    /// MCFG was not read, could not be parsed, or the list of tables is not
    /// complete: nothing is known.
    Unknown,
    /// A segment that MCFG describes has no root bridge, so it was not walked.
    SegmentNotWalked,
    /// A root bridge's buses lie outside every MCFG window of its segment.
    RootOutsideWindows,
}

/// [`PciConsistency`] of `roots` against `mcfg`, the MCFG table's bytes if
/// it was listed; `tables_complete` says whether every table was listed and
/// read. Reads nothing beyond the bytes given.
pub fn pci_consistency(
    roots: &[Root],
    mcfg: Option<Result<&[u8], Fetch>>,
    tables_complete: bool,
) -> PciConsistency {
    let data = match mcfg {
        None if tables_complete => return PciConsistency::NotDescribed,
        None | Some(Err(_)) => return PciConsistency::Unknown,
        Some(Ok(data)) => data,
    };
    let mut walked = true;
    if tables::mcfg(data, &mut |w| {
        walked &= roots.iter().any(|r| u64::from(r.segment) == w.segment);
    })
    .is_err()
    {
        return PciConsistency::Unknown;
    }
    if !walked {
        return PciConsistency::SegmentNotWalked;
    }
    for r in roots {
        let mut inside = false;
        let _ = tables::mcfg(data, &mut |w| {
            inside |= u64::from(r.segment) == w.segment
                && w.first <= u64::from(r.first)
                && u64::from(r.last) <= w.last;
        });
        if !inside {
            return PciConsistency::RootOutsideWindows;
        }
    }
    PciConsistency::Consistent
}

/// Every ACPI table was listed and fetched, so a missing one is absent from
/// firmware's description, not unread.
fn tables_complete(obs: &Observations) -> bool {
    obs.acpi == Acpi::Read && obs.tables.iter().all(|t| t.bytes.is_ok())
}

/// The node of a processor, by its APIC identifier.
fn processor_node(srat: Option<&[u8]>, apic: u32) -> Option<u32> {
    let mut found = None;
    let _ = tables::srat(srat?, &mut |e| {
        if let SratEntry::Processor {
            apic: a,
            domain,
            enabled: true,
        } = e
        {
            if a == apic && found.is_none() {
                found = Some(domain);
            }
        }
    });
    found
}

const PAGE: u64 = 4096;

/// UEFI memory types that an operating system may use once boot services
/// end: loader and boot services code and data, and conventional memory.
/// Firmware still holds the boot services parts while discovery runs.
fn usable(kind: u32) -> bool {
    matches!(kind, 1..=4 | 7)
}

/// Turns the observations into facts. The order of rows does not matter to
/// a reader, but it is fixed, so the same observations give the same bytes.
pub fn facts(obs: &Observations, scratch: &mut Scratch, out: &mut Out) -> Report {
    let mut problems = Problems::default();
    let mut report = Report::default();
    let _ = writeln!(out, "granule bytes={PAGE}");
    for name in obs.configuration {
        let _ = writeln!(out, "x-configuration-table name={name}");
    }
    if obs.configuration_truncated {
        problems.add("configuration-table-limit");
    }
    match obs.acpi {
        Acpi::Absent => problems.add("acpi-absent"),
        Acpi::Broken(_) => problems.add("acpi-root-invalid"),
        Acpi::Read => {}
    }
    for t in obs.tables {
        report.tables += 1;
        let sig = core::str::from_utf8(&t.signature).unwrap_or("????");
        let state = match t.bytes {
            Ok(_) => "read",
            Err(Fetch::Unmapped) => "unmapped",
            Err(Fetch::TooLarge) => "too-large",
            Err(Fetch::TooMany) => "too-many",
        };
        let fine = sig.bytes().all(|b| b.is_ascii_alphanumeric());
        let sig = if fine { sig } else { "other" };
        let _ = writeln!(out, "x-acpi-table name={sig} state={state}");
        if t.bytes.is_err() {
            problems.add("firmware-table");
        }
    }
    let ok = |s: &[u8; 4]| table(obs, s).and_then(Result::ok);
    let (madt, srat, dmar) = (ok(b"APIC"), ok(b"SRAT"), ok(b"DMAR"));

    // Processors: the bootstrap processor first, then the MADT's order, as
    // Linux numbers them. A processor listed in both forms counts once.
    let mut count = 0;
    let bsp = obs.cpuid.apic;
    if let Some(apic) = bsp {
        if madt.is_some() && !scratch.processors.is_empty() {
            scratch.processors[0] = apic;
            count = 1;
        }
    }
    let mut enumerated = false;
    let mut limited = false;
    let mut hidden = false;
    if let Some(data) = madt {
        let mut listed_bsp = false;
        let result = tables::madt(data, &mut |e| {
            if let MadtEntry::Processor {
                apic,
                enabled,
                online_capable,
                x2apic,
            } = e
            {
                let everybody = if x2apic { u32::MAX } else { 0xff };
                if apic == everybody {
                    return;
                }
                // docs/specifications/firmware-discovery.md, section 4: one that firmware could bring online
                // later is not listed, so the list is not complete.
                if !enabled {
                    hidden |= online_capable;
                    return;
                }
                if Some(apic) == bsp {
                    listed_bsp = true;
                    return;
                }
                if scratch.processors[..count].contains(&apic) {
                    return;
                }
                if count == scratch.processors.len() {
                    problems.add("processor-limit");
                    limited = true;
                    return;
                }
                scratch.processors[count] = apic;
                count += 1;
            }
        });
        match result {
            Ok(()) if bsp.is_none() || listed_bsp => enumerated = true,
            Ok(()) => problems.add("bootstrap-processor-not-listed"),
            Err(_) => problems.add("firmware-table"),
        }
        if hidden {
            problems.add("processor-online-capable");
        }
    } else {
        problems.add("processors-not-described");
    }
    let processors = if enumerated {
        &scratch.processors[..count]
    } else {
        &[][..]
    };
    report.processors = processors.len();

    // Topology from the bootstrap processor's description, for every one.
    let (smt, package) = match (obs.cpuid.smt_bits, obs.cpuid.package_bits) {
        (Some(s), Some(p)) if s <= p && p < 32 => (Some(s), Some(p)),
        _ => (None, None),
    };
    // A die level has to lie between the threads and the package.
    let die = match (obs.cpuid.die_bits, smt, package) {
        (Some((low, high)), Some(s), Some(p)) if s <= low && low <= high && high <= p => {
            Some((low, high))
        }
        (None, ..) => None,
        _ => {
            problems.add("topology-not-described");
            None
        }
    };
    let part = |apic: u32, low: u32, high: u32| (apic >> low) & ((1u32 << (high - low)) - 1);
    let mut nodes = Nodes::default();
    if let Some(data) = srat {
        let mut broken = false;
        let r = tables::srat(data, &mut |e| match e {
            SratEntry::Processor {
                domain,
                enabled: true,
                ..
            }
            | SratEntry::Memory {
                domain,
                enabled: true,
                ..
            } if domain > 0xffff => broken = true,
            _ => {}
        });
        if r.is_err() || broken {
            problems.add("firmware-table");
        }
    }
    let srat = srat.filter(|d| tables::srat(d, &mut |_| {}).is_ok());
    let kind = if obs.cpuid.hybrid {
        "unknown"
    } else {
        "uniform"
    };
    let mut sibling_seen = false;
    if let (Some(s), Some(p)) = (smt, package) {
        for (i, apic) in processors.iter().enumerate() {
            let node = match srat {
                Some(_) => processor_node(srat, *apic).unwrap_or_else(|| {
                    problems.add("numa-incomplete");
                    0
                }),
                None => 0,
            };
            nodes.add(node, &mut problems);
            // Named by the hardware thread identifier; the position in the
            // MADT is this environment's own number for it.
            let (core, pkg) = (part(*apic, s, p), *apic >> p);
            let die = die.map_or(0, |(low, high)| part(*apic, low, high));
            let _ = writeln!(
                out,
                "cpu id={apic} package={pkg} die={die} core={core} node={node} kind={kind} number={i}"
            );
            if s > 0 {
                let same = |a: &u32| (*a >> s) == (*apic >> s) && a != apic;
                sibling_seen |= processors.iter().any(same);
            }
        }
    } else if !processors.is_empty() {
        problems.add("topology-not-described");
    }
    let smt_state = match smt {
        Some(0) => "off",
        Some(_) if sibling_seen => "on",
        _ => "unknown",
    };
    let _ = writeln!(out, "smt state={smt_state}");

    // Memory, split by the SRAT's ranges where there is one.
    let mut memory_ok = false;
    if let Some(regions) = obs.memory {
        memory_ok = true;
        for r in regions {
            report.regions += 1;
            let Some(end) = r
                .pages
                .checked_mul(PAGE)
                .and_then(|b| r.start.checked_add(b))
            else {
                problems.add("memory-map-invalid");
                memory_ok = false;
                continue;
            };
            if r.pages == 0 {
                continue;
            }
            if usable(r.kind) {
                let mut at = r.start;
                while at < end {
                    let mut piece = (end, 0, false);
                    if let Some(data) = srat {
                        let _ = tables::srat(data, &mut |e| {
                            if let SratEntry::Memory {
                                start,
                                end: e_end,
                                domain,
                                enabled: true,
                                ..
                            } = e
                            {
                                if start <= at && at < e_end && !piece.2 {
                                    piece = (e_end.min(end), domain, true);
                                } else if at < start && start < piece.0 && !piece.2 {
                                    piece.0 = start;
                                }
                            }
                        });
                        if !piece.2 {
                            problems.add("numa-incomplete");
                        }
                    }
                    let (to, node, _) = piece;
                    nodes.add(node, &mut problems);
                    let _ = writeln!(
                        out,
                        "memory start={at:#x} end={to:#x} node={node} x-uefi-type={}",
                        r.kind
                    );
                    at = to;
                }
            } else {
                let _ = writeln!(
                    out,
                    "reserved start={:#x} end={end:#x} reason=firmware x-uefi-type={}",
                    r.start, r.kind
                );
            }
        }
    } else {
        problems.add("memory-map-unavailable");
    }
    if nodes.count == 0 {
        nodes.add(0, &mut problems);
    }
    let sorted = &mut nodes.list[..nodes.count];
    sorted.sort_unstable();
    for n in sorted.iter() {
        let _ = writeln!(out, "node id={n}");
    }

    // Firmware's description of DMA remapping, without touching the units.
    let complete = tables_complete(obs);
    let mut remapping = "not-observed";
    let mut firmware_dma: [(u16, u8, u8, u8); 64] = [(0, 0, 0, 0); 64];
    let mut firmware_dma_count = 0;
    let mut dmar_read = false;
    let mut steps_unresolved = false;
    let mut scopes_broken = false;
    match (dmar, table(obs, b"DMAR")) {
        (Some(data), _) => {
            let mut units = 0;
            let parsed = tables::dmar(data, &mut |e| match e {
                DmarEntry::Unit { .. } => units += 1,
                DmarEntry::Region {
                    segment,
                    base,
                    limit,
                    scopes,
                } => {
                    let _ = writeln!(
                        out,
                        "reserved start={base:#x} end={:#x} reason=device-dma",
                        limit.saturating_add(1)
                    );
                    // Every function that a scope names, and for a bridge scope
                    // (kind 2) the bridge and everything below it. A scope
                    // that cannot be read or followed, or a region that names
                    // no function, leaves firmware's reliance open for all.
                    let segment = segment as u16;
                    let mut named = false;
                    let hold = |at: (u16, u8, u8, u8),
                                list: &mut [(u16, u8, u8, u8); 64],
                                n: &mut usize| {
                        if *n < list.len() {
                            list[*n] = at;
                            *n += 1;
                            true
                        } else {
                            false
                        }
                    };
                    let read = tables::scopes(scopes, &mut |s| {
                        if s.kind != 1 && s.kind != 2 {
                            return;
                        }
                        named = true;
                        let Some((bus, dev, func)) =
                            resolve(obs.pci.functions, segment, s.bus, s.path)
                        else {
                            steps_unresolved = true;
                            return;
                        };
                        // A function that is not listed could be any that
                        // was not seen.
                        let listed = obs.pci.functions.iter().any(|f| {
                            (f.segment, f.bus, f.device, f.function) == (segment, bus, dev, func)
                        });
                        if !listed {
                            steps_unresolved = true;
                            return;
                        }
                        if !hold(
                            (segment, bus, dev, func),
                            &mut firmware_dma,
                            &mut firmware_dma_count,
                        ) {
                            steps_unresolved = true;
                        }
                        if s.kind == 2 {
                            let bridge = obs.pci.functions.iter().find(|f| {
                                (f.segment, f.bus, f.device, f.function)
                                    == (segment, bus, dev, func)
                                    && f.is_bridge()
                            });
                            let Some(b) = bridge else {
                                steps_unresolved = true;
                                return;
                            };
                            for f in obs.pci.functions.iter().filter(|f| {
                                f.segment == segment
                                    && b.secondary <= f.bus
                                    && f.bus <= b.subordinate
                            }) {
                                let at = (f.segment, f.bus, f.device, f.function);
                                if !hold(at, &mut firmware_dma, &mut firmware_dma_count) {
                                    steps_unresolved = true;
                                }
                            }
                        }
                    });
                    if read.is_err() {
                        scopes_broken = true;
                        steps_unresolved = true;
                    }
                    if !named {
                        steps_unresolved = true;
                    }
                }
                DmarEntry::Other { .. } => {}
            });
            match parsed {
                Ok(h) => {
                    dmar_read = true;
                    remapping = "observed";
                    let yes = |b: bool| if b { "yes" } else { "no" };
                    // A table that describes no unit shows no remapping
                    // hardware, and is not the absence of a table either.
                    let vtd = if units > 0 { "yes" } else { "unknown" };
                    let _ = writeln!(out, "feature name=vt-d state={vtd}");
                    let _ = writeln!(
                        out,
                        "feature name=interrupt-remapping-advertised state={}",
                        yes(h.interrupt_remapping)
                    );
                    let _ = writeln!(out, "x-dmar units={units}");
                }
                Err(_) => problems.add("firmware-table"),
            }
        }
        (None, Some(_)) => {}
        (None, None) if complete => {
            // Firmware listed every table, and none describes remapping.
            remapping = "observed";
            let _ = writeln!(out, "feature name=vt-d state=no");
        }
        (None, None) => {}
    }
    if steps_unresolved {
        problems.add("remapping-scope-unresolved");
    }
    if scopes_broken {
        problems.add("firmware-table");
    }

    // PCI functions as firmware's root bridges showed them. `complete` is
    // scoped (docs/specifications/firmware-discovery.md, section 5): every root bridge found and every bus
    // of its range read without error, and no unexplained difference from
    // firmware's MCFG description. It never says that the hardware has no
    // other device.
    let pci = obs.pci;
    let consistency = pci_consistency(pci.roots, table(obs, b"MCFG"), tables_complete(obs));
    let consistent = matches!(
        consistency,
        PciConsistency::Consistent | PciConsistency::NotDescribed
    );
    let pci_complete = pci.protocol
        && !pci.roots.is_empty()
        && pci.errors == 0
        && pci.unknown_roots == 0
        && !pci.truncated
        && consistent;
    if pci.protocol {
        let _ = writeln!(
            out,
            "pci list={}",
            if pci_complete { "complete" } else { "unknown" }
        );
    }
    if pci.errors > 0 {
        problems.add("pci-read-error");
    }
    if pci.truncated {
        problems.add("pci-limit");
    }
    if pci.protocol && pci.roots.is_empty() || pci.unknown_roots > 0 {
        problems.add("pci-roots-not-described");
    }
    if pci.protocol {
        match consistency {
            PciConsistency::SegmentNotWalked => problems.add("pci-segment-not-walked"),
            PciConsistency::RootOutsideWindows => problems.add("pci-root-outside-mcfg"),
            PciConsistency::Unknown => problems.add("pci-description-unknown"),
            PciConsistency::Consistent | PciConsistency::NotDescribed => {}
        }
    }
    for f in pci.functions {
        report.functions += 1;
        let at = Address(f.segment, f.bus, f.device, f.function);
        let is_root = pci
            .roots
            .iter()
            .any(|r| r.segment == f.segment && r.first == f.bus);
        let parent = if is_root {
            None
        } else {
            pci.functions.iter().find(|b| {
                b.is_bridge() && b.segment == f.segment && b.secondary == f.bus && b.secondary != 0
            })
        };
        let mut place = Small::<32>::new();
        let _ = match (is_root, parent) {
            (true, _) => write!(place, "root"),
            (false, Some(b)) => {
                write!(place, "{}", Address(b.segment, b.bus, b.device, b.function))
            }
            (false, None) => write!(place, "unknown"),
        };
        let place = place.as_str();
        if f.is_bridge() {
            let _ = writeln!(
                out,
                "bridge at={at} secondary={} subordinate={} class={:06x} parent={place}",
                f.secondary, f.subordinate, f.class
            );
        } else {
            let held = firmware_dma[..firmware_dma_count]
                .contains(&(f.segment, f.bus, f.device, f.function));
            // A scope that could not be followed could name any function.
            let firmware = match (dmar_read && !steps_unresolved, held) {
                (_, true) => "yes",
                (true, false) => "no",
                (false, false) => "unknown",
            };
            let _ = writeln!(
                out,
                "device at={at} class={:06x} parent={place} firmware-dma={firmware}",
                f.class
            );
        }
    }

    // What the bootstrap processor says of itself.
    let _ = writeln!(
        out,
        "feature name=vmx state={}",
        if obs.cpuid.vmx { "yes" } else { "no" }
    );

    let rows: [(&str, &str); 11] = [
        (
            "processor-enumeration",
            match (enumerated, limited || hidden) {
                (true, false) => "observed",
                (true, true) => "incomplete",
                (false, _) => "not-observed",
            },
        ),
        ("processor-capabilities", "incomplete"),
        (
            "core-topology",
            if smt.is_some() && enumerated {
                "derived"
            } else {
                "not-observed"
            },
        ),
        (
            "smt-topology",
            if smt.is_some() && enumerated {
                "derived"
            } else {
                "not-observed"
            },
        ),
        ("cache-topology", "not-observed"),
        (
            "numa",
            // A processor or range that the SRAT does not cover was put on
            // node 0, which is a guess: then NUMA is not observed in full.
            match (
                srat.is_some(),
                problems.seen.contains(&Some("numa-incomplete")),
            ) {
                (true, false) => "observed",
                (true, true) => "incomplete",
                (false, _) => "derived",
            },
        ),
        (
            "memory",
            if memory_ok {
                "observed"
            } else {
                "not-observed"
            },
        ),
        (
            "pci",
            match (pci.protocol, pci_complete) {
                (true, true) => "observed",
                (true, false) => "incomplete",
                (false, _) => "not-observed",
            },
        ),
        ("remapping-description", remapping),
        ("hardware-capabilities", "not-observed"),
        ("operational-state", "not-observed"),
    ];
    for (aspect, state) in rows {
        let _ = writeln!(out, "completeness aspect={aspect} state={state}");
    }
    if srat.is_none() {
        let _ = writeln!(out, "x-numa no SRAT, so one node is assumed");
    }

    // The rows written last go to the front.
    report.exit = if out.cut {
        problems.add("budget-exhausted");
        4
    } else if problems.any() {
        3
    } else {
        0
    };
    let mut head = Small::<{ PREFIX }>::new();
    let state = match report.exit {
        0 => "complete",
        3 => "problems",
        _ => "truncated",
    };
    let _ = write!(
        head,
        "openpar-capture 2\nx-source uefi\n\
         discovery setting=environment value=uefi\n\
         discovery setting=tool-version value={VERSION}\n\
         discovery setting=revision value={}\n\
         discovery setting=revision-basis value=self-reported\n\
         discovery setting=firmware-vendor value={}\n\
         discovery setting=firmware-revision value={:#x}\n\
         discovery setting=exit-status value={}\n\
         discovery setting=completeness value={state}\n",
        obs.revision, obs.vendor, obs.firmware_revision, report.exit
    );
    for class in problems.all() {
        let _ = writeln!(head, "problem class={class}");
    }
    // The whole length, so that a file cut short on its way to the medium,
    // or with more after it, is not taken for these facts.
    let _ = writeln!(head, "length bytes={}", out.len());
    if !out.prefix(head.as_str()) {
        report.exit = 4;
    }
    report.bytes = out.len();
    report
}

/// One function that a device answered for, from its configuration space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    pub function: u8,
    pub class: u32,
    pub header: u8,
    pub secondary: u8,
    pub subordinate: u8,
}

/// What one device number on one bus holds, by configuration reads of
/// `read(function, register)`, which gives None when firmware reports an
/// error. Returns how many functions answered, the reads made and the reads
/// or answers that went wrong; each of those makes the list incomplete.
///
/// Function 0 decides: without it the device is absent; without its header
/// it is unknown whether there are others, since a device with one function
/// may answer for all eight numbers.
pub fn scan_device(
    read: &mut dyn FnMut(u8, u8) -> Option<u32>,
    found: &mut [Answer; 8],
) -> (usize, u32, u32) {
    let (mut count, mut reads, mut errors) = (0, 0, 0);
    for function in 0..8u8 {
        reads += 1;
        let Some(id) = read(function, 0) else {
            errors += 1;
            if function == 0 {
                break;
            }
            continue;
        };
        match id & 0xffff {
            // All ones is how a read of an absent function ends.
            0xffff if function == 0 => break,
            0xffff => continue,
            // No vendor, or "not ready yet": what is there is unknown.
            0x0000 | 0x0001 => {
                errors += 1;
                if function == 0 {
                    break;
                }
                continue;
            }
            _ => {}
        }
        reads += 3;
        let (Some(class), Some(header), Some(buses)) = (
            read(function, 0x08),
            read(function, 0x0c),
            read(function, 0x18),
        ) else {
            errors += 1;
            if function == 0 {
                break;
            }
            continue;
        };
        let kind = ((header >> 16) & 0x7f) as u8;
        // Types 0, 1 and 2 exist; another is a read gone wrong.
        if kind > 2 {
            errors += 1;
            if function == 0 {
                break;
            }
            continue;
        }
        // A CardBus bridge keeps its bus numbers where a PCI one does.
        let bridge = kind == 1 || kind == 2;
        found[count] = Answer {
            function,
            class: class >> 8,
            header: kind,
            secondary: if bridge { (buses >> 8) as u8 } else { 0 },
            subordinate: if bridge { (buses >> 16) as u8 } else { 0 },
        };
        count += 1;
        // Not a multi-function device: no functions beyond 0.
        if function == 0 && header & (1 << 23) == 0 {
            break;
        }
    }
    (count, reads, errors)
}

/// Whether a root's range of buses meets one already listed on its segment.
pub fn overlaps(roots: &[Root], segment: u16, first: u8, last: u8) -> bool {
    roots
        .iter()
        .any(|r| r.segment == segment && r.first <= last && first <= r.last)
}

/// A PCI address in the form of the facts.
struct Address(u16, u8, u8, u8);

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{:x}",
            self.0, self.1, self.2, self.3
        )
    }
}

/// The function that a DMAR device scope names: from the start bus, each step
/// is a device and function; every step but the last must be a bridge whose
/// secondary bus the next step is on.
fn resolve(functions: &[Function], segment: u16, bus: u8, path: &[u8]) -> Option<(u8, u8, u8)> {
    let mut bus = bus;
    let steps = path.chunks_exact(2);
    let count = steps.len();
    for (i, s) in steps.enumerate() {
        let (dev, func) = (s[0], s[1]);
        if i + 1 == count {
            return Some((bus, dev, func));
        }
        let bridge = functions.iter().find(|f| {
            (f.segment, f.bus, f.device, f.function) == (segment, bus, dev, func) && f.is_bridge()
        })?;
        bus = bridge.secondary;
    }
    None
}

/// The firmware vendor as a label: letters, digits and `.`, `_`, `-` kept,
/// anything else a hyphen, at most 64 characters, `unknown` if empty.
pub fn vendor_label(units: impl Iterator<Item = u16>, out: &mut [u8; 64]) -> usize {
    let mut n = 0;
    for u in units.take(64) {
        let c = u8::try_from(u)
            .ok()
            .filter(|c| c.is_ascii_alphanumeric() || b"._-".contains(c));
        out[n] = c.unwrap_or(b'-');
        n += 1;
    }
    if n == 0 {
        out[..7].copy_from_slice(b"unknown");
        n = 7;
    }
    n
}

/// Reads the bus range of a root bridge from the ACPI resource descriptors
/// that its Configuration function returns: a QWORD address space
/// descriptor (0x8a) of resource type 2. Ends at the end tag (0x79).
pub fn bus_range(descriptors: &[u8]) -> Option<(u8, u8)> {
    let mut at = 0;
    let mut found = None;
    while at < descriptors.len() {
        match descriptors[at] {
            // The end tag: the range, if exactly one was described.
            0x79 => return found,
            0x8a => {
                let length = tables::word(descriptors, at + 1, 2)? as usize;
                let d = descriptors.get(at..at.checked_add(3 + length)?)?;
                if d.get(3) == Some(&2) {
                    // A second range of buses: which one holds is unclear.
                    if found.is_some() {
                        return None;
                    }
                    let first = tables::word(d, 14, 8)?;
                    let count = tables::word(d, 38, 8)?;
                    let last = first.checked_add(count)?.checked_sub(1)?;
                    found = Some((u8::try_from(first).ok()?, u8::try_from(last).ok()?));
                }
                at += 3 + length;
            }
            _ => return None,
        }
    }
    // No end tag within what was read: the list may go on.
    None
}
