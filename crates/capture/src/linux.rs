// SPDX-License-Identifier: Apache-2.0
//! Reads what `tools/discover.sh` captured on Linux and writes facts.
//!
//! This is the only code in the workspace that knows Linux file names or the
//! layout of x86 firmware tables. It reads a directory of copies, never a live
//! system, so it runs anywhere.
use crate::{tables, Reasons, MAX_REASONS};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;
use std::{fs, io::Read};

const MAX_FILE: u64 = 4 << 20;
const MAX_ENTRIES: usize = 70_000;
/// The lists at the top of a capture name every file, so they may be larger.
const MAX_LIST: u64 = 32 << 20;
/// All files of a capture together. A laptop needs a few megabytes. Every step
/// below is at most linear in what was read, or bounded by the entry limits.
const MAX_TOTAL: u64 = 256 << 20;
/// Device scopes in the DMAR table. Real tables have tens.
const MAX_SCOPES: usize = 4_096;

struct Capture<'a> {
    root: &'a Path,
    /// Bytes read so far, so that many files cannot add up without limit.
    read: Cell<u64>,
}

impl Capture<'_> {
    fn bytes(&self, name: &str) -> Option<Vec<u8>> {
        let left = MAX_TOTAL.saturating_sub(self.read.get());
        let mut data = vec![];
        let file = fs::File::open(self.root.join("files").join(name)).ok()?;
        file.take(MAX_FILE.min(left) + 1)
            .read_to_end(&mut data)
            .ok()?;
        self.read.set(self.read.get() + data.len() as u64);
        (data.len() as u64 <= MAX_FILE && self.read.get() <= MAX_TOTAL).then_some(data)
    }
    fn too_large(&self) -> bool {
        self.read.get() > MAX_TOTAL
    }
    fn text(&self, name: &str) -> Option<String> {
        let text = String::from_utf8(self.bytes(name)?).ok()?;
        Some(text.trim().to_string())
    }
    fn number(&self, name: &str) -> Option<u64> {
        self.text(name)?.parse().ok()
    }
    /// Entries of a directory that start with `prefix`, sorted.
    fn list(&self, name: &str, prefix: &str) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.root.join("files").join(name)) else {
            return vec![];
        };
        let mut names: Vec<String> = entries
            .take(MAX_ENTRIES)
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort();
        names
    }
}

/// The parts of a Linux list such as `0-3,8`, without expanding them.
fn parts(text: &str) -> Option<Vec<(u64, u64)>> {
    let mut all = vec![];
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
        if a > b {
            return None;
        }
        all.push((a, b));
    }
    Some(all)
}

/// Linux lists such as `0-3,8`. Refused if they name more than the entry
/// limit, counting repetitions, so that the work stays linear in the limit.
/// The size of a range is counted without overflow: `0-18446744073709551615`
/// names 2^64 entries, which no `u64` holds, and is refused like any other
/// range above the limit, before anything is expanded.
fn ranges(text: &str) -> Option<BTreeSet<u64>> {
    let mut all = BTreeSet::new();
    let mut named = 0u64;
    for (a, b) in parts(text)? {
        // `parts` gives `a <= b`, so `b - a` cannot overflow; the `+ 1` can.
        named = named.saturating_add((b - a).saturating_add(1));
        if named > MAX_ENTRIES as u64 {
            return None;
        }
        all.extend(a..=b);
    }
    Some(all)
}

/// A text file beside `files`, if it is not larger than `limit`.
fn small(path: &Path, limit: u64) -> Option<String> {
    let mut data = vec![];
    fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut data)
        .ok()?;
    let fits = data.len() as u64 <= limit;
    fits.then_some(String::from_utf8(data).ok()?)
}

/// Adds a reason, unless there are already more than can be shown.
fn note(wrong: &mut Reasons, reason: String) {
    if wrong.len() < MAX_REASONS {
        wrong.push(reason);
    }
}

/// A function named in a DMAR table: start bus and steps below it.
struct Scope {
    segment: u64,
    bus: u64,
    path: Vec<(u64, u64)>,
    /// Covers everything below, not only the function itself.
    subtree: bool,
}

/// A remapping unit.
struct Unit {
    /// Address of its registers, which Linux reports as well.
    base: u64,
    segment: u64,
    /// Serves every device of the segment that no other unit names.
    rest: bool,
    scopes: Vec<Scope>,
}

#[derive(Default)]
struct Dmar {
    /// Firmware says that interrupt remapping is supported.
    remapping: bool,
    units: Vec<Unit>,
    /// Segments with a region that names no function.
    lost: BTreeSet<u64>,
    firmware: Vec<Scope>,
    /// Inclusive end, as in the table.
    regions: Vec<(u64, u64)>,
}

/// Parses the ACPI DMAR table, with the shared parser of `openpar-tables`.
/// Returns nothing if any length is off.
fn dmar(data: &[u8]) -> Option<Dmar> {
    let mut table = Dmar::default();
    let mut broken = false;
    let header = openpar_tables::dmar(data, &mut |entry| {
        if broken {
            return;
        }
        match entry {
            openpar_tables::DmarEntry::Unit {
                base,
                segment,
                include_all,
                scopes: raw,
            } => {
                let mut unit = Unit {
                    base,
                    segment,
                    rest: include_all,
                    scopes: vec![],
                };
                let too_many =
                    table.units.iter().map(|u| u.scopes.len()).sum::<usize>() > MAX_SCOPES;
                if scopes(raw, segment, &mut unit.scopes).is_none() || too_many {
                    broken = true;
                }
                table.units.push(unit);
            }
            openpar_tables::DmarEntry::Region {
                segment,
                base,
                limit,
                scopes: raw,
            } => {
                table.regions.push((base, limit));
                let before = table.firmware.len();
                if scopes(raw, segment, &mut table.firmware).is_none() {
                    broken = true;
                }
                if table.firmware.len() == before {
                    table.lost.insert(segment);
                }
            }
            openpar_tables::DmarEntry::Other { .. } => {}
        }
    })
    .ok()?;
    if broken {
        return None;
    }
    table.remapping = header.interrupt_remapping;
    Some(table)
}

fn scopes(body: &[u8], segment: u64, out: &mut Vec<Scope>) -> Option<()> {
    let mut full = false;
    openpar_tables::scopes(body, &mut |s| {
        // 1 is an endpoint and 2 a bridge with everything below it. The other
        // kinds are interrupt controllers and timers.
        if s.kind == 1 || s.kind == 2 {
            if out.len() >= MAX_SCOPES {
                full = true;
                return;
            }
            let path = s.steps().map(|(d, f)| (u64::from(d), u64::from(f)));
            out.push(Scope {
                segment,
                bus: u64::from(s.bus),
                path: path.collect(),
                subtree: s.kind == 2,
            });
        }
    })
    .ok()?;
    (!full).then_some(())
}

struct Function {
    segment: u64,
    bus: u64,
    device: u64,
    function: u64,
    /// Secondary and subordinate bus of a bridge.
    buses: Option<(u64, u64)>,
    /// The physical function of a virtual one.
    physical: Option<String>,
}

fn function(address: &str) -> Option<Function> {
    let (rest, f) = address.split_once('.')?;
    let parts: Vec<&str> = rest.split(':').collect();
    let hex = |s: &str, digits| {
        (s.len() == digits)
            .then(|| u64::from_str_radix(s, 16).ok())
            .flatten()
    };
    match parts[..] {
        [s, b, d] => Some(Function {
            segment: hex(s, 4)?,
            bus: hex(b, 2)?,
            device: hex(d, 2)?,
            function: hex(f, 1)?,
            buses: None,
            physical: None,
        }),
        _ => None,
    }
}

/// Where a scope leads. It depends only on the scope, so it is worked out once
/// and then compared with each function.
struct Resolved {
    segment: u64,
    /// The function that the path ends at.
    at: (u64, u64, u64),
    /// Buses below it, if it is a bridge and the scope covers its subtree.
    below: Option<(u64, u64)>,
}

impl Resolved {
    fn covers(&self, f: &Function) -> bool {
        self.segment == f.segment
            && ((f.bus, f.device, f.function) == self.at
                || self.below.is_some_and(|(s, e)| (s..=e).contains(&f.bus)))
    }
}

fn resolve(scope: &Scope, all: &BTreeMap<String, Function>) -> Option<Resolved> {
    let mut bus = scope.bus;
    let mut path = scope.path.iter().peekable();
    while let Some(&(device, function)) = path.next() {
        let here = all.get(&format!(
            "{:04x}:{bus:02x}:{device:02x}.{function:x}",
            scope.segment
        ));
        let buses = here.and_then(|o| o.buses);
        if path.peek().is_none() {
            return Some(Resolved {
                segment: scope.segment,
                at: (bus, device, function),
                below: buses.filter(|_| scope.subtree),
            });
        }
        bus = buses?.0;
    }
    None
}

/// What each leading byte adds to the checksum.
const CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = (byte as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            let carry = if crc >> 31 == 1 { 0x04c1_1db7 } else { 0 };
            crc = crc << 1 ^ carry;
            bit += 1;
        }
        table[byte] = crc;
        byte += 1;
    }
    table
};

/// The checksum that POSIX defines for the `cksum` command.
pub fn cksum(data: &[u8]) -> u32 {
    let mut length = data.len();
    let mut tail = vec![];
    while length > 0 {
        tail.push((length & 0xff) as u8);
        length >>= 8;
    }
    let step = |crc: u32, byte: &u8| {
        let at = (crc >> 24) as u8 ^ byte;
        crc << 8 ^ CRC[usize::from(at)]
    };
    !data.iter().chain(&tail).fold(0, step)
}

fn m_len(path: &Path) -> u64 {
    fs::symlink_metadata(path).map_or(u64::MAX, |m| m.len())
}

/// Compares every file with the list that the capture ended with. This finds
/// accidents, such as a copy that was cut short. It does not find forgery.
fn undamaged(directory: &Path, version: u8, wrong: &mut Reasons) {
    let Some(list) = small(&directory.join("manifest.txt"), MAX_LIST) else {
        wrong.push("E_CAPTURE_INCOMPLETE the capture has no manifest, so it did not finish".into());
        return;
    };
    let mut listed = BTreeSet::new();
    let mut total = 0u64;
    for line in list.lines().take(MAX_ENTRIES) {
        let mut words = line.splitn(3, ' ');
        let mut next = || words.next();
        let (sum, size, name) = (next(), next(), next().unwrap_or(""));
        // Looked at before it is opened, since a name could lead anywhere.
        let inside = !name.starts_with('/') && !name.split('/').any(|part| part == "..");
        let path = directory.join(name);
        let plain = fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && Some(m.len().to_string().as_str()) == size);
        // A missing file counts as damaged below, not as large.
        let size = fs::symlink_metadata(&path).map_or(0, |m| m.len());
        total = total.saturating_add(size);
        if total > MAX_TOTAL {
            wrong.push(format!(
                "E_LIMIT the capture holds more than {MAX_TOTAL} bytes"
            ));
            return;
        }
        let same = inside
            && plain
            && m_len(&path) <= MAX_FILE
            && fs::read(&path).is_ok_and(|d| sum == Some(cksum(&d).to_string().as_str()));
        if !same {
            wrong.push(format!(
                "E_CAPTURE_DAMAGED {name:?} is not as it was captured"
            ));
        }
        listed.insert(name);
    }
    let mut needed = vec!["format.txt", "links.txt", "problems.txt", "missing.txt"];
    if version >= 2 {
        needed.push("provenance.txt");
    }
    for name in needed {
        if !listed.contains(name) {
            wrong.push(format!("E_CAPTURE_DAMAGED {name:?} is not in the manifest"));
        }
    }
    let log = "kernel-iommu.txt";
    if directory.join(log).exists() && !listed.contains(log) {
        wrong.push(format!("E_CAPTURE_DAMAGED {log:?} is not in the manifest"));
    }
    let mut open = vec![directory.join("files"), directory.join("protected")];
    while let Some(next) = open.pop() {
        for entry in fs::read_dir(&next).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = path.strip_prefix(directory).ok().and_then(|n| n.to_str());
            if path.is_dir() {
                open.push(path);
            } else if !name.is_some_and(|n| listed.contains(n)) {
                note(
                    wrong,
                    format!("E_CAPTURE_DAMAGED {name:?} is not in the manifest"),
                );
            }
        }
    }
}

/// How a capture is to be read.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Accept a capture of format 1, which has no provenance. It is never
    /// upgraded: its facts say that it is legacy and that nothing is known
    /// about how it was made.
    pub legacy: bool,
}

/// What `tools/discover.sh` can write to problems.txt, and what each means.
/// Only a problem of one device's isolation leaves the list of devices
/// complete, since every such device is marked on its own row. Every other
/// class, and any text not listed here, keeps the list open.
pub const PROBLEMS: &[(&str, &str)] = &[
    ("a PCI function has no IOMMU group", "device-isolation"),
    ("no PCI functions", "enumeration"),
    ("a PCI function does not answer", "enumeration"),
    ("PCI configuration is cut short", "enumeration"),
    (
        "PCI configuration of a function is unreadable",
        "enumeration",
    ),
    ("a PCI address has an unusual form", "enumeration"),
    ("extended PCI configuration is hidden", "enumeration"),
    ("PCI configuration could not be judged", "enumeration"),
    ("a link could not be read", "enumeration"),
    ("a file exists but could not be copied", "enumeration"),
    ("capture did not finish", "enumeration"),
    (
        "no IOMMU groups, which is expected only in the first boot",
        "isolation-wide",
    ),
    (
        "kernel options override Access Control Services",
        "isolation-wide",
    ),
    (
        "kernel options are quoted, so they were not read",
        "isolation-wide",
    ),
    ("kernel options are unknown", "isolation-wide"),
    ("SMT state is unknown", "processors"),
    ("it is unknown whether processors are offline", "processors"),
    ("it is unknown which processors exist", "processors"),
    ("a kernel option can hide processors", "processors"),
    (
        "some processors are offline, so their place is unknown",
        "processors",
    ),
    (
        "the list of offline processors could not be judged",
        "processors",
    ),
    ("no processor list", "processors"),
    ("the core of a processor is unknown", "processors"),
    ("no memory map", "memory"),
    ("memory addresses are hidden", "memory"),
    ("no DMAR table", "firmware-table"),
    ("no APIC table", "firmware-table"),
    ("no MCFG table", "firmware-table"),
];

/// The class of one line of problems.txt.
pub fn problem_class(line: &str) -> &'static str {
    let line = line.trim();
    PROBLEMS
        .iter()
        .find(|(text, _)| *text == line)
        .map_or("unclassified", |(_, class)| class)
}

/// Writes the facts of a captured machine. Only what makes the rest useless
/// is an error here. Everything else that is missing becomes `unknown`. A
/// capture without provenance is refused: see [`Options::legacy`].
pub fn extract(directory: &Path) -> Result<String, Reasons> {
    extract_with(directory, Options::default())
}

/// [`extract`], with options.
pub fn extract_with(directory: &Path, options: Options) -> Result<String, Reasons> {
    let c = Capture {
        root: directory,
        read: Cell::new(0),
    };
    let mut wrong: Reasons = vec![];
    let mut out = String::from(
        "openpar-capture 2\nx-source linux\ngranule bytes=4096\n\
         discovery setting=environment value=linux\n",
    );
    let version = match small(&directory.join("format.txt"), MAX_FILE).as_deref().map(str::trim) {
        Some("openpar-linux-capture 2") => 2,
        Some("openpar-linux-capture 1") if options.legacy => 1,
        Some("openpar-linux-capture 1") => {
            return Err(vec![
                "E_CAPTURE_LEGACY the capture has format 1, which records no provenance; read it with --legacy-capture".into(),
            ])
        }
        _ => {
            return Err(vec![
                "E_SCHEMA_VERSION expected openpar-linux-capture 2 in format.txt".into(),
            ])
        }
    };
    // Each problem is classified. Only problems of one device's isolation
    // leave the list of devices complete. Any other, and any that is not
    // known, keeps it open, which rules out every admission but still allows
    // a look at the machine.
    let notes = small(&directory.join("problems.txt"), MAX_FILE);
    let notes = notes.unwrap_or("no list of problems".into());
    let mut isolation = false;
    let mut sound = true;
    for line in notes.lines().filter(|l| !l.trim().is_empty()).take(100) {
        let class = problem_class(line);
        let note: String = line.split_whitespace().collect::<Vec<_>>().join("-");
        let _ = writeln!(out, "x-problem class={class} text={note}");
        let _ = writeln!(out, "problem class={class}");
        match class {
            "device-isolation" => isolation = true,
            _ => sound = false,
        }
    }
    undamaged(directory, version, &mut wrong);
    let release = c.text("proc/sys/kernel/osrelease");
    match version {
        1 => out.push_str("x-provenance schema=1 legacy=yes recorded=nothing\n"),
        _ => {
            let problems = !notes.trim().is_empty();
            match provenance(directory, problems, release.as_deref()) {
                Ok(p) => {
                    let _ = writeln!(out, "x-provenance {}", p.facts());
                    out.push_str(&p.settings());
                }
                Err(reasons) => wrong.extend(reasons),
            }
        }
    }
    // With these the kernel does not even list what it leaves out.
    let hiding = ["nr_cpus", "possible_cpus", "maxcpus", "nosmp"];
    let options = c.text("proc/cmdline").unwrap_or_default();
    let mut names = options
        .split_whitespace()
        .filter_map(|o| o.split('=').next());
    if let Some(name) = names.find(|n| hiding.contains(n)) {
        wrong.push(format!(
            "E_CAPTURE_INCOMPLETE the kernel option {name} can hide processors"
        ));
    }

    let cpu = "sys/devices/system/cpu";
    let smt = match c.text(&format!("{cpu}/smt/control")).as_deref() {
        Some("on") => "on",
        Some("off" | "forceoff" | "notsupported") => "off",
        _ => "unknown",
    };
    let _ = writeln!(out, "smt state={smt}");
    processors(&c, &mut out, &mut wrong);
    memory(&c, &mut out, &mut wrong);

    let table = c.bytes("sys/firmware/acpi/tables/DMAR");
    let table = table.map(|data| dmar(&data));
    if let Some(None) = table {
        wrong.push("E_PARSE the DMAR table is malformed".into());
    }
    let table = table.flatten();
    for (base, limit) in table.iter().flat_map(|t| &t.regions) {
        match limit.checked_add(1) {
            Some(end) => {
                let _ = writeln!(
                    out,
                    "reserved start={base:#x} end={end:#x} reason=device-dma"
                );
            }
            None => wrong.push("E_PARSE a DMAR region ends at the end of memory".into()),
        }
    }
    let given = Problems { sound, isolation };
    let remap = devices(&c, directory, table.as_ref(), given, &mut out, &mut wrong);

    let info = c.text("proc/cpuinfo").unwrap_or_default();
    let flags = |name: &str| {
        let line = info
            .lines()
            .find(|l| l.split(':').next().map(str::trim) == Some(name))?;
        Some(
            line.split(':')
                .nth(1)?
                .split_whitespace()
                .collect::<Vec<_>>(),
        )
    };
    let has = |line: &str, flag: &str| match flags(line) {
        Some(all) if all.contains(&flag) => "yes",
        Some(_) => "no",
        None => "unknown",
    };
    let _ = writeln!(out, "feature name=vmx state={}", has("flags", "vmx"));
    let _ = writeln!(out, "feature name=ept state={}", has("vmx flags", "ept"));
    // A missing table can also mean that it could not be read.
    let unit = if table.is_some() { "yes" } else { "unknown" };
    let _ = writeln!(out, "feature name=vt-d state={unit}");
    interrupt_remapping(&c, directory, table.as_ref(), &remap, &mut out);
    let rows = coverage(&c, &out, smt, table.is_some());
    out.push_str(&rows);
    if c.too_large() {
        wrong.push(format!(
            "E_LIMIT the capture holds more than {MAX_TOTAL} bytes"
        ));
    }
    if wrong.is_empty() {
        Ok(out)
    } else {
        wrong.truncate(MAX_REASONS);
        Err(wrong)
    }
}

/// How completely Linux described each aspect, as far as these facts show.
/// Processor flags come from the first processor in /proc/cpuinfo only, so
/// the capabilities of the others are not established.
fn coverage(c: &Capture, facts: &str, smt: &str, dmar: bool) -> String {
    let has = |row: &str| facts.lines().any(|l| l.starts_with(row));
    let observed = |yes: bool, otherwise: &'static str| if yes { "observed" } else { otherwise };
    let units = !c.list("sys/class/iommu", "dmar").is_empty();
    let rows = [
        (
            "processor-enumeration",
            observed(has("cpu "), "not-observed"),
        ),
        (
            "processor-capabilities",
            if has("feature name=vmx state=unknown") {
                "not-observed"
            } else {
                "incomplete"
            },
        ),
        ("core-topology", observed(has("cpu "), "not-observed")),
        ("smt-topology", observed(smt != "unknown", "not-observed")),
        ("cache-topology", observed(has("cache "), "not-observed")),
        ("numa", observed(has("node "), "not-observed")),
        ("memory", observed(has("memory "), "not-observed")),
        ("pci", observed(has("pci list=complete"), "incomplete")),
        ("remapping-description", observed(dmar, "not-observed")),
        // Capability registers are read from the units that Linux shows; if
        // firmware describes one that Linux hides, not all were read.
        (
            "hardware-capabilities",
            match (units, has("feature name=remapping-units-visible state=no")) {
                (false, _) => "not-observed",
                (true, true) => "incomplete",
                (true, false) => "observed",
            },
        ),
        (
            "operational-state",
            observed(c.text("proc/interrupts").is_some(), "not-observed"),
        ),
    ];
    let mut out = String::new();
    for (aspect, state) in rows {
        let _ = writeln!(out, "completeness aspect={aspect} state={state}");
    }
    out
}

fn processors(c: &Capture, out: &mut String, wrong: &mut Reasons) {
    let cpu = "sys/devices/system/cpu";
    let mut node_of = BTreeMap::new();
    let mut listed = 0;
    for name in c.list("sys/devices/system/node", "node") {
        let Ok(node) = name[4..].parse::<u64>() else {
            continue;
        };
        let _ = writeln!(out, "node id={node}");
        let list = c
            .text(&format!("sys/devices/system/node/{name}/cpulist"))
            .and_then(|t| ranges(&t));
        match list {
            Some(list) => {
                listed += list.len();
                if listed > MAX_ENTRIES {
                    wrong.push(format!(
                        "E_LIMIT nodes name more than {MAX_ENTRIES} processors"
                    ));
                    break;
                }
                for n in list {
                    if node_of.insert(n, node).is_some() {
                        note(
                            wrong,
                            format!("E_CAPTURE_CONTRADICTORY processor {n} is on two nodes"),
                        );
                    }
                }
            }
            None => wrong.push(format!(
                "E_CAPTURE_INCOMPLETE processors of node {node} are unknown"
            )),
        }
    }
    // The firmware's number, since Linux counts in an order of its own.
    let info = c.text("proc/cpuinfo").unwrap_or_default();
    let mut apic = BTreeMap::new();
    let mut current = None;
    for line in info.lines() {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.trim().parse::<u64>().ok();
        match name.trim() {
            "processor" => current = value,
            "apicid" => {
                if let (Some(n), Some(id)) = (current, value) {
                    apic.insert(n, id);
                }
            }
            _ => {}
        }
    }
    let kind = |file: &str| c.text(file).and_then(|t| ranges(&t)).unwrap_or_default();
    let fast = kind("sys/devices/cpu_core/cpus");
    let slow = kind("sys/devices/cpu_atom/cpus");
    let mut seen = BTreeSet::new();
    let mut caches = BTreeSet::new();
    for name in c.list(cpu, "cpu") {
        let Ok(n) = name[3..].parse::<u64>() else {
            continue;
        };
        let place = |file: &str| c.number(&format!("{cpu}/{name}/topology/{file}"));
        let (Some(package), Some(core)) = (place("physical_package_id"), place("core_id")) else {
            continue; // Compared with the other lists below.
        };
        // Older kernels do not know dies. Then there is one for each package.
        let die = place("die_id").unwrap_or(0);
        let (Some(id), Some(node)) = (apic.get(&n), node_of.get(&n)) else {
            wrong.push(format!(
                "E_CAPTURE_INCOMPLETE processor {n} has no APIC identifier or node"
            ));
            continue;
        };
        let kind = match (fast.contains(&n), slow.contains(&n)) {
            (true, false) => "performance",
            (false, true) => "efficiency",
            (false, false) if fast.is_empty() && slow.is_empty() => "uniform",
            _ => "unknown",
        };
        seen.insert(n);
        for index in c.list(&format!("{cpu}/{name}/cache"), "index") {
            let get = |file: &str| c.text(&format!("{cpu}/{name}/cache/{index}/{file}"));
            let place = (
                get("level"),
                get("type"),
                get("size"),
                get("shared_cpu_list"),
            );
            let (Some(level), Some(kind), Some(size), Some(shared)) = place else {
                continue;
            };
            // A size whose bytes do not fit is malformed, not cut short.
            let bytes = size
                .strip_suffix('K')
                .and_then(|n| n.parse::<u64>().ok())
                .and_then(|n| n.checked_mul(1 << 10));
            let kind = kind.to_lowercase();
            // The first processor that shares a cache names it.
            let first = parts(&shared).and_then(|l| l.iter().map(|p| p.0).min());
            let (Some(bytes), Some(first)) = (bytes, first) else {
                wrong.push(format!("E_PARSE cache {index} of processor {n}"));
                continue;
            };
            caches.insert(format!(
                "cache level={level} kind={kind} bytes={bytes} name=first-{first} package={package} die={die} core={core}"
            ));
        }
        let _ = writeln!(
            out,
            "cpu id={id} package={package} die={die} core={core} node={node} kind={kind} number={n}"
        );
    }
    for row in caches {
        let _ = writeln!(out, "{row}");
    }
    let table = c.bytes("sys/firmware/acpi/tables/APIC");
    let result = match table.map(|t| tables::processors(&t)) {
        None => "missing",
        Some(None) => {
            wrong.push("E_PARSE the APIC table is malformed".into());
            "missing"
        }
        Some(Some(enabled)) => {
            let ours: BTreeSet<u64> = apic.values().copied().collect();
            // Linux does not say which identifier a switched-off processor has.
            // Then only the other direction can be compared.
            let off = c.text(&format!("{cpu}/offline")).and_then(|t| ranges(&t));
            let present = c.text(&format!("{cpu}/present")).and_then(|t| ranges(&t));
            let hidden = match (off, present) {
                (Some(off), Some(present)) => off.iter().any(|n| present.contains(n)),
                _ => true,
            };
            let news = |id: &&u64| !hidden || !enabled.contains(id);
            for id in enabled.symmetric_difference(&ours).filter(news) {
                let who = if enabled.contains(id) {
                    "firmware"
                } else {
                    "Linux"
                };
                wrong.push(format!(
                    "E_CAPTURE_CONTRADICTORY only {who} knows a processor with APIC identifier {id}"
                ));
            }
            if hidden {
                "missing"
            } else {
                "agrees"
            }
        }
    };
    let _ = writeln!(out, "check name=processors result={result}");
    if seen.is_empty() {
        wrong.push("E_CAPTURE_INCOMPLETE no processor topology".into());
    }
    match c.text(&format!("{cpu}/offline")).map(|t| ranges(&t)) {
        Some(Some(offline)) => {
            // The list also has places for processors that were never there.
            let present = c.text(&format!("{cpu}/present")).and_then(|t| ranges(&t));
            let Some(present) = present else {
                wrong.push("E_CAPTURE_INCOMPLETE it is unknown which processors exist".into());
                return;
            };
            for n in offline.iter().filter(|n| present.contains(n)) {
                let _ = writeln!(out, "offline cpu={n}");
            }
            // A processor that only some files mention would be a hidden
            // sibling of a core that somebody gets.
            let directories = c.list(cpu, "cpu").into_iter();
            let mut named: BTreeSet<u64> =
                directories.filter_map(|n| n[3..].parse().ok()).collect();
            named.extend(apic.keys().chain(node_of.keys()));
            for n in named.difference(&seen).filter(|n| !offline.contains(n)) {
                wrong.push(format!(
                    "E_CAPTURE_INCOMPLETE the core of processor {n} is unknown"
                ));
            }
        }
        _ => wrong.push("E_CAPTURE_INCOMPLETE it is unknown whether processors are offline".into()),
    }
}

fn memory(c: &Capture, out: &mut String, wrong: &mut Reasons) {
    let Some(map) = c.text("proc/iomem") else {
        wrong.push("E_CAPTURE_INCOMPLETE no memory map".into());
        return;
    };
    let nodes = c.list("sys/devices/system/node", "node");
    let blocks = blocks(c);
    let mut usable = 0;
    let mut given = vec![];
    for line in map.lines() {
        let nested = line.starts_with(' ');
        let Some((range, name)) = line.trim().split_once(" : ") else {
            wrong.push(format!("E_PARSE memory map row {line:?}"));
            continue;
        };
        let hex = |s: &str| u64::from_str_radix(s, 16).ok();
        let bounds = range
            .split_once('-')
            .and_then(|(a, b)| Some((hex(a)?, hex(b)?.checked_add(1)?)))
            // A row whose end is before its start is malformed. Without this,
            // `split` would be asked for a reversed block range.
            .filter(|(start, end)| start < end);
        let Some((start, end)) = bounds else {
            wrong.push(format!("E_PARSE memory map row {range:?}"));
            continue;
        };
        if name == "System RAM" && !nested {
            if (start, end) == (0, 1) {
                wrong.push("E_CAPTURE_INCOMPLETE memory addresses are hidden".into());
                return;
            }
            // Linux lists top-level ranges in order and without overlap.
            if given.last().is_some_and(|&(_, last)| start < last) {
                note(
                    wrong,
                    format!(
                    "E_CAPTURE_CONTRADICTORY memory at {start:#x} is listed out of order or twice"
                ),
                );
                continue;
            }
            usable += 1;
            given.push((start, end));
            if let [only] = &nodes[..] {
                let _ = writeln!(
                    out,
                    "memory start={start:#x} end={end:#x} node={}",
                    &only[4..]
                );
            } else {
                split(start, end, &blocks, out, wrong);
            }
        } else if name == "Reserved" || name.starts_with("ACPI ") || name.contains("E820") {
            let _ = writeln!(
                out,
                "reserved start={start:#x} end={end:#x} reason=firmware"
            );
        }
    }
    // What firmware gave to the first kernel, before any option changed it.
    let base = "sys/firmware/memmap";
    let mut firmware = vec![];
    let entries = c.list(base, "");
    for entry in &entries {
        let get = |file: &str| c.text(&format!("{base}/{entry}/{file}"));
        let hex = |t: Option<String>| u64::from_str_radix(t?.strip_prefix("0x")?, 16).ok();
        match (hex(get("start")), hex(get("end")), get("type")) {
            (Some(from), Some(last), Some(kind)) if from <= last => {
                if kind == "System RAM" {
                    firmware.push((from, last.saturating_add(1)));
                }
            }
            _ => wrong.push(format!("E_PARSE firmware memory map entry {entry}")),
        }
    }
    let result = if entries.is_empty() {
        "missing"
    } else {
        "agrees"
    };
    if !entries.is_empty() {
        for (from, to) in tables::outside(&given, &firmware) {
            wrong.push(format!(
                "E_CAPTURE_CONTRADICTORY Linux uses memory from {from:#x} to {to:#x}, which firmware did not give"
            ));
        }
    }
    let _ = writeln!(out, "check name=memory result={result}");
    if usable == 0 {
        wrong.push("E_CAPTURE_INCOMPLETE no usable memory".into());
    }
}

/// Size of a memory block, and the node of each.
type Blocks = Option<(u64, BTreeMap<u64, u64>)>;

fn blocks(c: &Capture) -> Blocks {
    let size = c.text("sys/devices/system/memory/block_size_bytes")?;
    let size = u64::from_str_radix(&size, 16).ok().filter(|s| *s > 0)?;
    let links = small(&c.root.join("links.txt"), MAX_LIST)?;
    let mut node_of = BTreeMap::new();
    for line in links.lines() {
        let from = line.split(' ').next().unwrap_or("");
        let part = from.strip_prefix("/sys/devices/system/node/node");
        if let Some((node, block)) = part.and_then(|p| p.split_once("/memory")) {
            // A block with two nodes belongs to neither for sure.
            if node_of
                .insert(block.parse().ok()?, node.parse().ok()?)
                .is_some()
            {
                return None;
            }
        }
    }
    Some((size, node_of))
}

/// Cuts a range where its node changes. Visits only the blocks that are
/// listed, so a small block size costs nothing by itself.
fn split(start: u64, end: u64, blocks: &Blocks, out: &mut String, wrong: &mut Reasons) {
    let Some((size, node_of)) = blocks else {
        wrong.push("E_CAPTURE_INCOMPLETE nodes of the memory are unknown".into());
        return;
    };
    let (first, last) = (start / size, (end - 1) / size);
    let unknown = |block: u64, wrong: &mut Reasons| {
        let at = block.saturating_mul(*size).max(start);
        note(
            wrong,
            format!("E_CAPTURE_INCOMPLETE the node of memory at {at:#x} is unknown"),
        );
    };
    let (mut from, mut expect) = (start, first);
    let mut current = None;
    for (&block, &node) in node_of.range(first..=last) {
        if block != expect {
            return unknown(expect, wrong);
        }
        if current.is_some_and(|n| n != node) {
            let n = current.unwrap_or(node);
            let at = block * size;
            let _ = writeln!(out, "memory start={from:#x} end={at:#x} node={n}");
            from = at;
        }
        current = Some(node);
        expect = block + 1;
    }
    if expect != last + 1 {
        return unknown(expect, wrong);
    }
    if let Some(n) = current {
        let _ = writeln!(out, "memory start={from:#x} end={end:#x} node={n}");
    }
}

/// Which units can remap interrupts, by the address of their registers. The
/// table speaks for the platform, but each unit has the last word.
fn able_units(c: &Capture) -> BTreeMap<u64, bool> {
    let base = "sys/class/iommu";
    let register = |unit: &str, name: &str| {
        let text = c.text(&format!("{base}/{unit}/intel-iommu/{name}"))?;
        u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
    };
    let units = c.list(base, "dmar").into_iter();
    units
        .filter_map(|u| {
            Some((
                register(&u, "address")?,
                register(&u, "ecap")? & 1 << 3 != 0,
            ))
        })
        .collect()
}

/// Interrupt remapping from four sources that are kept apart: what firmware
/// advertises, what the operating system detected in each unit, what it has
/// switched on, and which devices are covered. None of them is hardware
/// qualification, which only a trial could give.
///
/// `interrupt-remapping` is the requirement that profiles name. It is `yes`
/// only if firmware advertises it and every unit that firmware describes is
/// visible and able, and `unknown` when the sources contradict each other.
fn interrupt_remapping(
    c: &Capture,
    directory: &Path,
    table: Option<&Dmar>,
    remaps: &[&str],
    out: &mut String,
) {
    let able = able_units(c);
    let yes = |b: bool| if b { "yes" } else { "no" };
    let advertised = table.map_or("unknown", |t| yes(t.remapping));
    let visible = table.map_or("unknown", |t| {
        yes(t.units.iter().all(|u| able.contains_key(&u.base)))
    });
    let detected = match table {
        None => "unknown",
        Some(_) if able.values().any(|able| !able) => "no",
        Some(t) if t.units.iter().all(|u| able.contains_key(&u.base)) => "yes",
        Some(_) => "unknown",
    };
    // A chip name that starts with IR- delivers through a remapping table.
    let active = match c.text("proc/interrupts") {
        None => "unknown",
        Some(text) => {
            let words: Vec<&str> = text.split_whitespace().collect();
            if words.iter().any(|w| w.starts_with("IR-")) {
                "yes"
            } else if words
                .iter()
                .any(|w| w.contains("PCI-MSI") || w.contains("IO-APIC"))
            {
                "no"
            } else {
                "unknown"
            }
        }
    };
    // Linux ignores the unit of integrated graphics on some chipsets, or when
    // told to. Then the unit is in the table but not in sysfs.
    let ignored = match small(&directory.join("kernel-iommu.txt"), MAX_FILE) {
        None => "unknown",
        Some(log) => yes([
            "Disabling IOMMU for graphics",
            "Disable GFX device mapping",
            "disabling IOMMU for graphics",
        ]
        .iter()
        .any(|m| log.contains(m))),
    };
    let contradict = advertised == "no" && (detected == "yes" || active == "yes");
    let required = match (advertised, detected) {
        _ if contradict => "unknown",
        ("no", _) => "no",
        (_, "no") => "no",
        ("yes", "yes") => "yes",
        _ => "unknown",
    };
    let coverage = if remaps.is_empty() {
        "unknown"
    } else if remaps.iter().all(|r| *r == "yes") {
        "yes"
    } else if remaps.contains(&"no") {
        "no"
    } else {
        "unknown"
    };
    for (name, state) in [
        ("interrupt-remapping", required),
        ("interrupt-remapping-advertised", advertised),
        ("interrupt-remapping-detected", detected),
        ("interrupt-remapping-active", active),
        ("interrupt-remapping-coverage", coverage),
        ("interrupt-remapping-sources-agree", yes(!contradict)),
        ("remapping-units-visible", visible),
        ("remapping-unit-ignored-for-graphics", ignored),
    ] {
        let _ = writeln!(out, "feature name={name} state={state}");
    }
}

/// Some kernel options make the kernel report more isolation than the hardware
/// gives. If the options are not known, neither is the meaning of the groups.
fn groups_can_be_trusted(c: &Capture) -> bool {
    let Some(options) = c.text("proc/cmdline") else {
        return false;
    };
    !options.split_whitespace().any(|o| {
        // The kernel reads both signs as the same.
        let o = &o.replace('-', "_");
        o.contains("pcie_acs_override")
            || o == "withheld:(quoted)"
            || o.strip_prefix("pci=").is_some_and(|o| {
                ["config_acs", "disable_acs_redir"]
                    .iter()
                    .any(|x| o.contains(x))
            })
    })
}

/// What problems.txt said, by class.
#[derive(Clone, Copy)]
struct Problems {
    /// No problem other than one device's isolation.
    sound: bool,
    /// Some function has no IOMMU group.
    isolation: bool,
}

/// Writes functions and bridges. Returns the interrupt remapping of each
/// device, for the coverage.
fn devices(
    c: &Capture,
    directory: &Path,
    table: Option<&Dmar>,
    given: Problems,
    out: &mut String,
    wrong: &mut Reasons,
) -> Vec<&'static str> {
    let sound = given.sound;
    let base = "sys/bus/pci/devices";
    let names = c.list(base, "");
    let links = small(&directory.join("links.txt"), MAX_LIST).unwrap_or_default();
    let targets: BTreeMap<&str, &str> = links.lines().filter_map(|l| l.split_once(' ')).collect();
    let mut all = BTreeMap::new();
    let mut complete = sound && !names.is_empty();
    for name in &names {
        // For example devices behind Intel's volume management device, which
        // have segments that PCI itself does not know.
        let Some(mut f) = function(name) else {
            let _ = writeln!(out, "x-problem device-name-not-understood");
            complete = false;
            continue;
        };
        let config = c.bytes(&format!("{base}/{name}/config"));
        match config.as_deref() {
            // All ones is what a function returns that does not answer.
            Some(data) if data.len() >= 64 && data[..16] != [0xff; 16] => {
                if data[0x0e] & 0x7f == 1 {
                    f.buses = Some((u64::from(data[0x19]), u64::from(data[0x1a])));
                }
            }
            _ => complete = false,
        }
        let link = targets.get(format!("/{base}/{name}/physfn").as_str());
        f.physical = link.and_then(|p| p.rsplit('/').next()).map(String::from);
        all.insert(name.clone(), f);
    }
    // Every function that a link mentions has to be there.
    let mentioned = links.split(['/', ' ', '\n']);
    complete &= mentioned
        .filter(|w| function(w).is_some())
        .all(|w| all.contains_key(w));
    // The list of problems and the links have to tell the same story about
    // groups. Otherwise neither can be trusted, and the list stays open.
    let has_group =
        |name: &str| targets.contains_key(format!("/{base}/{name}/iommu_group").as_str());
    let groups_exist = all.keys().any(|n| has_group(n));
    let ungrouped = groups_exist && all.keys().any(|n| !has_group(n));
    if given.isolation != ungrouped {
        complete = false;
        let text = match given.isolation {
            true => "problems.txt-names-a-function-without-IOMMU-group,-the-links-do-not",
            false => "a-function-has-no-IOMMU-group,-problems.txt-does-not-say-so",
        };
        let _ = writeln!(out, "x-problem class=contradictory text={text}");
    }
    let mcfg = c.bytes("sys/firmware/acpi/tables/MCFG");
    let result = match mcfg.map(|t| tables::windows(&t)) {
        None => "missing",
        Some(None) => {
            wrong.push("E_PARSE the MCFG table is malformed".into());
            "missing"
        }
        Some(Some(windows)) => {
            // Runtimes can be limited in entries as well as in segments.
            let _ = writeln!(out, "x-mcfg-entries n={}", windows.len());
            for (name, f) in &all {
                // Windows are sorted and do not overlap within a segment.
                let after = windows.partition_point(|w| (w.segment, w.first) <= (f.segment, f.bus));
                let inside = after
                    .checked_sub(1)
                    .and_then(|i| windows.get(i))
                    .is_some_and(|w| w.segment == f.segment && f.bus <= w.last);
                if !inside {
                    note(wrong, format!(
                        "E_CAPTURE_CONTRADICTORY firmware describes no configuration space for {name}"
                    ));
                }
            }
            "agrees"
        }
    };
    let _ = writeln!(out, "check name=segments result={result}");
    let grouped = groups_can_be_trusted(c);
    let able = able_units(c);
    // A region for a function that is not listed could be meant for any
    // function. So could one for a bridge that is called an endpoint, since a
    // bridge does not use memory by itself.
    let regions: Vec<(&Scope, Option<Resolved>)> = table
        .iter()
        .flat_map(|t| &t.firmware)
        .map(|s| (s, resolve(s, &all)))
        .collect();
    let units: Vec<Vec<Resolved>> = table
        .iter()
        .flat_map(|t| &t.units)
        .map(|u| u.scopes.iter().filter_map(|s| resolve(s, &all)).collect())
        .collect();
    let nobody = |(s, r): &&(&Scope, Option<Resolved>)| {
        let Some(r) = r else { return true };
        let mut found = all.values().filter(|o| r.covers(o)).peekable();
        found.peek().is_none() || !s.subtree && found.all(|o| o.buses.is_some())
    };
    let mut lost: BTreeSet<u64> = table.iter().flat_map(|t| &t.lost).copied().collect();
    let strays = regions.iter().filter(nobody);
    lost.extend(strays.map(|(s, _)| s.segment));
    let list = if complete { "complete" } else { "unknown" };
    let _ = writeln!(out, "pci list={list}");
    let mut remaps = vec![];
    for (name, f) in &all {
        let class = c.text(&format!("{base}/{name}/class"));
        let class = class.as_deref().and_then(|t| t.strip_prefix("0x"));
        let Some(class) = class.filter(|t| t.len() == 6) else {
            wrong.push(format!("E_CAPTURE_INCOMPLETE no class of device {name}"));
            continue;
        };
        // The directory above a device is the bridge that it hangs on.
        let path = targets.get(format!("/{base}/{name}").as_str());
        let above = path.and_then(|p| p.rsplit('/').nth(1));
        let parent = match above {
            Some(p) if p.starts_with("pci") => "root",
            Some(p) if all.contains_key(p) => p,
            _ => "unknown",
        };
        if let Some((secondary, subordinate)) = f.buses {
            let _ = writeln!(
                out,
                "bridge at={name} secondary={secondary} subordinate={subordinate} class={class} parent={parent}"
            );
            continue;
        }
        let group = targets
            .get(format!("/{base}/{name}/iommu_group").as_str())
            .filter(|_| grouped)
            .and_then(|p| p.rsplit('/').next()?.parse::<u64>().ok())
            .map_or("unknown".into(), |n| n.to_string());
        let (mut remap, mut firmware) = ("unknown", "unknown");
        if let Some(t) = table {
            // Tables name physical functions only. Their unit serves the
            // virtual ones too.
            let f = f.physical.as_ref().and_then(|p| all.get(p)).unwrap_or(f);
            let naming = |(_, r): &(&Unit, &Vec<Resolved>)| r.iter().any(|r| r.covers(f));
            let rest = |u: &&Unit| u.rest && u.segment == f.segment;
            let unit = t.units.iter().zip(&units).find(naming).map(|(u, _)| u);
            let unit = unit.or_else(|| t.units.iter().find(rest));
            remap = match unit.map(|u| able.get(&u.base)) {
                _ if !t.remapping => "no",
                // Without a unit nothing can be remapped.
                None | Some(Some(false)) => "no",
                Some(Some(true)) => "yes",
                Some(None) => "unknown",
            };
            let named = regions
                .iter()
                .any(|(_, r)| r.as_ref().is_some_and(|r| r.covers(f)));
            let lost = lost.contains(&f.segment);
            firmware = match (named, lost) {
                (true, _) => "yes",
                (false, true) => "unknown",
                (false, false) => "no",
            };
        }
        // A device without an interrupt pin cannot share a line. Where a pin is
        // routed to is written in code that firmware provides, so it stays
        // unknown here.
        let config = c.bytes(&format!("{base}/{name}/config"));
        let line = match config.as_deref().and_then(|d| d.get(0x3d)) {
            Some(0) => "none",
            _ => "unknown",
        };
        let enabled = c.number(&format!("{base}/{name}/sriov_numvfs"));
        let kin = match (&f.physical, enabled) {
            (Some(p), _) => format!(" virtual-of={p}"),
            (None, Some(n)) if n > 0 => format!(" virtual-functions={n}"),
            _ => String::new(),
        };
        let reset = match c.text(&format!("{base}/{name}/reset_method")) {
            None => "unknown",
            Some(t) => {
                let has = |m: &str| t.split_whitespace().any(|w| w == m);
                if has("flr") || has("af_flr") || has("pm") {
                    "function"
                } else if has("bus") {
                    "bus"
                } else if t.is_empty() {
                    "none"
                } else {
                    "unknown"
                }
            }
        };
        remaps.push(remap);
        let _ = writeln!(
            out,
            "device at={name} class={class} parent={parent} dma-group={group} remap={remap} line={line} reset={reset} firmware-dma={firmware}{kin}"
        );
    }
    remaps
}

/// What `provenance.txt` of a capture of format 2 says. The boot identifier is
/// not here: it stays in `protected/boot-id`, and only comparisons use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub discovery_version: String,
    pub discovery_script: String,
    pub revision: String,
    /// observed, observed-modified, stated or unknown.
    pub revision_basis: String,
    pub kernel_release: String,
    pub started: String,
    pub finished: String,
    pub exit_status: u8,
    pub completeness: String,
    pub boot_id: String,
}

impl Provenance {
    /// What goes into the facts: nothing that changes from one capture of the
    /// same boot to the next, and nothing that names the boot.
    fn facts(&self) -> String {
        format!(
            "schema=2 discovery-version={} discovery-script={} revision={} revision-basis={} kernel={} exit-status={} completeness={}",
            self.discovery_version,
            self.discovery_script,
            self.revision,
            self.revision_basis,
            self.kernel_release,
            self.exit_status,
            self.completeness
        )
    }
}

impl Provenance {
    /// The same, as settings of the discovery environment, in words that an
    /// inventory can hold.
    fn settings(&self) -> String {
        let word = |s: &str| s.replace(['=', ':'], "-");
        let mut out = String::new();
        for (setting, value) in [
            ("tool-version", &self.discovery_version),
            ("script", &self.discovery_script),
            ("revision", &self.revision),
            ("revision-basis", &self.revision_basis),
            ("kernel", &self.kernel_release),
            ("exit-status", &self.exit_status.to_string()),
            ("completeness", &self.completeness),
        ] {
            let _ = writeln!(out, "discovery setting={setting} value={}", word(value));
        }
        out
    }
}

/// A word that can stand in a row of facts.
fn plain(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 128
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-=:".contains(&b))
}

/// A time as discover.sh writes it, such as 2026-01-02T21:00:00Z.
fn instant(word: &str) -> bool {
    let b = word.as_bytes();
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    b.len() == 20
        && digits.iter().all(|&i| b[i].is_ascii_digit())
        && [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ]
        .iter()
        .all(|&(i, c)| b[i] == c)
}

/// Reads and checks provenance.txt. `problems` says whether problems.txt has
/// any line, and `release` is the kernel release that the capture holds.
fn provenance(
    directory: &Path,
    problems: bool,
    release: Option<&str>,
) -> Result<Provenance, Reasons> {
    let Some(text) = small(&directory.join("provenance.txt"), MAX_FILE) else {
        return Err(vec![
            "E_CAPTURE_INCOMPLETE the capture of format 2 has no provenance.txt".into(),
        ]);
    };
    let mut lines = text.lines();
    if lines.next() != Some("openpar-capture-provenance 1") {
        return Err(vec![
            "E_SCHEMA_VERSION expected openpar-capture-provenance 1 in provenance.txt".into(),
        ]);
    }
    let mut fields: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut wrong: Reasons = vec![];
    for line in lines.take(64) {
        let mut words = line.split(' ');
        let Some(key) = words.next().filter(|k| !k.is_empty()) else {
            continue;
        };
        let values: Vec<&str> = words.collect();
        if !values.iter().all(|w| plain(w)) {
            wrong.push(format!("E_PARSE provenance field {key:?}"));
            continue;
        }
        if fields.insert(key, values).is_some() {
            wrong.push(format!(
                "E_CAPTURE_CONTRADICTORY provenance names {key:?} twice"
            ));
        }
    }
    let mut one = |key: &str| match fields.get(key).map(Vec::as_slice) {
        Some([value]) => value.to_string(),
        _ => {
            wrong.push(format!("E_CAPTURE_INCOMPLETE provenance lacks {key:?}"));
            String::new()
        }
    };
    let schema = one("schema");
    let discovery_version = one("discovery-version");
    let discovery_script = one("discovery-script");
    let kernel_release = one("kernel-release");
    let started = one("started");
    let finished = one("finished");
    let exit = one("exit-status");
    let completeness = one("completeness");
    let boot_id = one("boot-id");
    let (revision, revision_basis) = match fields.get("openpar-revision").map(Vec::as_slice) {
        Some([r, b]) if ["observed", "observed-modified", "stated", "unknown"].contains(b) => {
            (r.to_string(), b.to_string())
        }
        _ => {
            wrong.push("E_CAPTURE_INCOMPLETE provenance lacks \"openpar-revision\"".into());
            (String::new(), String::new())
        }
    };
    if !wrong.is_empty() {
        return Err(wrong);
    }
    let mut contradict = |what: &str| {
        wrong.push(format!("E_CAPTURE_CONTRADICTORY provenance: {what}"));
    };
    if schema != "2" {
        contradict("its schema is not the format of the capture");
    }
    if !instant(&started) || !instant(&finished) {
        contradict("a time is not in the form 2026-01-02T21:00:00Z");
    } else if finished < started {
        contradict("the capture finished before it started");
    }
    let exit_status = match exit.as_str() {
        "0" => 0,
        "3" => 3,
        _ => {
            contradict("the exit status is neither 0 nor 3");
            0
        }
    };
    let expected = if problems {
        (3, "problems")
    } else {
        (0, "complete")
    };
    if exit_status != expected.0 || completeness != expected.1 {
        contradict("exit status or completeness does not match problems.txt");
    }
    match (release, kernel_release.as_str()) {
        (Some(r), k) if r != k => contradict("the kernel release differs from the captured one"),
        (None, k) if k != "unknown" => {
            contradict("it names a kernel release that the capture does not hold")
        }
        _ => {}
    }
    let boot_file = directory.join("protected/boot-id").exists();
    match (boot_id.as_str(), boot_file) {
        ("recorded", true) | ("unavailable", false) => {}
        _ => {
            contradict("the boot identifier is said to be recorded, and it is not, or the reverse")
        }
    }
    if revision_basis == "unknown" && revision != "unknown"
        || revision_basis != "unknown" && !revision.bytes().all(|b| b.is_ascii_hexdigit())
    {
        contradict("the revision does not fit its basis");
    }
    if !wrong.is_empty() {
        return Err(wrong);
    }
    Ok(Provenance {
        discovery_version,
        discovery_script,
        revision,
        revision_basis,
        kernel_release,
        started,
        finished,
        exit_status,
        completeness,
        boot_id,
    })
}

/// The provenance of an undamaged capture, for people. With a second capture,
/// also whether both come from the same boot, decided by the protected boot
/// identifiers, which are never printed.
pub fn provenance_report(first: &Path, second: Option<&Path>) -> Result<String, Reasons> {
    let read = |directory: &Path| -> Result<(u8, Option<Provenance>), Reasons> {
        let version = match small(&directory.join("format.txt"), MAX_FILE)
            .as_deref()
            .map(str::trim)
        {
            Some("openpar-linux-capture 2") => 2,
            Some("openpar-linux-capture 1") => 1,
            _ => {
                return Err(vec![
                    "E_SCHEMA_VERSION expected openpar-linux-capture 2 in format.txt".into(),
                ])
            }
        };
        let mut wrong = vec![];
        undamaged(directory, version, &mut wrong);
        if !wrong.is_empty() {
            wrong.truncate(MAX_REASONS);
            return Err(wrong);
        }
        if version == 1 {
            return Ok((1, None));
        }
        let c = Capture {
            root: directory,
            read: Cell::new(0),
        };
        let problems =
            small(&directory.join("problems.txt"), MAX_FILE).is_some_and(|t| !t.trim().is_empty());
        let release = c.text("proc/sys/kernel/osrelease");
        Ok((
            2,
            Some(provenance(directory, problems, release.as_deref())?),
        ))
    };
    let mut out = String::new();
    let (_, p) = read(first)?;
    match &p {
        None => out.push_str(
            "schema 1: legacy capture. Nothing about how it was made is recorded: script, revision, times, exit status, kernel and boot are unknown\n",
        ),
        Some(p) => {
            let _ = writeln!(out, "schema 2");
            let _ = writeln!(out, "discovery-version {}", p.discovery_version);
            let _ = writeln!(out, "discovery-script {}", p.discovery_script);
            let _ = writeln!(out, "openpar-revision {} ({})", p.revision, p.revision_basis);
            let _ = writeln!(out, "kernel-release {}", p.kernel_release);
            let _ = writeln!(out, "started {}", p.started);
            let _ = writeln!(out, "finished {}", p.finished);
            let _ = writeln!(out, "exit-status {}", p.exit_status);
            let _ = writeln!(out, "completeness {}", p.completeness);
            let _ = writeln!(out, "boot-id {} (withheld)", p.boot_id);
        }
    }
    if let Some(second) = second {
        let (_, q) = read(second)?;
        let boot =
            |d: &Path| small(&d.join("protected/boot-id"), 256).map(|t| t.trim().to_string());
        let same = match (p.is_some() && q.is_some(), boot(first), boot(second)) {
            (true, Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                if a == b {
                    "yes"
                } else {
                    "no"
                }
            }
            _ => "unknown",
        };
        let _ = writeln!(out, "same-boot {same}");
        let same_script = match (&p, &q) {
            (Some(p), Some(q)) => {
                if p.discovery_script == q.discovery_script {
                    "yes"
                } else {
                    "no"
                }
            }
            _ => "unknown",
        };
        let _ = writeln!(out, "same-discovery-script {same_script}");
    }
    Ok(out)
}
