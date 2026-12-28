// SPDX-License-Identifier: Apache-2.0
//! UEFI discovery from recorded observations, without firmware. Synthetic
//! tables, built byte by byte: they describe no real machine.
use openpar_probe::discover::*;

fn table(signature: &[u8; 4], header: usize, entries: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; header];
    t[..4].copy_from_slice(signature);
    t.extend_from_slice(entries);
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

fn madt(apics: &[u8]) -> Vec<u8> {
    let mut e = vec![];
    for a in apics {
        e.extend([0, 8, 0, *a, 1, 0, 0, 0]);
    }
    table(b"APIC", 44, &e)
}

fn srat(cpus: &[(u8, u32)], memory: &[(u64, u64, u32)]) -> Vec<u8> {
    let mut e = vec![];
    for (apic, d) in cpus {
        e.extend([0, 16, *d as u8, *apic, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    for (start, end, d) in memory {
        let mut m = vec![1u8, 40];
        m.extend(d.to_le_bytes());
        m.extend([0, 0]);
        m.extend(start.to_le_bytes());
        m.extend((end - start).to_le_bytes());
        m.extend([0; 4]);
        m.extend(1u32.to_le_bytes());
        m.extend([0; 8]);
        e.extend(m);
    }
    table(b"SRAT", 48, &e)
}

fn dmar(region: Option<(u64, u64, u8, u8, u8)>) -> Vec<u8> {
    let mut unit = vec![0u8, 0, 16, 0, 1, 0, 0, 0];
    unit.extend(0xfed9_0000u64.to_le_bytes());
    let mut all = unit;
    if let Some((base, limit, bus, dev, func)) = region {
        let mut r = vec![1u8, 0, 32, 0, 0, 0, 0, 0];
        r.extend(base.to_le_bytes());
        r.extend(limit.to_le_bytes());
        r.extend([1, 8, 0, 0, 0, bus, dev, func]);
        all.extend(r);
    }
    let mut t = table(b"DMAR", 48, &all);
    t[37] = 1;
    t[9] = 0;
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

const MEMORY: [Region; 4] = [
    Region {
        kind: 7,
        start: 0,
        pages: 0xa0,
    },
    Region {
        kind: 4,
        start: 0x10_0000,
        pages: 0x100,
    },
    Region {
        kind: 7,
        start: 0x20_0000,
        pages: 0x3fe00,
    },
    Region {
        kind: 9,
        start: 0x4000_0000,
        pages: 0x10,
    },
];

const FUNCTIONS: [Function; 3] = [
    Function {
        segment: 0,
        bus: 0,
        device: 0,
        function: 0,
        class: 0x060000,
        header: 0,
        secondary: 0,
        subordinate: 0,
    },
    Function {
        segment: 0,
        bus: 0,
        device: 0x1c,
        function: 0,
        class: 0x060400,
        header: 1,
        secondary: 1,
        subordinate: 1,
    },
    Function {
        segment: 0,
        bus: 1,
        device: 0,
        function: 0,
        class: 0x020000,
        header: 0,
        secondary: 0,
        subordinate: 0,
    },
];

const ROOTS: [Root; 1] = [Root {
    segment: 0,
    first: 0,
    last: 0xff,
}];

struct Machine {
    tables: Vec<(&'static [u8; 4], Vec<u8>)>,
    cpuid: Cpuid,
    memory: Option<Vec<Region>>,
    functions: Vec<Function>,
    errors: u32,
    acpi: Acpi,
}

fn two_threads() -> Machine {
    Machine {
        tables: vec![(b"APIC", madt(&[0, 1, 2, 3]))],
        cpuid: Cpuid {
            vmx: false,
            hybrid: false,
            apic: Some(0),
            smt_bits: Some(1),
            package_bits: Some(4),
            die_bits: None,
        },
        memory: Some(MEMORY.to_vec()),
        functions: FUNCTIONS.to_vec(),
        errors: 0,
        acpi: Acpi::Read,
    }
}

fn run(m: &Machine, room: usize) -> (String, Report) {
    run_with(m, room, false)
}

fn run_with(m: &Machine, room: usize, configuration_truncated: bool) -> (String, Report) {
    let tables: Vec<Table> = m
        .tables
        .iter()
        .map(|(s, b)| Table {
            signature: **s,
            bytes: Ok(&b[..]),
        })
        .collect();
    let obs = Observations {
        vendor: "EDK-II",
        firmware_revision: 0x10000,
        revision: "0123abcd",
        configuration: &["acpi-20", "smbios3"],
        configuration_truncated,
        memory: m.memory.as_deref(),
        acpi: m.acpi,
        tables: &tables,
        cpuid: m.cpuid,
        pci: Pci {
            protocol: true,
            roots: &ROOTS,
            functions: &m.functions,
            errors: m.errors,
            unknown_roots: 0,
            truncated: false,
        },
    };
    let mut processors = [0u32; 16];
    let mut buffer = vec![0u8; room];
    let mut out = Out::new(&mut buffer);
    let report = facts(
        &obs,
        &mut Scratch {
            processors: &mut processors,
        },
        &mut out,
    );
    (String::from_utf8(out.bytes().to_vec()).unwrap(), report)
}

fn row<'a>(facts: &'a str, start: &str) -> Vec<&'a str> {
    facts.lines().filter(|l| l.starts_with(start)).collect()
}

#[test]
fn a_machine_with_two_threads_per_core_imports() {
    let (facts, report) = run(&two_threads(), 1 << 16);
    assert_eq!(report.exit, 0, "{facts}");
    let inventory = openpar_capture::import(&facts, "synthetic-uefi").unwrap();
    assert!(inventory.contains("smt on\n"), "{inventory}");
    assert_eq!(row(&inventory, "cpu ").len(), 4);
    assert!(inventory.contains("cpu 1 core 0 socket 0 node 0 kind uniform"));
    assert!(inventory.contains("cpu 2 core 2 socket 0 node 0 kind uniform"));
    // The position in the MADT is kept as this environment's number.
    assert!(inventory.contains("numbering 2 number 2 package 0 die 0 core 1\n"));
    assert!(inventory.contains("cpu-die 3 0\n"));
    assert!(inventory.contains("discovery environment uefi\n"));
    assert!(!inventory.contains("discovery kernel"));
    assert!(inventory.contains("completeness core-topology derived\n"));
    assert!(inventory.contains("completeness processor-capabilities incomplete\n"));
    assert!(inventory.contains("completeness operational-state not-observed\n"));
    assert!(inventory.contains("completeness numa derived\n"));
    assert!(inventory.contains("pci complete\n"));
    assert!(inventory.contains("device 0000:01:00.0 class 020000 parent 0000:00:1c.0 firmware-dma unknown remapped unknown"));
    // No DMAR in a complete list of tables: firmware describes no remapping.
    assert!(inventory.contains("feature vt-d no observed firmware-description"));
    // Usable memory includes what boot services still hold, in one piece.
    assert!(
        inventory.contains("memory 0x100000 0x200000 node 0"),
        "{inventory}"
    );
    assert!(
        inventory.contains("memory 0x200000 0x40000000 node 0"),
        "{inventory}"
    );
    assert!(inventory.contains("reserved 0x40000000 0x40010000 firmware"));
    // The same observations give the same bytes.
    assert_eq!(run(&two_threads(), 1 << 16).0, facts);
}

#[test]
fn numa_and_remapping_descriptions() {
    let mut m = two_threads();
    m.tables.push((
        b"SRAT",
        srat(
            &[(0, 0), (1, 0), (2, 1), (3, 1)],
            &[(0, 0x2000_0000, 0), (0x2000_0000, 0x4000_0000, 1)],
        ),
    ));
    m.tables
        .push((b"DMAR", dmar(Some((0x3000_0000, 0x3000_ffff, 0, 0x1c, 0)))));
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 0, "{facts}");
    let inv = openpar_capture::import(&facts, "x").unwrap();
    assert!(
        inv.contains("node 1\n") && inv.contains("cpu 3 core 2 socket 0 node 1"),
        "{inv}"
    );
    assert!(inv.contains("memory 0x200000 0x20000000 node 0"), "{inv}");
    assert!(inv.contains("memory 0x20000000 0x40000000 node 1"), "{inv}");
    assert!(inv.contains("completeness numa observed"));
    assert!(inv.contains("reserved 0x30000000 0x30010000 device-dma"));
    assert!(inv.contains("feature vt-d yes observed firmware-description"));
    assert!(
        inv.contains("feature interrupt-remapping-advertised yes observed firmware-description")
    );
    // The region names the bridge as an endpoint here; nothing else is held.
    assert!(inv.contains("device 0000:01:00.0 class 020000 parent 0000:00:1c.0 firmware-dma no"));
}

#[test]
fn what_is_missing_stays_missing() {
    // No MADT: no processors, and nothing derived about them.
    let mut m = two_threads();
    m.tables.clear();
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 3);
    assert!(facts.contains("problem class=processors-not-described"));
    assert!(facts.contains("completeness aspect=processor-enumeration state=not-observed"));
    assert!(row(&facts, "cpu ").is_empty());
    // Without leaf 0xB the topology is not described: no processors are guessed.
    let mut m = two_threads();
    m.cpuid.smt_bits = None;
    let (facts, _) = run(&m, 1 << 16);
    assert!(row(&facts, "cpu ").is_empty() && facts.contains("topology-not-described"));
    // ACPI that could not be read: absence of DMAR proves nothing.
    let mut m = two_threads();
    m.acpi = Acpi::Broken(openpar_tables::Error::Checksum);
    let (facts, _) = run(&m, 1 << 16);
    assert!(!facts.contains("vt-d") && facts.contains("acpi-root-invalid"));
    // A failed configuration read is not an absent device: the list is open.
    let mut m = two_threads();
    m.errors = 1;
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 3);
    assert!(
        facts.contains("pci list=unknown")
            && facts.contains("completeness aspect=pci state=incomplete")
    );
    // No memory map.
    let mut m = two_threads();
    m.memory = None;
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("memory-map-unavailable")
            && facts.contains("aspect=memory state=not-observed")
    );
}

#[test]
fn bad_tables_are_reported_and_not_used() {
    for damage in ["checksum", "truncated", "length"] {
        let mut m = two_threads();
        let t = &mut m.tables[0].1;
        match damage {
            "checksum" => t[50] ^= 1,
            "truncated" => {
                t.truncate(40);
            }
            _ => {
                t.extend([0, 1]);
                let n = t.len() as u32;
                t[4..8].copy_from_slice(&n.to_le_bytes());
                t[9] = 0;
                let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
                t[9] = 0u8.wrapping_sub(sum);
            }
        }
        let (facts, report) = run(&m, 1 << 16);
        assert_eq!(report.exit, 3, "{damage}");
        assert!(
            facts.contains("problem class=firmware-table"),
            "{damage}\n{facts}"
        );
        assert!(row(&facts, "cpu ").is_empty(), "{damage}");
    }
}

/// Too little room: the export is cut, says so at the front, and cannot be
/// imported as if complete.
#[test]
fn a_cut_export_is_never_complete() {
    let full = run(&two_threads(), 1 << 16).0.len();
    for room in [PREFIX + 10, PREFIX + 200, full - 1] {
        let (facts, report) = run(&two_threads(), room);
        assert_eq!(report.exit, 4, "{room}");
        assert!(facts.starts_with("openpar-capture 2\n"));
        assert!(facts.contains("discovery setting=completeness value=truncated"));
        assert!(facts.contains("problem class=budget-exhausted"));
        assert!(openpar_capture::import(&facts, "x").is_err(), "{room}");
    }
}

#[test]
fn bus_ranges_of_root_bridges() {
    let mut d = vec![0x8a, 0x2b, 0, 2, 0, 0];
    d.extend([0u8; 8]);
    d.extend(0u64.to_le_bytes());
    d.extend(0xffu64.to_le_bytes());
    d.extend([0u8; 8]);
    d.extend(0x100u64.to_le_bytes());
    d.extend([0x79, 0]);
    assert_eq!(bus_range(&d), Some((0, 0xff)));
    assert_eq!(bus_range(&d[..20]), None);
    assert_eq!(bus_range(&[0x79, 0]), None);
    // Two ranges of buses for one root: which holds is unclear.
    let body = &d[..d.len() - 2];
    let twice = [body, body, &[0x79, 0][..]].concat();
    assert_eq!(bus_range(&twice), None);
    // No end tag in what was read: the list may go on.
    assert_eq!(bus_range(body), None);
    let mut label = [0u8; 64];
    let n = vendor_label("EDK II".encode_utf16(), &mut label);
    assert_eq!(&label[..n], b"EDK-II");
    let n = vendor_label("".encode_utf16(), &mut label);
    assert_eq!(&label[..n], b"unknown");
}

#[test]
fn cut_exports_end_on_whole_rows() {
    let full = run(&two_threads(), 1 << 16).0;
    for room in [PREFIX + 100, PREFIX + 333, full.len() - 7] {
        let (facts, _) = run(&two_threads(), room);
        assert!(facts.ends_with('\n'), "{room}");
        // The rows at the front say that it was cut; every other is whole.
        let body = facts
            .lines()
            .filter(|l| !l.starts_with("discovery ") && !l.starts_with("problem "))
            .filter(|l| !l.starts_with("length "));
        for line in body {
            assert!(full.contains(line), "{room}: a cut row: {line}");
        }
    }
}

#[test]
fn scopes_that_cannot_be_followed_leave_firmware_dma_unknown() {
    let mut m = two_threads();
    // A path through 00:05.0, which is no bridge.
    let mut unit = vec![0u8, 0, 16, 0, 1, 0, 0, 0];
    unit.extend(0xfed9_0000u64.to_le_bytes());
    let mut r = vec![1u8, 0, 34, 0, 0, 0, 0, 0];
    r.extend(0x3000_0000u64.to_le_bytes());
    r.extend(0x3000_ffffu64.to_le_bytes());
    r.extend([1, 10, 0, 0, 0, 0, 5, 0, 0, 0]);
    unit.extend(r);
    m.tables.push((b"DMAR", table(b"DMAR", 48, &unit)));
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("problem class=remapping-scope-unresolved"),
        "{facts}"
    );
    assert!(facts
        .contains("device at=0000:01:00.0 class=020000 parent=0000:00:1c.0 firmware-dma=unknown"));
}

#[test]
fn a_bootstrap_processor_that_firmware_does_not_list_is_a_problem() {
    let mut m = two_threads();
    m.cpuid.apic = Some(7);
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 3);
    assert!(facts.contains("problem class=bootstrap-processor-not-listed"));
    assert!(row(&facts, "cpu ").is_empty());
}

#[test]
fn configuration_tables_beyond_the_limit_are_a_problem() {
    let (facts, report) = run_with(&two_threads(), 1 << 16, true);
    assert_eq!(report.exit, 3);
    assert!(facts.contains("problem class=configuration-table-limit"));
}

fn region(scopes: &[u8]) -> Vec<u8> {
    let mut unit = vec![0u8, 0, 16, 0, 1, 0, 0, 0];
    unit.extend(0xfed9_0000u64.to_le_bytes());
    let mut r = vec![1u8, 0, 0, 0, 0, 0, 0, 0];
    r.extend(0x3000_0000u64.to_le_bytes());
    r.extend(0x3000_ffffu64.to_le_bytes());
    r.extend(scopes);
    let n = r.len() as u16;
    r[2..4].copy_from_slice(&n.to_le_bytes());
    unit.extend(r);
    table(b"DMAR", 48, &unit)
}

#[test]
fn bridge_scopes_hold_everything_below_and_broken_scopes_hold_open() {
    // Kind 2: the bridge 00:1c.0 and everything below it.
    let mut m = two_threads();
    m.tables
        .push((b"DMAR", region(&[2, 8, 0, 0, 0, 0, 0x1c, 0])));
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 0, "{facts}");
    assert!(
        facts.contains("device at=0000:01:00.0 class=020000 parent=0000:00:1c.0 firmware-dma=yes"),
        "{facts}"
    );
    assert!(facts.contains("device at=0000:00:00.0 class=060000 parent=root firmware-dma=no"));
    // A malformed second scope: never an answer of no.
    let mut m = two_threads();
    m.tables.push((
        b"DMAR",
        region(&[1, 8, 0, 0, 0, 0, 0x1c, 0, 1, 7, 0, 0, 0, 1, 0]),
    ));
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("problem class=firmware-table"), "{facts}");
    assert!(facts
        .contains("device at=0000:01:00.0 class=020000 parent=0000:00:1c.0 firmware-dma=unknown"));
    // A region that names no function.
    let mut m = two_threads();
    m.tables.push((b"DMAR", region(&[])));
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("firmware-dma=unknown") && !facts.contains("firmware-dma=no"));
}

#[test]
fn partial_enumeration_and_numa_are_not_observed() {
    let mut m = two_threads();
    m.tables = vec![(b"APIC", madt(&(0..20).collect::<Vec<u8>>()))];
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("completeness aspect=processor-enumeration state=incomplete"));
    let inv = openpar_capture::import(&facts, "x").unwrap();
    assert!(inv.contains("processors unknown\n"), "{inv}");
    let mut m = two_threads();
    m.tables
        .push((b"SRAT", srat(&[(0, 0), (1, 0)], &[(0, 0x4000_0000, 0)])));
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("problem class=numa-incomplete"));
    assert!(
        facts.contains("completeness aspect=numa state=incomplete"),
        "{facts}"
    );
}

/// The facts state their own length, so a file cut short on its way to the
/// medium, or with more after it, does not import.
#[test]
fn facts_state_their_length() {
    let (facts, report) = run(&two_threads(), 1 << 16);
    assert_eq!(report.exit, 0);
    assert!(facts.contains(&format!("length bytes={}\n", facts.len())));
    assert!(openpar_capture::import(&facts, "x").is_ok());
    let short = &facts[..facts.len() - 1];
    let found = openpar_capture::import(short, "x").unwrap_err().join("\n");
    assert!(
        found.contains("E_CAPTURE_INCOMPLETE the facts are"),
        "{found}"
    );
    let long = format!("{facts}device at=0000:09:00.0 class=020000 parent=root\n");
    assert!(openpar_capture::import(&long, "x").is_err());
    // The harness may add the artifact it booted, and notes; nothing else.
    let named = format!("{facts}discovery setting=artifact value=sha256-00\nx-artifact a note\n");
    let inventory = openpar_capture::import(&named, "x").unwrap();
    assert!(inventory.contains("discovery artifact sha256-00\n"));
    let twice = format!("{named}discovery setting=artifact value=sha256-01 x-more\n");
    assert!(openpar_capture::import(&twice, "x").is_err());
}

/// A device as configuration reads would show it: function numbers with
/// identifier, class, header and bus registers. Missing ones read all ones.
struct Device {
    functions: Vec<(u8, u32, u32, u32, u32)>,
    /// (function, register) pairs whose read fails.
    errors: Vec<(u8, u8)>,
}

impl Device {
    fn read(&self, function: u8, register: u8) -> Option<u32> {
        if self.errors.contains(&(function, register)) {
            return None;
        }
        let Some(f) = self.functions.iter().find(|f| f.0 == function) else {
            return Some(u32::MAX);
        };
        Some(match register {
            0 => f.1,
            0x08 => f.2,
            0x0c => f.3,
            _ => f.4,
        })
    }
    fn scan(&self) -> (Vec<Answer>, u32) {
        let mut found = [Answer::default(); 8];
        let (n, _, errors) = scan_device(&mut |f, r| self.read(f, r), &mut found);
        (found[..n].to_vec(), errors)
    }
}

const NIC: (u32, u32, u32) = (0x1234_8086, 0x0200_0000, 0);
const MULTI: u32 = 1 << 23;

fn device(functions: &[(u8, u32, u32, u32)]) -> Device {
    Device {
        functions: functions
            .iter()
            .map(|&(f, id, class, header)| (f, id, class, header, 0x0003_0200))
            .collect(),
        errors: vec![],
    }
}

#[test]
fn devices_and_their_functions() {
    let (id, class, _) = NIC;
    // Absent, after one read: the other functions are not probed.
    assert_eq!(device(&[]).scan(), (vec![], 0));
    let mut found = [Answer::default(); 8];
    let absent = device(&[]);
    assert_eq!(
        scan_device(&mut |f, r| absent.read(f, r), &mut found),
        (0, 1, 0)
    );
    // One function; a device with one function may answer for all eight.
    let phantom: Vec<_> = (0..8).map(|f| (f, id, class, 0)).collect();
    let (found, errors) = device(&phantom).scan();
    assert_eq!((found.len(), errors), (1, 0));
    // Several functions, with a gap.
    let (found, errors) =
        device(&[(0, id, class, MULTI), (2, id, class, 0), (7, id, class, 0)]).scan();
    let numbers: Vec<u8> = found.iter().map(|a| a.function).collect();
    assert_eq!((numbers, errors), (vec![0, 2, 7], 0));
    // Function 0's header cannot be read: the others are not guessed.
    let mut d = device(&phantom);
    d.errors.push((0, 0x0c));
    assert_eq!(d.scan(), (vec![], 1));
    // A failed identifier read of another function is counted.
    let mut d = device(&[(0, id, class, MULTI), (1, id, class, 0)]);
    d.errors.push((3, 0));
    let (found, errors) = d.scan();
    assert_eq!((found.len(), errors), (2, 1));
    // No vendor, or not ready yet: unknown, and so is the rest of the device.
    for vendor in [0x0000, 0x0001] {
        let (found, errors) = device(&[(0, vendor, class, MULTI), (1, id, class, 0)]).scan();
        assert_eq!((found.len(), errors), (0, 1), "{vendor:#x}");
    }
    // A header type that does not exist.
    let (found, errors) = device(&[(0, id, class, 0x7f << 16)]).scan();
    assert_eq!((found.len(), errors), (0, 1));
    // Bridges, PCI and CardBus, with their bus numbers.
    for kind in [1u32, 2] {
        let (found, _) = device(&[(0, id, 0x0604_0000, kind << 16)]).scan();
        assert_eq!((found[0].secondary, found[0].subordinate), (2, 3), "{kind}");
        assert_eq!(found[0].header as u32, kind);
    }
    // An endpoint has no bus numbers, whatever its registers hold.
    let (found, _) = device(&[(0, id, class, 0)]).scan();
    assert_eq!((found[0].secondary, found[0].subordinate), (0, 0));
}

#[test]
fn roots_that_overlap() {
    let roots = [Root {
        segment: 0,
        first: 0,
        last: 0x7f,
    }];
    assert!(overlaps(&roots, 0, 0x7f, 0x80));
    assert!(overlaps(&roots, 0, 0x10, 0x10));
    assert!(!overlaps(&roots, 0, 0x80, 0xff));
    assert!(!overlaps(&roots, 1, 0, 0x7f));
}

/// A CardBus bridge in the facts is a bridge, and its secondary bus counts
/// for the parents below it.
#[test]
fn cardbus_bridges_are_bridges() {
    let mut m = two_threads();
    let cardbus = Function {
        segment: 0,
        bus: 0,
        device: 0x1e,
        function: 0,
        class: 0x060700,
        header: 2,
        secondary: 5,
        subordinate: 5,
    };
    let below = Function {
        segment: 0,
        bus: 5,
        device: 0,
        function: 0,
        class: 0x020000,
        header: 0,
        secondary: 0,
        subordinate: 0,
    };
    m.functions.extend([cardbus, below]);
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("bridge at=0000:00:1e.0 secondary=5 subordinate=5"),
        "{facts}"
    );
    assert!(
        facts.contains("device at=0000:05:00.0 class=020000 parent=0000:00:1e.0"),
        "{facts}"
    );
}

/// Processors are named by their hardware identifiers, also when these have
/// gaps; the position in the MADT is the environment's own number. Dies come
/// from CPUID leaf 0x1F where it has a die level.
#[test]
fn sparse_identifiers_and_dies() {
    let mut m = two_threads();
    // Two packages of two dies of one core with two threads: thread bit 0,
    // die bit 1, package from bit 2. Identifiers 0, 1, 2, 3 and 8, 9, 10, 11.
    m.tables = vec![(b"APIC", madt(&[0, 1, 2, 3, 8, 9, 10, 11]))];
    m.cpuid.smt_bits = Some(1);
    m.cpuid.package_bits = Some(3);
    m.cpuid.die_bits = Some((1, 2));
    let (facts, report) = run(&m, 1 << 16);
    assert_eq!(report.exit, 0, "{facts}");
    assert!(
        facts.contains("cpu id=10 package=1 die=1 core=1 node=0 kind=uniform number=6\n"),
        "{facts}"
    );
    let inventory = openpar_capture::import(&facts, "x").unwrap();
    assert!(
        inventory.contains("cpu 11 core 10 socket 8 node 0 kind uniform\n"),
        "{inventory}"
    );
    assert!(inventory.contains("cpu-die 11 10\n"), "{inventory}");
    assert!(inventory.contains("cpu-die 9 8\n"), "{inventory}");
    // Without a die level, one die for each package.
    m.cpuid.die_bits = None;
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("cpu id=10 package=1 die=0 core=1 "),
        "{facts}"
    );
    // A die level outside the threads and the package is not believed.
    m.cpuid.die_bits = Some((0, 5));
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("problem class=topology-not-described"),
        "{facts}"
    );
}

/// docs/specifications/firmware-discovery.md, section 4: processors are complete only if none is marked
/// disabled but online-capable. One that could be brought online later could
/// be the sibling of any listed core.
#[test]
fn a_processor_that_could_come_online_leaves_enumeration_incomplete() {
    let mut m = two_threads();
    let mut entries = vec![];
    for a in [0u8, 1, 2, 3] {
        entries.extend([0, 8, 0, a, 1, 0, 0, 0]);
    }
    // Disabled, online-capable.
    entries.extend([0, 8, 0, 4, 2, 0, 0, 0]);
    m.tables = vec![(b"APIC", table(b"APIC", 44, &entries))];
    let (facts, report) = run(&m, 1 << 16);
    assert!(
        facts.contains("completeness aspect=processor-enumeration state=incomplete"),
        "{facts}"
    );
    assert!(facts.contains("problem class=processor-online-capable"));
    assert_eq!(report.exit, 3);
    let inv = openpar_capture::import(&facts, "x").unwrap();
    assert!(inv.contains("processors unknown\n"), "{inv}");
    // Disabled and not online-capable: not there at all, as before.
    let mut entries = entries[..32].to_vec();
    entries.extend([0, 8, 0, 4, 0, 0, 0, 0]);
    m.tables = vec![(b"APIC", table(b"APIC", 44, &entries))];
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("completeness aspect=processor-enumeration state=observed"));
    assert!(!facts.contains("problem class"), "{facts}");
}

/// A region whose scope names a function that is not in the list could be
/// for any function that was not seen: never an answer of no, as on Linux.
#[test]
fn a_region_for_an_unlisted_function_leaves_firmware_dma_unknown() {
    let mut m = two_threads();
    // 00:1e.0 is not listed; 00:00.0 is.
    m.tables.push((
        b"DMAR",
        region(&[1, 8, 0, 0, 0, 0, 0x1e, 0, 1, 8, 0, 0, 0, 0, 0, 0]),
    ));
    let (facts, _) = run(&m, 1 << 16);
    assert!(
        facts.contains("problem class=remapping-scope-unresolved"),
        "{facts}"
    );
    assert!(!facts.contains("firmware-dma=no"), "{facts}");
    assert!(facts.contains("device at=0000:00:00.0 class=060000 parent=root firmware-dma=yes"));
    assert!(facts
        .contains("device at=0000:01:00.0 class=020000 parent=0000:00:1c.0 firmware-dma=unknown"));
}

/// A DMAR that describes no remapping unit does not show that the platform
/// has one; nor is it the absence of a description. Neither yes nor no.
#[test]
fn a_dmar_without_units_is_no_evidence_of_remapping() {
    let mut m = two_threads();
    m.tables.push((b"DMAR", table(b"DMAR", 48, &[])));
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("x-dmar units=0"), "{facts}");
    assert!(facts.contains("feature name=vt-d state=unknown"), "{facts}");
    let inv = openpar_capture::import(&facts, "x").unwrap();
    assert!(inv.contains("feature vt-d unknown "), "{inv}");
    // With a unit, as before.
    let mut m = two_threads();
    m.tables.push((b"DMAR", dmar(None)));
    let (facts, _) = run(&m, 1 << 16);
    assert!(facts.contains("feature name=vt-d state=yes"), "{facts}");
}

/// MCFG with these windows: (segment, first bus, last bus).
fn mcfg(windows: &[(u16, u8, u8)]) -> Vec<u8> {
    let mut entries = vec![0u8; 8];
    for &(segment, first, last) in windows {
        entries.extend(0xe000_0000u64.to_le_bytes());
        entries.extend(segment.to_le_bytes());
        entries.extend([first, last, 0, 0, 0, 0]);
    }
    table(b"MCFG", 36, &entries)
}

/// docs/specifications/firmware-discovery.md, section 5: PCI completeness is scoped
/// to firmware's root bridges and checked against firmware's own MCFG. An
/// MCFG window wider than the buses a root bridge declares is no difference
/// (MCFG says where configuration space decodes, not which buses are used).
#[test]
fn root_bridges_are_reconciled_with_mcfg() {
    let root = |segment, first, last| Root {
        segment,
        first,
        last,
    };
    let roots = [root(0, 0, 0x3f)];
    fn ok(t: &[u8]) -> Option<Result<&[u8], Fetch>> {
        Some(Ok(t))
    }
    use PciConsistency::*;
    assert_eq!(
        pci_consistency(&roots, ok(&mcfg(&[(0, 0, 0xff)])), true),
        Consistent
    );
    assert_eq!(
        pci_consistency(&roots, ok(&mcfg(&[(0, 0, 0x3f)])), true),
        Consistent
    );
    assert_eq!(pci_consistency(&roots, None, true), NotDescribed);
    assert_eq!(pci_consistency(&roots, None, false), Unknown);
    assert_eq!(
        pci_consistency(&roots, Some(Err(Fetch::Unmapped)), true),
        Unknown
    );
    let mut broken = mcfg(&[(0, 0, 0xff)]);
    broken[9] ^= 1;
    assert_eq!(pci_consistency(&roots, ok(&broken), true), Unknown);
    assert_eq!(
        pci_consistency(&roots, ok(&mcfg(&[(0, 0, 0xff), (1, 0, 0xff)])), true),
        SegmentNotWalked
    );
    assert_eq!(
        pci_consistency(&roots, ok(&mcfg(&[(0, 0, 0x1f)])), true),
        RootOutsideWindows
    );
    assert_eq!(
        pci_consistency(
            &[root(1, 0, 0x10)],
            ok(&mcfg(&[(1, 0, 0xff), (0, 0, 0xff)])),
            true
        ),
        SegmentNotWalked,
        "segment 0 has no root bridge"
    );
}

#[test]
fn an_unexplained_difference_from_mcfg_is_never_complete() {
    let mut m = two_threads();
    m.tables.push((b"MCFG", mcfg(&[(0, 0, 0xff)])));
    let (facts, _) = run(&m, 1 << 16);
    assert_eq!(row(&facts, "pci list="), ["pci list=complete"]);
    assert!(!facts.contains("problem class=pci-"), "{facts}");
    for (windows, problem) in [
        (&[(0, 0, 0xff), (1, 0, 0xff)][..], "pci-segment-not-walked"),
        (&[(0, 0, 0x7f)][..], "pci-root-outside-mcfg"),
    ] {
        let mut m = two_threads();
        m.tables.push((b"MCFG", mcfg(windows)));
        let (facts, _) = run(&m, 1 << 16);
        assert_eq!(row(&facts, "pci list="), ["pci list=unknown"], "{problem}");
        assert!(
            facts.contains(&format!("problem class={problem}\n")),
            "{facts}"
        );
        assert!(
            facts.contains("completeness aspect=pci state=incomplete\n"),
            "{facts}"
        );
    }
    // Without a complete list of tables nothing is known about MCFG.
    let mut m = two_threads();
    m.acpi = Acpi::Broken(openpar_tables::Error::Checksum);
    let (facts, _) = run(&m, 1 << 16);
    assert_eq!(row(&facts, "pci list="), ["pci list=unknown"]);
    assert!(
        facts.contains("problem class=pci-description-unknown\n"),
        "{facts}"
    );
}
