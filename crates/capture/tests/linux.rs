// SPDX-License-Identifier: Apache-2.0
//! Extraction from a made-up Linux capture, down to the firmware table.
use openpar_capture::{
    import,
    linux::{cksum, extract},
};
use std::fs;
use std::path::{Path, PathBuf};

/// A capture directory. Unless a test writes provenance.txt itself, sealing
/// writes one that agrees with the rest, as discover.sh does.
struct Tree(PathBuf, std::cell::Cell<bool>);
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Tree {
    fn put(&self, name: &str, data: impl AsRef<[u8]>) -> &Self {
        if name == "provenance.txt" {
            self.1.set(true);
        }
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
        self
    }
    /// Writes the list of checksums that a finished capture ends with.
    fn seal(&self) {
        let legacy = fs::read_to_string(self.0.join("format.txt"))
            .is_ok_and(|f| f.trim() == "openpar-linux-capture 1");
        if !self.1.get() && !legacy {
            let problems = fs::read_to_string(self.0.join("problems.txt")).unwrap_or_default();
            let (status, complete) = match problems.trim().is_empty() {
                true => (0, "complete"),
                false => (3, "problems"),
            };
            let release = fs::read_to_string(self.0.join("files/proc/sys/kernel/osrelease"))
                .map_or("unknown".into(), |r| r.trim().to_string());
            let boot = match self.0.join("protected/boot-id").exists() {
                true => "recorded",
                false => "unavailable",
            };
            fs::write(
                self.0.join("provenance.txt"),
                format!(
                    "openpar-capture-provenance 1\nschema 2\ndiscovery-version 2\ndiscovery-script sha256=00ff\nopenpar-revision 0123abcd stated\nkernel-release {release}\nstarted 2026-01-01T00:00:00Z\nfinished 2026-01-01T00:00:02Z\nexit-status {status}\ncompleteness {complete}\nboot-id {boot}\n"
                ),
            )
            .unwrap();
        }
        let mut open = vec![self.0.clone()];
        let mut list = String::new();
        while let Some(next) = open.pop() {
            for entry in fs::read_dir(next).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else if !path.ends_with("manifest.txt") {
                    let data = fs::read(&path).unwrap();
                    let name = path.strip_prefix(&self.0).unwrap().display();
                    list += &format!("{} {} {name}\n", cksum(&data), data.len());
                }
            }
        }
        fs::write(self.0.join("manifest.txt"), list).unwrap();
    }
    fn facts(&self) -> String {
        self.seal();
        extract(&self.0).unwrap_or_else(|r| panic!("{r:?}"))
    }
    fn refused(&self) -> String {
        self.seal();
        extract(&self.0).unwrap_err().join("\n")
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

fn little(n: u64, bytes: usize) -> Vec<u8> {
    n.to_le_bytes()[..bytes].to_vec()
}
/// Type, start bus and path.
fn scope(kind: u8, bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    let mut s = vec![kind, 6 + 2 * path.len() as u8, 0, 0, 0, bus];
    s.extend(path.iter().flat_map(|&(d, f)| [d, f]));
    s
}
fn unit(flags: u8, segment: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    unit_at(flags, segment, 0xfed9_0000, scopes)
}
fn unit_at(flags: u8, segment: u64, base: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = scopes.concat();
    let mut u = [little(0, 2), little(16 + body.len() as u64, 2)].concat();
    u.extend([flags, 0]);
    u.extend(little(segment, 2));
    u.extend(little(base, 8));
    u.extend(body);
    u
}
fn region(base: u64, limit: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = scopes.concat();
    let mut r = [little(1, 2), little(24 + body.len() as u64, 2)].concat();
    r.extend([0; 2]);
    r.extend(little(0, 2));
    r.extend(little(base, 8));
    r.extend(little(limit, 8));
    r.extend(body);
    r
}
/// Sets the checksum, so that all bytes add up to zero.
fn seal(table: &mut [u8]) {
    table[9] = 0;
    let sum = table.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
    table[9] = sum.wrapping_neg();
}
fn dmar(flags: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let body = parts.concat();
    let mut t = b"DMAR".to_vec();
    t.extend(little(48 + body.len() as u64, 4));
    t.resize(36, 0);
    t.extend([46, flags]);
    t.resize(48, 0);
    t.extend(body);
    seal(&mut t);
    t
}

const CPU: &str = "files/sys/devices/system/cpu";
const PCI: &str = "files/sys/bus/pci/devices";

fn add(t: &Tree, at: &str, class: &str, config: &[(usize, u8)], reset: Option<&str>) {
    let mut space = vec![0; 256];
    for &(i, b) in config {
        space[i] = b;
    }
    t.put(&format!("{PCI}/{at}/config"), space)
        .put(&format!("{PCI}/{at}/class"), format!("0x{class}\n"));
    if let Some(r) = reset {
        t.put(&format!("{PCI}/{at}/reset_method"), format!("{r}\n"));
    }
}

fn acpi(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut t = name.to_vec();
    t.extend(little(44 + body.len() as u64, 4));
    t.resize(44, 0);
    t.extend(body);
    seal(&mut t);
    t
}
/// Entries of a MADT: identifier, whether it is an x2APIC, and flags.
fn madt(entries: &[(u32, bool, u32)]) -> Vec<u8> {
    let mut body = vec![1, 12];
    body.resize(12, 0); // An I/O APIC, to be skipped.
    for &(id, wide, flags) in entries {
        if wide {
            body.extend([9, 16, 0, 0]);
            body.extend(little(id.into(), 4));
            body.extend(little(flags.into(), 4));
            body.extend([0; 4]);
        } else {
            body.extend([0, 8, 0, id as u8]);
            body.extend(little(flags.into(), 4));
        }
    }
    acpi(b"APIC", &body)
}
fn mcfg(entries: &[(u16, u8, u8)]) -> Vec<u8> {
    let mut body = vec![];
    for &(segment, first, last) in entries {
        body.extend(little(0xe000_0000, 8));
        body.extend(little(segment.into(), 2));
        body.extend([first, last, 0, 0, 0, 0]);
    }
    acpi(b"MCFG", &body)
}

/// A hybrid laptop: one fast core with two threads, two slow cores, a graphics
/// unit that firmware uses, and a card behind a port.
fn laptop(name: &str) -> Tree {
    let dir = std::env::temp_dir().join(format!("openpar-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let t = Tree(dir, Default::default());
    // Graphics and the port have no IOMMU group, which discover.sh reports.
    t.put("format.txt", "openpar-linux-capture 2\n")
        .put("problems.txt", "a PCI function has no IOMMU group\n")
        .put("missing.txt", "")
        .put(
            "files/sys/class/iommu/dmar0/intel-iommu/address",
            "fed90000\n",
        )
        .put("files/sys/class/iommu/dmar0/intel-iommu/ecap", "f050da\n")
        .put(&format!("{CPU}/present"), "0-3\n")
        .put("files/proc/cmdline", "intel_iommu=on\nwithheld:root\n")
        .put(&format!("{CPU}/smt/control"), "on\n")
        .put(&format!("{CPU}/offline"), "\n")
        .put("files/sys/devices/cpu_core/cpus", "0-1\n")
        .put("files/sys/devices/cpu_atom/cpus", "2-3\n")
        .put("files/sys/devices/system/node/node0/cpulist", "0-3\n");
    let mut info = String::new();
    for (n, core, apic) in [(0, 0, 0), (1, 0, 1), (2, 32, 64), (3, 33, 66)] {
        for (file, value) in [("physical_package_id", 0), ("die_id", 0), ("core_id", core)] {
            t.put(
                &format!("{CPU}/cpu{n}/topology/{file}"),
                format!("{value}\n"),
            );
        }
        info += &format!(
            "processor\t: {n}\napicid\t\t: {apic}\nflags\t\t: fpu vmx\nvmx flags\t: vnmi ept\n\n"
        );
    }
    // Also in the directory, but not processors.
    t.put(&format!("{CPU}/cpufreq/x"), "")
        .put("files/proc/cpuinfo", info);
    t.put(
        "files/proc/iomem",
        "00000000-00000fff : Reserved
00001000-0009ffff : System RAM
00100000-7affffff : System RAM
  01000000-01ffffff : Kernel code
  60000000-6000ffff : Reserved
7b000000-7bffffff : ACPI Non-volatile Storage
7c000000-7cffffff : Unknown E820 type
fed90000-fed90fff : dmar0
100000000-27fffffff : System RAM
",
    );
    add(&t, "0000:00:02.0", "030000", &[(0x3d, 1)], Some("flr pm"));
    add(
        &t,
        "0000:00:1c.0",
        "060400",
        &[(0x0e, 0x81), (0x19, 1), (0x1a, 1)],
        Some("pm"),
    );
    add(&t, "0000:01:00.0", "020000", &[], Some("flr bus"));
    add(&t, "0000:01:00.1", "020000", &[(0x3d, 2)], Some("bus"));
    t.put(
        "links.txt",
        "/sys/bus/pci/devices/0000:00:02.0 ../../../devices/pci0000:00/0000:00:02.0
/sys/bus/pci/devices/0000:00:1c.0 ../../../devices/pci0000:00/0000:00:1c.0
/sys/bus/pci/devices/0000:01:00.0 ../../../devices/pci0000:00/0000:00:1c.0/0000:01:00.0
/sys/bus/pci/devices/0000:01:00.1 ../../../devices/pci0000:00/0000:00:1c.0/0000:01:00.1
/sys/bus/pci/devices/0000:01:00.0/iommu_group ../../../../kernel/iommu_groups/14
/sys/bus/pci/devices/0000:01:00.1/iommu_group ../../../../kernel/iommu_groups/15
",
    );
    let graphics = scope(1, 0, &[(2, 0)]);
    let table = dmar(
        1,
        &[
            unit(0, 0, std::slice::from_ref(&graphics)),
            unit(1, 0, &[]),
            region(0x6000_0000, 0x6000_ffff, &[graphics]),
        ],
    );
    t.put("files/sys/firmware/acpi/tables/DMAR", table);
    t
}

#[test]
fn a_laptop_from_files_to_inventory() {
    let t = laptop("whole");
    let facts = t.facts();
    for want in [
        "smt state=on",
        "node id=0",
        "cpu id=1 package=0 die=0 core=0 node=0 kind=performance number=1",
        "cpu id=66 package=0 die=0 core=33 node=0 kind=efficiency number=3",
        "memory start=0x100000000 end=0x280000000 node=0",
        "reserved start=0x60000000 end=0x60010000 reason=firmware",
        "reserved start=0x7b000000 end=0x7c000000 reason=firmware",
        "reserved start=0x7c000000 end=0x7d000000 reason=firmware",
        "reserved start=0x60000000 end=0x60010000 reason=device-dma",
        "pci list=complete",
        "bridge at=0000:00:1c.0 secondary=1 subordinate=1 class=060400 parent=root",
        // Firmware uses it. A pin whose route is not known may be shared.
        "device at=0000:00:02.0 class=030000 parent=root dma-group=unknown remap=yes line=unknown reset=function firmware-dma=yes",
        "device at=0000:01:00.0 class=020000 parent=0000:00:1c.0 dma-group=14 remap=yes line=none reset=function firmware-dma=no",
        "device at=0000:01:00.1 class=020000 parent=0000:00:1c.0 dma-group=15 remap=yes line=unknown reset=bus firmware-dma=no",
        "feature name=vmx state=yes",
        "feature name=ept state=yes",
        "feature name=vt-d state=yes",
        "feature name=interrupt-remapping state=yes",
    ] {
        assert!(facts.lines().any(|l| l == want), "{want}\n{facts}");
    }
    assert!(!facts.contains("Kernel") && !facts.contains("cpufreq"));
    let inventory = import(&facts, "board-A").unwrap();
    // Both functions fall together, although their groups differ.
    let reset: Vec<_> = inventory
        .lines()
        .filter(|l| l.starts_with("domain reset below-"))
        .collect();
    assert_eq!(reset.len(), 2);
}
#[test]
fn what_cannot_be_read_stays_unknown() {
    let t = laptop("gaps");
    let gone = |name: &str| fs::remove_file(t.path().join(name)).unwrap();
    gone("files/sys/firmware/acpi/tables/DMAR");
    gone(&format!("{CPU}/smt/control"));
    gone(&format!("{PCI}/0000:01:00.0/reset_method"));
    t.put(&format!("{PCI}/0000:01:00.1/config"), [0; 16]);
    t.put("problems.txt", "SMT state is unknown\n");
    let facts = t.facts();
    for want in [
        "smt state=unknown",
        "pci list=unknown",
        "x-problem class=processors text=SMT-state-is-unknown",
        "feature name=vt-d state=unknown",
        "feature name=interrupt-remapping state=unknown",
    ] {
        assert!(facts.lines().any(|l| l == want), "{want}");
    }
    assert!(facts.contains("remap=unknown line=none reset=unknown firmware-dma=unknown"));
    assert!(!facts.contains("remap=yes"));
}
#[test]
fn groups_mean_nothing_if_the_kernel_was_told_to_pretend() {
    let t = laptop("pretend");
    assert!(t.facts().contains("dma-group=14"));
    for options in [
        "pcie_acs_override=downstream\n",
        "pcie-acs-override=downstream,multifunction\n",
        "withheld:pcie-acs-override\n",
        "quiet\npci=config_acs=x@0000:00:1c.0\n",
        "pci=disable_acs_redir=0000:00:1c.0\n",
        "withheld:(quoted)\n",
    ] {
        t.put("files/proc/cmdline", options);
        assert!(!t.facts().contains("dma-group=1"), "{options}");
    }
    fs::remove_file(t.path().join("files/proc/cmdline")).unwrap();
    assert!(!t.facts().contains("dma-group=1"));
}
#[test]
fn a_device_that_does_not_answer_leaves_the_list_open() {
    let t = laptop("dead");
    t.put(&format!("{PCI}/0000:01:00.1/config"), [0xff; 256]);
    assert!(t.facts().contains("pci list=unknown"));
    // A virtual function has no identifier of its own there, but the rest.
    let mut config = [0; 256];
    config[..4].fill(0xff);
    t.put(&format!("{PCI}/0000:01:00.1/config"), config);
    assert!(t.facts().contains("pci list=complete"));
}
#[test]
fn units_cover_what_they_name() {
    let t = laptop("units");
    // No unit for the rest. One names the port and everything below it, and
    // one names a function by its path through the port.
    let port = unit(0, 0, &[scope(2, 0, &[(0x1c, 0)])]);
    let deep = unit(0, 0, &[scope(1, 0, &[(0x1c, 0), (0, 1)])]);
    let elsewhere = unit(1, 1, &[]);
    for (parts, want) in [
        (vec![port.clone()], ["no", "yes", "yes"]),
        (vec![deep], ["no", "no", "yes"]),
        (vec![elsewhere], ["no", "no", "no"]),
        (vec![], ["no", "no", "no"]),
    ] {
        t.put("files/sys/firmware/acpi/tables/DMAR", dmar(1, &parts));
        let facts = t.facts();
        for (at, want) in ["00:02.0", "01:00.0", "01:00.1"].iter().zip(want) {
            let row = facts
                .lines()
                .find(|l| l.starts_with(&format!("device at=0000:{at}")));
            assert!(
                row.unwrap().contains(&format!("remap={want}")),
                "{at} {want}"
            );
        }
    }
    // Firmware does not promise interrupt remapping.
    t.put("files/sys/firmware/acpi/tables/DMAR", dmar(0, &[port]));
    assert!(!t.facts().contains("remap=yes"));
}
fn device_row(facts: &str, at: &str) -> String {
    let start = format!("device at=0000:{at}");
    facts
        .lines()
        .find(|l| l.starts_with(&start))
        .unwrap()
        .into()
}
/// Losing information must never turn "yes" into "no".
#[test]
fn a_region_for_nobody_could_be_for_anybody() {
    let t = laptop("region");
    let card = scope(1, 0, &[(0x1c, 0), (0, 0)]);
    let ghost = scope(1, 0, &[(0x1e, 0)]);
    let timer = scope(4, 0, &[(0x1c, 0)]);
    for (scopes, first, second) in [
        (vec![card.clone()], "yes", "no"),
        (vec![card, ghost.clone()], "yes", "unknown"),
        (vec![ghost], "unknown", "unknown"),
        (vec![timer], "unknown", "unknown"),
        (vec![], "unknown", "unknown"),
        // Says endpoint, and is the port.
        (vec![scope(1, 0, &[(0x1c, 0)])], "unknown", "unknown"),
    ] {
        let table = dmar(
            1,
            &[unit(1, 0, &[]), region(0x6000_0000, 0x6000_ffff, &scopes)],
        );
        t.put("files/sys/firmware/acpi/tables/DMAR", table);
        let facts = t.facts();
        let says = |at: &str, what: &str| {
            let row = device_row(&facts, at);
            assert!(row.ends_with(&format!("firmware-dma={what}")), "{row}");
        };
        says("01:00.0", first);
        says("01:00.1", second);
    }
    // A region of another segment says nothing here.
    let mut other = region(0x6000_0000, 0x6000_ffff, &[]);
    other[6] = 1;
    t.put(
        "files/sys/firmware/acpi/tables/DMAR",
        dmar(1, &[unit(1, 0, &[]), other]),
    );
    assert!(device_row(&t.facts(), "01:00.0").ends_with("firmware-dma=no"));
}
const TABLES: &str = "files/sys/firmware/acpi/tables";
const NO: &str = "E_CAPTURE_CONTRADICTORY";

#[test]
fn processors_are_compared_with_the_firmware_table() {
    let t = laptop("madt");
    assert!(t.facts().contains("check name=processors result=missing"));
    let put = |table: Vec<u8>| {
        t.put(&format!("{TABLES}/APIC"), table);
    };
    // A wide entry, and places for processors that are switched off.
    let good = [(0, false, 1), (1, false, 1), (64, false, 1), (66, true, 1)];
    let spare = [(70, false, 0), (71, true, 2)];
    put(madt(&[&good[..], &spare[..]].concat()));
    assert!(t.facts().contains("check name=processors result=agrees"));
    let inventory = import(&t.facts(), "x").unwrap();
    assert!(inventory.contains("feature checked-processors yes"));
    // One that Linux does not list could be a hidden sibling.
    put(madt(&[&good[..], &[(65, false, 1)]].concat()));
    assert!(t
        .refused()
        .contains("only firmware knows a processor with APIC identifier 65"));
    put(madt(&good[..3]));
    assert!(t
        .refused()
        .contains("only Linux knows a processor with APIC identifier 66"));
    put(madt(&[&good[..], &good[..1]].concat()));
    assert!(
        t.refused().contains("APIC table is malformed"),
        "listed twice"
    );
    // Servers list processors in both forms, and mark places for everybody.
    let both = [
        (0, true, 1),
        (1, true, 1),
        (255, false, 1),
        (u32::MAX, true, 1),
    ];
    put(madt(&[&good[..], &both[..]].concat()));
    assert!(t.facts().contains("check name=processors result=agrees"));
    // With SMT switched off Linux does not name the siblings. That is missing
    // knowledge and not a contradiction.
    t.put(&format!("{CPU}/present"), "0-5\n");
    t.put(&format!("{CPU}/offline"), "4-5\n");
    put(madt(&[&good[..], &[(65, false, 1)]].concat()));
    assert!(t.facts().contains("check name=processors result=missing"));
    put(madt(&good[..3]));
    assert!(t
        .refused()
        .contains("only Linux knows a processor with APIC identifier 66"));
    t.put(&format!("{CPU}/present"), "0-3\n");
    let table = madt(&good);
    for cut in 0..table.len() {
        put(table[..cut].to_vec());
        assert!(t.refused().contains("APIC table is malformed"), "{cut}");
    }
    for at in 0..table.len() {
        for sealed in [false, true] {
            let mut bad = table.clone();
            bad[at] ^= 0x41;
            if sealed {
                seal(&mut bad);
            }
            put(bad);
            t.seal();
            let _ = extract(t.path());
        }
    }
}
#[test]
fn devices_are_compared_with_the_firmware_table() {
    let t = laptop("mcfg");
    let put = |entries: &[(u16, u8, u8)]| {
        t.put(&format!("{TABLES}/MCFG"), mcfg(entries));
    };
    assert!(t.facts().contains("check name=segments result=missing"));
    put(&[(0, 0, 255)]);
    assert!(t.facts().contains("check name=segments result=agrees"));
    assert!(t.facts().contains("x-mcfg-entries n=1"));
    put(&[(0, 0, 0), (0, 1, 9)]);
    assert!(t.facts().contains("x-mcfg-entries n=2"));
    put(&[(0, 0, 0), (1, 0, 255)]);
    let refused = t.refused();
    assert!(
        refused.contains(NO) && refused.contains("0000:01:00.0"),
        "{refused}"
    );
    for odd in [&[(0, 0, 9), (0, 9, 20)][..], &[(0, 9, 0)]] {
        put(odd);
        assert!(t.refused().contains("MCFG table is malformed"));
    }
    let mut short = mcfg(&[(0, 0, 255)]);
    short.pop();
    let length = short.len() as u8;
    short[4] = length;
    seal(&mut short);
    t.put(&format!("{TABLES}/MCFG"), short);
    assert!(t.refused().contains("MCFG table is malformed"));
}
#[test]
fn memory_is_compared_with_the_firmware_map() {
    let t = laptop("memmap");
    assert!(t.facts().contains("check name=memory result=missing"));
    let put = |n: u32, from: &str, last: &str, kind: &str| {
        let base = format!("files/sys/firmware/memmap/{n}");
        t.put(&format!("{base}/start"), from)
            .put(&format!("{base}/end"), last)
            .put(&format!("{base}/type"), kind);
    };
    // Firmware gives more than Linux uses, in pieces.
    put(0, "0x0", "0x9ffff\n", "System RAM\n");
    put(1, "0x100000", "0x3fffffff", "System RAM");
    put(2, "0x40000000", "0x7affffff", "System RAM");
    put(3, "0x7b000000", "0x7fffffff", "Reserved");
    put(4, "0x100000000", "0x27fffffff", "System RAM");
    assert!(t.facts().contains("check name=memory result=agrees"));
    // The order of the entries means nothing.
    put(1, "0x40000000", "0x7affffff", "System RAM");
    put(2, "0x100000", "0x3fffffff", "System RAM");
    assert!(t.facts().contains("check name=memory result=agrees"));
    put(1, "0x100000", "0x3fffffff", "System RAM");
    put(2, "0x40001000", "0x7affffff", "System RAM");
    let refused = t.refused();
    assert!(refused.contains(NO), "{refused}");
    assert!(
        refused.contains("from 0x40000000 to 0x40001000"),
        "{refused}"
    );
    put(2, "0x40000000", "0x7affffff", "Reserved");
    assert!(t.refused().contains("from 0x40000000 to 0x7b000000"));
    put(2, "0x9", "0x1", "System RAM");
    assert!(t.refused().contains("memory map entry 2"));
}
#[test]
fn caches_from_linux() {
    let t = laptop("caches");
    let put = |cpu: u32, index: u32, level: u32, kind: &str, size: &str, shared: &str| {
        let base = format!("{CPU}/cpu{cpu}/cache/index{index}");
        t.put(&format!("{base}/level"), level.to_string())
            .put(&format!("{base}/type"), kind)
            .put(&format!("{base}/size"), size)
            .put(&format!("{base}/shared_cpu_list"), shared);
    };
    for cpu in 0..4 {
        put(cpu, 3, 3, "Unified\n", "12288K\n", "0-3\n");
    }
    for (cpu, shared) in [(0, "0-1"), (1, "0-1"), (2, "2-3"), (3, "2-3")] {
        put(cpu, 2, 2, "Unified", "2048K", shared);
    }
    let inventory = import(&t.facts(), "x").unwrap();
    let rows: Vec<_> = inventory
        .lines()
        .filter(|l| l.starts_with("cache"))
        .collect();
    assert_eq!(rows.len(), 6, "a row for each core, not for each processor");
    assert!(
        // The core of processor 2, named by its hardware thread identifier.
        rows.contains(&"cache 2 unified 2097152 first-2 core:64"),
        "{rows:?}"
    );
    put(3, 2, 2, "Unified", "2M", "2-3");
    assert!(t.refused().contains("E_PARSE cache index2 of processor 3"));
}
#[test]
fn virtual_functions_from_linux() {
    let t = laptop("sriov");
    t.put(&format!("{PCI}/0000:01:00.0/sriov_numvfs"), "1\n");
    let mut config = [0; 256];
    config[..4].fill(0xff);
    t.put(&format!("{PCI}/0000:01:10.0/config"), config)
        .put(&format!("{PCI}/0000:01:10.0/class"), "0x020000")
        .put(&format!("{PCI}/0000:01:10.0/reset_method"), "flr");
    let links = fs::read_to_string(t.path().join("links.txt")).unwrap();
    let more =
        "/sys/bus/pci/devices/0000:01:10.0 ../../../devices/pci0000:00/0000:00:1c.0/0000:01:10.0
/sys/bus/pci/devices/0000:01:10.0/iommu_group ../../../../kernel/iommu_groups/16
/sys/bus/pci/devices/0000:01:10.0/physfn ../0000:01:00.0
";
    t.put("links.txt", links + more);
    // The table names the physical function only.
    let card = scope(1, 0, &[(0x1c, 0), (0, 0)]);
    t.put(&format!("{TABLES}/DMAR"), dmar(1, &[unit(0, 0, &[card])]));
    let facts = t.facts();
    let row = device_row(&facts, "01:10.0");
    assert!(
        row.contains("remap=yes") && row.ends_with("virtual-of=0000:01:00.0"),
        "{row}"
    );
    assert!(device_row(&facts, "01:00.0").ends_with("virtual-functions=1"));
    assert!(device_row(&facts, "01:00.1").contains("remap=no"));
}
#[test]
fn a_damaged_capture_is_refused() {
    // Values of the cksum command.
    assert_eq!(cksum(b""), 4294967295);
    assert_eq!(cksum(b"123456789"), 930766865);
    let t = laptop("damage");
    assert!(!t.facts().is_empty());
    let broken = |change: &dyn Fn()| {
        t.seal();
        change();
        extract(t.path()).unwrap_err().join("\n")
    };
    let map = t.path().join("files/proc/iomem");
    let whole = fs::read_to_string(&map).unwrap();
    let cut = &whole[..whole.find("Reserved\n7b").unwrap() + 3];
    assert!(broken(&|| fs::write(&map, cut).unwrap()).contains("E_CAPTURE_DAMAGED"));
    let row = whole.find(" : Reserved\n7b").unwrap();
    fs::write(&map, &whole[..row]).unwrap();
    assert!(t.refused().contains("memory map row"));
    fs::write(&map, &whole).unwrap();
    let more = || {
        t.put("files/proc/more", "x");
    };
    assert!(broken(&more).contains("not in the manifest"));
    fs::remove_file(t.path().join("files/proc/more")).unwrap();
    let info = t.path().join("files/proc/cpuinfo");
    assert!(broken(&|| fs::remove_file(&info).unwrap()).contains("not as it was captured"));
    let list = t.path().join("manifest.txt");
    t.seal();
    let rows = fs::read_to_string(&list).unwrap();
    for name in ["/dev/zero", "../x", "files", "files/../format.txt"] {
        fs::write(&list, format!("{rows}1 1 {name}\n")).unwrap();
        assert!(extract(t.path()).unwrap_err()[0].contains(name), "{name}");
    }
    // Outside is refused even if size and checksum are right.
    let own = t.path().file_name().unwrap().to_str().unwrap();
    let format = fs::read(t.path().join("format.txt")).unwrap();
    let (sum, size) = (cksum(&format), format.len());
    for name in [
        format!("../{own}/format.txt"),
        t.path().join("format.txt").display().to_string(),
    ] {
        fs::write(&list, format!("{rows}{sum} {size} {name}\n")).unwrap();
        assert!(extract(t.path()).unwrap_err()[0].contains("E_CAPTURE_DAMAGED"));
    }
    assert!(broken(&|| fs::remove_file(&list).unwrap()).contains("did not finish"));
}
#[test]
fn options_that_hide_processors() {
    let t = laptop("options");
    for option in ["nr_cpus=4", "possible_cpus=4", "maxcpus=2", "nosmp"] {
        t.put("files/proc/cmdline", format!("intel_iommu=on\n{option}\n"));
        assert!(t.refused().contains("can hide processors"), "{option}");
    }
    let t = laptop("twice");
    t.put("files/sys/devices/system/node/node1/cpulist", "2-3\n");
    assert!(t.refused().contains("processor 2 is on two nodes"));
}
#[test]
fn scopes_mean_what_they_say() {
    let t = laptop("scopes");
    let remaps = |parts: &[Vec<u8>], at: &str| {
        t.put("files/sys/firmware/acpi/tables/DMAR", dmar(1, parts));
        device_row(&t.facts(), at).contains("remap=yes")
    };
    let port = |kind| unit(0, 0, &[scope(kind, 0, &[(0x1c, 0)])]);
    assert!(remaps(&[port(2)], "01:00.0"));
    assert!(!remaps(&[port(1)], "01:00.0"), "the port and nothing below");
    assert!(!remaps(
        &[unit(0, 1, &[scope(2, 0, &[(0x1c, 0)])])],
        "01:00.0"
    ));
    // The same bus, device and function, but in another segment.
    assert!(!remaps(&[unit(0, 1, &[scope(1, 1, &[(0, 0)])])], "01:00.0"));
    assert!(remaps(&[unit(0, 0, &[scope(1, 1, &[(0, 0)])])], "01:00.0"));
    // The table promises remapping. Each unit has the last word.
    let dir = "files/sys/class/iommu/dmar1/intel-iommu";
    let all = [unit(1, 0, &[])];
    assert!(remaps(&all, "01:00.0"));
    let mut second = port(2);
    second[8] = 1; // Its registers are elsewhere.
    let both = [second, unit(1, 0, &[])];
    let says = |remap: &str, feature: &str| {
        assert!(remaps(&both, "00:02.0"), "served by the first unit");
        let facts = t.facts();
        let row = device_row(&facts, "01:00.0");
        assert!(row.contains(&format!("remap={remap}")), "{row}");
        let feature = format!("feature name=interrupt-remapping state={feature}\n");
        assert!(facts.contains(&feature), "{feature}");
    };
    says("unknown", "unknown");
    t.put(&format!("{dir}/address"), "fed90001\n");
    says("unknown", "unknown");
    t.put(&format!("{dir}/ecap"), "f050d2\n");
    says("no", "no");
    t.put(&format!("{dir}/ecap"), "f050da\n");
    says("yes", "yes");
}
#[test]
fn reset_methods() {
    let t = laptop("resets");
    for (methods, want) in [
        ("flr", "function"),
        ("af_flr bus", "function"),
        ("pm", "function"),
        ("bus", "bus"),
        ("acpi", "unknown"),
        ("device_specific", "unknown"),
        ("cxl_bus", "unknown"),
        ("", "none"),
    ] {
        t.put(&format!("{PCI}/0000:01:00.0/reset_method"), methods);
        let row = device_row(&t.facts(), "01:00.0");
        assert!(row.contains(&format!(" reset={want} ")), "{methods} {row}");
    }
}
#[test]
fn a_hidden_processor_is_not_overlooked() {
    let t = laptop("hidden");
    let core = t.path().join(format!("{CPU}/cpu1/topology/core_id"));
    fs::remove_file(core).unwrap();
    assert!(t.refused().contains("the core of processor 1 is unknown"));
    fs::remove_dir_all(t.path().join(format!("{CPU}/cpu1"))).unwrap();
    assert!(t.refused().contains("the core of processor 1 is unknown"));
    t.put(&format!("{CPU}/offline"), "1\n");
    assert!(t.facts().contains("offline cpu=1"));
    let t = laptop("smt");
    for (control, want) in [("notimplemented", "unknown"), ("forceoff", "off")] {
        t.put(&format!("{CPU}/smt/control"), control);
        assert!(t.facts().contains(&format!("smt state={want}\n")));
    }
}
#[test]
fn a_capture_with_gaps_has_an_open_device_list() {
    let open = |t: &Tree| t.facts().contains("pci list=unknown\n");
    let t = laptop("partial");
    assert!(!open(&t));
    let links = fs::read_to_string(t.path().join("links.txt")).unwrap();
    for mention in [
        "/sys/bus/pci/devices/0000:01:00.2 ../../../devices/pci0000:00/x\n",
        "/sys/kernel/iommu_groups/14/devices/0000:01:00.2 ../x\n",
    ] {
        t.put("links.txt", links.clone() + mention);
        assert!(open(&t), "{mention}");
    }
    t.put(
        "links.txt",
        links.replace("/0000:00:1c.0/0000:01:00.0", "/0000:01:00.0"),
    );
    assert!(device_row(&t.facts(), "01:00.0").contains("parent=root"));
    t.put(
        "links.txt",
        links.replace("pci0000:00/0000:00:1c.0/", "elsewhere/"),
    );
    assert!(device_row(&t.facts(), "01:00.0").contains("parent=unknown"));
    t.put("links.txt", links);
    t.put("problems.txt", "no MCFG table\n");
    assert!(open(&t));
    fs::remove_file(t.path().join("problems.txt")).unwrap();
    assert!(t
        .refused()
        .contains("\"problems.txt\" is not in the manifest"));
    let t = laptop("vmd");
    add(&t, "10000:e1:00.0", "010802", &[], Some("flr"));
    assert!(open(&t), "an address that PCI does not know");
    let t = laptop("no-devices");
    fs::remove_dir_all(t.path().join(PCI)).unwrap();
    t.put("links.txt", "");
    // Even with no problem named, no functions at all is no complete list.
    t.put("problems.txt", "");
    assert!(open(&t));
    assert!(!t.facts().contains("class=contradictory"));
}
#[test]
fn malformed_tables_are_refused_without_a_panic() {
    let t = laptop("broken");
    let file = "files/sys/firmware/acpi/tables/DMAR";
    let good = fs::read(t.path().join(file)).unwrap();
    for cut in 0..good.len() {
        t.put(file, &good[..cut]);
        assert!(t.refused().contains("DMAR table is malformed"), "{cut}");
    }
    // Any single byte changed: an answer or a refusal, never a panic.
    for at in 0..good.len() {
        for flip in [0xff, 0x01, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= flip;
            assert!({
                t.put(file, &bad);
                t.refused().contains("malformed")
            });
            seal(&mut bad);
            t.put(file, &bad);
            let _ = extract(t.path());
        }
    }
    let reversed = dmar(1, &[region(9, 8, &[])]);
    t.put(file, reversed);
    assert!(t.refused().contains("malformed"));
    t.put(file, dmar(1, &[region(0, u64::MAX, &[])]));
    assert!(t.refused().contains("ends at the end of memory"));
}
#[test]
fn useless_captures_are_refused() {
    let t = laptop("useless");
    t.put("files/proc/iomem", "00000000-00000000 : System RAM\n");
    assert!(t.refused().contains("addresses are hidden"));
    t.put("files/proc/iomem", "00000000-00000fff : Reserved\n");
    assert!(t.refused().contains("no usable memory"));
    let t = laptop("version");
    t.put("format.txt", "openpar-linux-capture 3\n");
    assert!(t.refused().starts_with("E_SCHEMA_VERSION"));
    let t = laptop("offline");
    // Places for processors that were never there do not matter.
    t.put(&format!("{CPU}/offline"), "4-5\n");
    assert!(!t.facts().contains("offline"));
    t.put(&format!("{CPU}/present"), "0-7\n");
    let facts = t.facts();
    assert!(facts.contains("offline cpu=4") && facts.contains("offline cpu=5"));
    let legacy = openpar_capture::import_legacy(&facts, "x").unwrap_err();
    assert!(legacy[0].starts_with("E_CAPTURE_INCOMPLETE"));
    let layered = import(&facts, "x").unwrap();
    assert!(layered.contains("processors unknown\n") && layered.contains("offline 4\n"));
    for bad in ["x\n", "5-4\n"] {
        t.put(&format!("{CPU}/offline"), bad);
        assert!(t
            .refused()
            .contains("unknown whether processors are offline"));
    }
    fs::remove_file(t.path().join(format!("{CPU}/offline"))).unwrap();
    assert!(t
        .refused()
        .contains("unknown whether processors are offline"));
    let t = laptop("apic");
    t.put("files/proc/cpuinfo", "processor : 0\n");
    assert!(t.refused().contains("no APIC identifier"));
}
#[test]
fn memory_is_split_where_its_node_changes() {
    let t = laptop("numa");
    t.put("files/sys/devices/system/node/node0/cpulist", "0-1\n")
        .put("files/sys/devices/system/node/node1/cpulist", "2-3\n")
        .put(
            "files/sys/devices/system/memory/block_size_bytes",
            "8000000\n",
        )
        .put("files/proc/iomem", "00100000-1fffffff : System RAM\n");
    let block = |n: u32, b: u32| {
        format!("/sys/devices/system/node/node{n}/memory{b} ../../memory/memory{b}\n")
    };
    t.put(
        "links.txt",
        [block(0, 0), block(0, 1), block(1, 2), block(1, 3)].concat(),
    );
    let facts = t.facts();
    let rows: Vec<_> = facts.lines().filter(|l| l.starts_with("memory")).collect();
    assert_eq!(
        rows,
        [
            "memory start=0x100000 end=0x10000000 node=0",
            "memory start=0x10000000 end=0x20000000 node=1"
        ]
    );
    t.put(
        "links.txt",
        [
            block(0, 0),
            block(0, 1),
            block(1, 1),
            block(1, 2),
            block(1, 3),
        ]
        .concat(),
    );
    assert!(t.refused().contains("nodes of the memory are unknown"));
    t.put("links.txt", block(0, 0));
    assert!(t
        .refused()
        .contains("the node of memory at 0x8000000 is unknown"));
}

// Captures shaped to cost much time or memory. Each once took minutes or more.
// Now each is refused, or handled in time linear in what was
// read. `tools/bench` times them.
const NODE: &str = "files/sys/devices/system/node";

/// One range named half a million times. It used to be expanded each time.
#[test]
fn hostile_repeated_ranges() {
    let t = laptop("hostile-ranges");
    t.put(&format!("{NODE}/node0/cpulist"), "0-69999,".repeat(500_000));
    assert!(t.refused().contains("processors of node 0 are unknown"));
}

/// Many nodes with the same large list.
#[test]
fn hostile_nodes() {
    let t = laptop("hostile-nodes");
    for n in 0..4 {
        t.put(&format!("{NODE}/node{n}/cpulist"), "0-69999\n");
    }
    let refused = t.refused();
    assert!(
        refused.contains("E_LIMIT nodes name more than 70000"),
        "{refused}"
    );
    assert!(refused.lines().count() < 1_100);
}

/// A cache shared by a huge list. Only its first processor matters.
#[test]
fn hostile_cache() {
    let t = laptop("hostile-cache");
    let cache = format!("{CPU}/cpu0/cache/index0");
    t.put(&format!("{cache}/level"), "1\n")
        .put(&format!("{cache}/type"), "Data\n")
        .put(&format!("{cache}/size"), "48K\n")
        .put(
            &format!("{cache}/shared_cpu_list"),
            "0-69999,".repeat(500_000),
        );
    assert!(t.facts().contains("name=first-0 "));
}

/// The same memory listed again and again.
#[test]
fn hostile_memory() {
    let t = laptop("hostile-memory");
    let map = fs::read_to_string(t.path().join("files/proc/iomem")).unwrap();
    let again = "00100000-7affffff : System RAM\n".repeat(100_000);
    t.put(
        "files/proc/iomem",
        map.replace("00100000-7affffff : System RAM\n", &again),
    );
    let refused = t.refused();
    assert!(
        refused.contains("listed out of order or twice"),
        "{refused}"
    );
    assert!(refused.lines().count() < 1_100);
}

/// Memory blocks of one byte. Only blocks that are listed are visited.
#[test]
fn hostile_blocks() {
    let t = laptop("hostile-blocks");
    t.put(&format!("{NODE}/node1/cpulist"), "\n")
        .put("files/sys/devices/system/memory/block_size_bytes", "1\n");
    assert!(t
        .refused()
        .contains("the node of memory at 0x1000 is unknown"));
}

/// A range whose size does not fit in 64 bits, and its neighbours,
/// in every file that is read as a Linux list. Each is refused at once, in the
/// debug and the release profile alike; none panics or expands. Before the
/// correction the first list panicked in a debug build and exhausted memory in
/// a release build.
#[test]
fn hostile_full_ranges() {
    const MAX: u64 = u64::MAX;
    let lists = [
        format!("0-{MAX}"),
        format!("0-{}", MAX - 1),
        format!("1-{MAX}"),
        format!("0-3,0-{MAX}"),
        format!("{}-{MAX}", MAX - 70_000),
        // Does not parse as a number.
        format!("0-{MAX}0"),
    ];
    for list in &lists {
        let t = laptop("hostile-full-node");
        t.put(&format!("{NODE}/node0/cpulist"), format!("{list}\n"));
        let refused = t.refused();
        assert!(
            refused.contains("processors of node 0 are unknown"),
            "{list}: {refused}"
        );
        let t = laptop("hostile-full-offline");
        t.put(&format!("{CPU}/offline"), format!("{list}\n"));
        let refused = t.refused();
        assert!(
            refused.contains("unknown whether processors are offline"),
            "{list}: {refused}"
        );
        let t = laptop("hostile-full-present");
        t.put(&format!("{CPU}/offline"), "2\n")
            .put(&format!("{CPU}/present"), format!("{list}\n"));
        let refused = t.refused();
        assert!(
            refused.contains("unknown which processors exist"),
            "{list}: {refused}"
        );
        // The kind lists are optional: one that cannot be read counts as
        // absent, so no processor is called performance or efficiency by it.
        let t = laptop("hostile-full-kind");
        t.put("files/sys/devices/cpu_core/cpus", format!("{list}\n"));
        let facts = t.facts();
        assert!(!facts.contains("kind=performance"), "{list}: {facts}");
    }
    // One entry at the top of the range is an ordinary entry: it is read, and
    // refused only because no such processor exists.
    let t = laptop("hostile-full-top");
    t.put(&format!("{NODE}/node0/cpulist"), format!("0-3,{MAX}\n"));
    let refused = t.refused();
    assert_eq!(
        refused,
        format!("E_CAPTURE_INCOMPLETE the core of processor {MAX} is unknown")
    );
}

/// The size of one range is exactly the entry limit, then one above it.
#[test]
fn ranges_at_the_entry_limit() {
    // At the limit the list is read: what is refused is the processors it
    // names that do not exist, not the list.
    let t = laptop("ranges-limit");
    t.put(&format!("{NODE}/node0/cpulist"), "0-69999\n");
    let refused = t.refused();
    assert!(!refused.contains("processors of node 0 are unknown"));
    assert!(refused.contains("the core of processor 4 is unknown"));
    let t = laptop("ranges-limit-over");
    t.put(&format!("{NODE}/node0/cpulist"), "0-70000\n");
    assert!(t.refused().contains("processors of node 0 are unknown"));
}

/// A memory map row whose end is before its start, with more than one node,
/// used to reach a reversed block range and panic.
#[test]
fn hostile_reversed_memory() {
    for row in ["20000000-1fffffff", "1fffffff-00100000"] {
        let t = laptop("hostile-reversed");
        t.put("files/sys/devices/system/node/node0/cpulist", "0-1\n")
            .put("files/sys/devices/system/node/node1/cpulist", "2-3\n")
            .put(
                "files/sys/devices/system/memory/block_size_bytes",
                "8000000\n",
            )
            .put(
                "files/proc/iomem",
                format!("00100000-0fffffff : System RAM\n{row} : System RAM\n"),
            )
            .put(
                "links.txt",
                "/sys/devices/system/node/node0/memory0 ../../memory/memory0\n/sys/devices/system/node/node0/memory1 ../../memory/memory1\n",
            );
        let refused = t.refused();
        assert!(
            refused.contains(&format!("E_PARSE memory map row \"{row}\"")),
            "{row}: {refused}"
        );
    }
}

/// A cache size whose bytes do not fit in 64 bits is malformed. It used to be
/// shifted silently and reported as a size it is not.
#[test]
fn hostile_cache_size() {
    let t = laptop("hostile-cache-size");
    let cache = format!("{CPU}/cpu0/cache/index0");
    t.put(&format!("{cache}/level"), "1\n")
        .put(&format!("{cache}/type"), "Data\n")
        .put(&format!("{cache}/size"), "18014398509481984K\n")
        .put(&format!("{cache}/shared_cpu_list"), "0\n");
    let refused = t.refused();
    assert!(
        refused.contains("E_PARSE cache index0 of processor 0"),
        "{refused}"
    );
    t.put(&format!("{cache}/size"), "18014398509481983K\n");
    assert!(t
        .facts()
        .contains("bytes=18446744073709550592 name=first-0 "));
}

/// More device scopes than any real table has.
#[test]
fn hostile_scopes() {
    let t = laptop("hostile-scopes");
    let many = vec![scope(1, 0, &[(2, 0)]); 4_097];
    t.put(
        "files/sys/firmware/acpi/tables/DMAR",
        dmar(1, &[unit(0, 0, &many)]),
    );
    assert!(t.refused().contains("the DMAR table is malformed"));
}

// --- Regression fixtures for remapping and grouping on a small laptop. They
// are synthetic: written for these tests, and copied from no capture.

fn row<'a>(facts: &'a str, start: &str) -> &'a str {
    facts
        .lines()
        .find(|l| l.starts_with(start))
        .unwrap_or_else(|| panic!("{start}\n{facts}"))
}

/// A complete list with one device that has no IOMMU group stays complete,
/// and that device stays unknown on its own row.
#[test]
fn one_ungrouped_device_leaves_the_list_complete() {
    let t = laptop("t1-complete");
    let facts = t.facts();
    assert!(facts.contains("pci list=complete\n"), "{facts}");
    assert!(
        facts.contains("x-problem class=device-isolation text=a-PCI-function-has-no-IOMMU-group\n")
    );
    assert!(row(&facts, "device at=0000:00:02.0").contains("dma-group=unknown"));
    let inventory = import(&facts, "board-A").unwrap();
    assert!(inventory.contains("\npci complete\n"));
    let dma = |l: &&str| l.starts_with("domain dma ") && l.contains("device:0000:00:02.0");
    assert_eq!(inventory.lines().filter(dma).count(), 0, "{inventory}");
}

/// Problems of enumeration keep the list open, alone or together with one
/// of isolation, and so does a problem that nobody classified.
#[test]
fn other_problems_keep_the_list_open() {
    let open = |t: &Tree| t.facts().contains("pci list=unknown\n");
    let isolation = "a PCI function has no IOMMU group\n";
    for (problems, class) in [
        ("a PCI function does not answer\n", "enumeration"),
        ("PCI configuration is cut short\n", "enumeration"),
        ("capture did not finish\n", "enumeration"),
        (
            "no IOMMU groups, which is expected only in the first boot\n",
            "isolation-wide",
        ),
        ("SMT state is unknown\n", "processors"),
        ("no memory map\n", "memory"),
        ("no DMAR table\n", "firmware-table"),
        (
            "a problem that no version of this tool knows\n",
            "unclassified",
        ),
    ] {
        let t = laptop("t1-open");
        t.put("problems.txt", format!("{isolation}{problems}"));
        assert!(open(&t), "{problems}");
        assert!(
            t.facts().contains(&format!("x-problem class={class} ")),
            "{class}"
        );
        assert!(
            t.facts().contains("x-problem class=device-isolation "),
            "{problems}"
        );
    }
    assert_eq!(
        openpar_capture::linux::problem_class(" no MCFG table "),
        "firmware-table"
    );
    assert_eq!(
        openpar_capture::linux::problem_class("no MCFG tables"),
        "unclassified"
    );
}

/// When the list of problems and the links disagree about groups, neither
/// is believed.
#[test]
fn contradictory_problem_lists_keep_the_list_open() {
    let t = laptop("t1-contradict");
    // Says that a function has no group, but every function has one.
    for name in ["0000:00:02.0", "0000:00:1c.0"] {
        let links = fs::read_to_string(t.path().join("links.txt")).unwrap();
        t.put(
            "links.txt",
            format!("{links}/sys/bus/pci/devices/{name}/iommu_group ../../../../kernel/iommu_groups/3\n"),
        );
    }
    let facts = t.facts();
    assert!(facts.contains("pci list=unknown\n"));
    assert!(facts.contains("x-problem class=contradictory "));
    // Says nothing, while a function has no group.
    let t = laptop("t1-silent");
    t.put("problems.txt", "");
    let facts = t.facts();
    assert!(facts.contains("pci list=unknown\n"));
    assert!(facts.contains("x-problem class=contradictory text=a-function-has-no-IOMMU-group,-problems.txt-does-not-say-so"));
}

/// Provenance has to agree with the capture. Otherwise it is refused.
#[test]
fn provenance_has_to_agree_with_the_capture() {
    let t = laptop("t4");
    let facts = t.facts();
    assert!(facts.contains("x-provenance schema=2 discovery-version=2 discovery-script=sha256=00ff revision=0123abcd revision-basis=stated kernel=unknown exit-status=3 completeness=problems\n"), "{facts}");
    // Nothing that changes between captures of one boot reaches the facts.
    assert!(!facts.contains("2026-01-01") && !facts.contains("boot"));
    // The same, as settings that an inventory of format 3 keeps.
    for row in [
        "discovery setting=tool-version value=2",
        "discovery setting=script value=sha256-00ff",
        "discovery setting=revision value=0123abcd",
        "discovery setting=revision-basis value=stated",
        "discovery setting=kernel value=unknown",
        "discovery setting=exit-status value=3",
        "discovery setting=completeness value=problems",
        "problem class=device-isolation",
    ] {
        assert!(facts.contains(&format!("{row}\n")), "{row}\n{facts}");
    }
    let good = fs::read_to_string(t.path().join("provenance.txt")).unwrap();
    for (from, to, why) in [
        (
            "exit-status 3",
            "exit-status 0",
            "does not match problems.txt",
        ),
        (
            "completeness problems",
            "completeness complete",
            "does not match problems.txt",
        ),
        ("schema 2", "schema 1", "schema"),
        (
            "kernel-release unknown",
            "kernel-release 6.1.0",
            "does not hold",
        ),
        ("boot-id unavailable", "boot-id recorded", "boot identifier"),
        (
            "finished 2026-01-01T00:00:02Z",
            "finished 2025-01-01T00:00:02Z",
            "finished before",
        ),
        ("started 2026-01-01T00:00:00Z", "started yesterday", "form"),
        (
            "openpar-revision 0123abcd stated",
            "openpar-revision 0123abcd unknown",
            "basis",
        ),
        ("exit-status 3", "exit-status 3\nexit-status 3", "twice"),
    ] {
        t.put("provenance.txt", good.replace(from, to));
        let refused = t.refused();
        assert!(
            refused.starts_with("E_CAPTURE_CONTRADICTORY") && refused.contains(why),
            "{to}: {refused}"
        );
    }
    t.put(
        "provenance.txt",
        good.replace("discovery-script sha256=00ff\n", ""),
    );
    assert!(t
        .refused()
        .contains("E_CAPTURE_INCOMPLETE provenance lacks \"discovery-script\""));
    t.put(
        "provenance.txt",
        good.replace(
            "openpar-capture-provenance 1",
            "openpar-capture-provenance 9",
        ),
    );
    assert!(t.refused().starts_with("E_SCHEMA_VERSION"));
    fs::remove_file(t.path().join("provenance.txt")).unwrap();
    assert!(t
        .refused()
        .contains("\"provenance.txt\" is not in the manifest"));
    // The kernel release, when captured, has to be the one named.
    let t = laptop("t4-release");
    t.put("files/proc/sys/kernel/osrelease", "6.17.0-test\n");
    assert!(t.facts().contains(" kernel=6.17.0-test "));
}

/// A capture of format 1 is read only when asked for, and says so.
#[test]
fn legacy_captures_need_to_be_asked_for() {
    use openpar_capture::linux::{extract_with, Options};
    let t = laptop("t4-legacy");
    t.put("format.txt", "openpar-linux-capture 1\n");
    let _ = fs::remove_file(t.path().join("provenance.txt"));
    t.seal();
    let refused = extract(t.path()).unwrap_err();
    assert!(refused[0].starts_with("E_CAPTURE_LEGACY"), "{refused:?}");
    let facts = extract_with(t.path(), Options { legacy: true }).unwrap();
    assert!(facts.contains("x-provenance schema=1 legacy=yes recorded=nothing\n"));
    assert!(facts.contains("pci list=complete\n"));
    // A legacy capture is never upgraded by a provenance file added later.
    t.put("provenance.txt", "openpar-capture-provenance 1\n");
    t.seal();
    let facts = extract_with(t.path(), Options { legacy: true }).unwrap();
    assert!(facts.contains("legacy=yes"));
}

/// Two captures of one boot are recognized without showing the boot.
#[test]
fn provenance_compares_boots_without_showing_them() {
    use openpar_capture::linux::provenance_report;
    let a = laptop("t4-boot-a");
    let b = laptop("t4-boot-b");
    a.put(
        "protected/boot-id",
        "11111111-2222-3333-4444-555555555555\n",
    );
    b.put(
        "protected/boot-id",
        "11111111-2222-3333-4444-555555555555\n",
    );
    a.seal();
    b.seal();
    let report = provenance_report(a.path(), Some(b.path())).unwrap();
    assert!(report.contains("same-boot yes\n") && report.contains("boot-id recorded (withheld)"));
    assert!(!report.contains("1111"), "{report}");
    b.put(
        "protected/boot-id",
        "99999999-2222-3333-4444-555555555555\n",
    );
    b.seal();
    assert!(provenance_report(a.path(), Some(b.path()))
        .unwrap()
        .contains("same-boot no\n"));
    let _ = fs::remove_file(b.path().join("protected/boot-id"));
    b.seal();
    assert!(provenance_report(a.path(), Some(b.path()))
        .unwrap()
        .contains("same-boot unknown\n"));
    // A protected file that is not in the manifest is damage.
    b.seal();
    b.put("protected/other", "x");
    assert!(provenance_report(b.path(), None).unwrap_err()[0].contains("E_CAPTURE_DAMAGED"));
}

/// Firmware describes two units, Linux shows one, and the kernel says that
/// it ignores the one of graphics. Remapping is switched on.
#[test]
fn a_unit_that_linux_does_not_show() {
    let t = laptop("t2-partial");
    let graphics = scope(1, 0, &[(2, 0)]);
    t.put(
        "files/sys/firmware/acpi/tables/DMAR",
        dmar(
            1,
            &[unit_at(0, 0, 0xfed9_1000, &[graphics]), unit(1, 0, &[])],
        ),
    );
    t.put(
        "files/proc/interrupts",
        " 9: 0 IR-IO-APIC 9-fasteoi acpi\n 30: 5 IR-PCI-MSI-0000:00:02.0 0-edge gfx\n",
    );
    t.put(
        "kernel-iommu.txt",
        "pci 0000:00:02.0: DMAR: Disabling IOMMU for graphics on this chipset\n",
    );
    let facts = t.facts();
    for want in [
        "feature name=interrupt-remapping state=unknown",
        "feature name=interrupt-remapping-advertised state=yes",
        "feature name=interrupt-remapping-detected state=unknown",
        "feature name=interrupt-remapping-active state=yes",
        "feature name=interrupt-remapping-coverage state=unknown",
        "feature name=interrupt-remapping-sources-agree state=yes",
        "feature name=remapping-units-visible state=no",
        "feature name=remapping-unit-ignored-for-graphics state=yes",
    ] {
        assert!(facts.lines().any(|l| l == want), "{want}\n{facts}");
    }
    // Activation by Linux never makes the requirement known.
    assert!(row(&facts, "device at=0000:00:02.0").contains("remap=unknown"));
    // A unit that Linux hides: its registers were not read, so hardware
    // capabilities are not observed in full. Interrupts were read.
    assert!(
        facts.contains("completeness aspect=hardware-capabilities state=incomplete\n"),
        "{facts}"
    );
    assert!(facts.contains("completeness aspect=operational-state state=observed\n"));
    // Without a kernel log, nobody knows why.
    fs::remove_file(t.path().join("kernel-iommu.txt")).unwrap();
    assert!(t
        .facts()
        .contains("feature name=remapping-unit-ignored-for-graphics state=unknown"));
}

/// Firmware says no, Linux shows remapping at work: the sources disagree,
/// and the requirement is unknown, not yes.
#[test]
fn contradictory_remapping_sources() {
    let t = laptop("t2-contradict");
    t.put(
        "files/sys/firmware/acpi/tables/DMAR",
        dmar(0, &[unit(1, 0, &[])]),
    );
    t.put("files/proc/interrupts", " 9: 0 IR-IO-APIC 9-fasteoi acpi\n");
    let facts = t.facts();
    for want in [
        "feature name=interrupt-remapping state=unknown",
        "feature name=interrupt-remapping-advertised state=no",
        "feature name=interrupt-remapping-detected state=yes",
        "feature name=interrupt-remapping-sources-agree state=no",
    ] {
        assert!(facts.lines().any(|l| l == want), "{want}\n{facts}");
    }
    // Without activation the firmware's word stands.
    t.put("files/proc/interrupts", " 9: 0 IO-APIC 9-fasteoi acpi\n");
    t.put("files/sys/class/iommu/dmar0/intel-iommu/ecap", "f050d2\n");
    let facts = t.facts();
    assert!(
        facts.contains("feature name=interrupt-remapping state=no\n"),
        "{facts}"
    );
    assert!(facts.contains("feature name=interrupt-remapping-active state=no\n"));
    assert!(facts.contains("feature name=interrupt-remapping-sources-agree state=yes\n"));
}
