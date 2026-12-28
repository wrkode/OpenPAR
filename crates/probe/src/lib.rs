// SPDX-License-Identifier: Apache-2.0
//! Checks that the UEFI probe runs, kept apart from the firmware calls so that
//! they also run as ordinary tests on the development host.
//!
//! The probe inspects and reports. It starts no guest, touches no device and
//! uses no virtualization instruction.
#![no_std]
#![forbid(unsafe_code)]

pub mod discover;

use core::fmt::{Result, Write};
use openpar_core::{
    Budget, Claim, Core, CoreId, CoreKind, Cpu, CpuId, Extent, Finding, Holder, Inventory, Memory,
    MonitorCpu, NodeId, Plan, RawInventory, Reserved, ReservedKind, Smt, SocketId, Wants,
};

/// One entry of a UEFI memory map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub kind: u32,
    pub start: u64,
    pub pages: u64,
}

const PAGE: u64 = 4096;
const CONVENTIONAL: u32 = 7;
/// Map entries the probe can hold. A longer map is refused, not cut short.
pub const MAX_ENTRIES: usize = 256;

fn name(kind: u32) -> &'static str {
    match kind {
        0 => "reserved",
        1 => "loader-code",
        2 => "loader-data",
        3 => "boot-code",
        4 => "boot-data",
        5 => "runtime-code",
        6 => "runtime-data",
        7 => "conventional",
        8 => "unusable",
        9 => "acpi-reclaim",
        10 => "acpi-nvs",
        11 => "mmio",
        12 => "mmio-port",
        13 => "pal-code",
        14 => "persistent",
        15 => "unaccepted",
        _ => "other",
    }
}

/// Memory that the firmware describes as RAM. Types 8 and above 10 are not.
fn is_ram(kind: u32) -> bool {
    matches!(kind, 1..=7 | 9 | 10)
}

/// Firmware memory types do not say why a range is in use, only that it is.
fn reason(kind: u32) -> ReservedKind {
    match kind {
        11 | 12 => ReservedKind::Device,
        1..=4 => ReservedKind::Other,
        _ => ReservedKind::Firmware,
    }
}

/// The plan of `fixtures/two.plan`, with changes for the negative cases.
fn synthetic(core_of_second: u32, start_of_second: u64) -> (bool, Option<Finding>) {
    let cpu = |n| Cpu {
        id: CpuId(n),
        core: CoreId(n),
        socket: SocketId(0),
        node: NodeId(0),
        kind: CoreKind::Uniform,
    };
    let mut nodes = [NodeId(0)];
    let mut cpus = [cpu(0), cpu(1), cpu(2), cpu(3)];
    let mut memory = [Memory {
        extent: Extent::new(0, 0x8000_0000),
        node: NodeId(0),
    }];
    let mut reserved = [Reserved {
        extent: Extent::new(0, 0x20_0000),
        kind: ReservedKind::Firmware,
    }];
    let mut core_table = [Core::default(); 4];
    let raw = RawInventory {
        platform: "synthetic",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        reserved: &mut reserved,
        core_table: &mut core_table,
        ..RawInventory::default()
    };
    let Some(inventory) = raw.normalize(&mut |_| ()) else {
        return (false, None);
    };
    let (mut c0, mut c1, mut c2) = ([CoreId(0)], [CoreId(1)], [CoreId(core_of_second)]);
    let mut m0 = [Extent::new(0x20_0000, 0x400_0000)];
    let mut m1 = [Extent::new(0x400_0000, 0x4000_0000)];
    let mut m2 = [Extent::new(start_of_second, 0x8000_0000)];
    let any = Wants::default();
    let mut claims = [
        Claim::new(Holder::Partition(2), &mut c2, &mut m2, &mut [], any),
        Claim::new(Holder::Monitor, &mut c0, &mut m0, &mut [], any),
        Claim::new(Holder::Partition(1), &mut c1, &mut m1, &mut [], any),
    ];
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let mut first = None;
    // The fixed inventory lists no device, so validation needs no scratch.
    let valid = plan.validate(&inventory, &mut [], &mut |f| {
        first.get_or_insert(f);
    });
    (valid.is_some(), first)
}

/// Runs the fixed cases. Returns whether each gave the expected answer.
pub fn check_synthetic(out: &mut impl Write) -> core::result::Result<bool, core::fmt::Error> {
    let cases: [(&str, u32, u64, Option<&str>); 4] = [
        ("valid", 2, 0x4000_0000, None),
        ("shared-core", 1, 0x4000_0000, Some("E_CORE_CONFLICT")),
        ("shared-memory", 2, 0x3fff_f000, Some("E_MEMORY_CONFLICT")),
        ("unknown-core", 9, 0x4000_0000, Some("E_CORE_UNKNOWN")),
    ];
    let mut ok = true;
    for (case, core, start, want) in cases {
        let (accepted, finding) = synthetic(core, start);
        let good = accepted == want.is_none() && finding.map(|f| f.code()) == want;
        ok &= good;
        write!(out, "plan {case}: ")?;
        match finding {
            Some(f) => write!(out, "rejected {f}")?,
            None => write!(out, "accepted")?,
        }
        writeln!(out, "{}", if good { "" } else { " UNEXPECTED" })?;
    }
    Ok(ok)
}

/// Turns a memory map into an inventory and checks claims against it. The one
/// processor is made up: the probe does not read processor topology.
pub fn check_map(
    out: &mut impl Write,
    map: impl Iterator<Item = Descriptor>,
) -> core::result::Result<bool, core::fmt::Error> {
    let none = Extent::default();
    let mut memory = [Memory::default(); MAX_ENTRIES];
    let mut reserved = [Reserved {
        extent: none,
        kind: ReservedKind::Other,
    }; MAX_ENTRIES];
    let (mut ram, mut held) = (0, 0);
    let mut seen = [(0u32, 0u64); 17];
    for d in map {
        let end = d
            .pages
            .checked_mul(PAGE)
            .and_then(|bytes| d.start.checked_add(bytes));
        let Some(end) = end else {
            writeln!(out, "memory map: range overflows at {:#x}", d.start)?;
            return Ok(false);
        };
        if ram == MAX_ENTRIES || held == MAX_ENTRIES {
            writeln!(out, "memory map: more than {MAX_ENTRIES} entries")?;
            return Ok(false);
        }
        let extent = Extent::new(d.start, end);
        let slot = &mut seen[d.kind.min(16) as usize];
        *slot = (slot.0 + 1, slot.1 + d.pages);
        if is_ram(d.kind) {
            memory[ram].extent = extent;
            ram += 1;
        }
        if d.kind != CONVENTIONAL {
            reserved[held] = Reserved {
                extent,
                kind: reason(d.kind),
            };
            held += 1;
        }
    }
    for (kind, (entries, pages)) in (0..).zip(seen).filter(|(_, s)| s.0 > 0) {
        writeln!(
            out,
            "memory {}: entries={entries} pages={pages}",
            name(kind)
        )?;
    }
    let mut nodes = [NodeId(0)];
    let mut cpus = [Cpu::default()];
    let mut core_table = [Core::default()];
    let raw = RawInventory {
        platform: "uefi-memory-map",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory[..ram],
        reserved: &mut reserved[..held],
        core_table: &mut core_table,
        ..RawInventory::default()
    };
    let mut trouble: Result = Ok(());
    let inventory = raw.normalize(&mut |f| {
        trouble = trouble.and_then(|()| writeln!(out, "inventory rejected {f}"));
    });
    trouble?;
    let Some(inventory) = inventory else {
        return Ok(false);
    };
    let (mut largest, mut pieces, mut free) = (none, 0u32, 0u64);
    inventory.available(&mut |m| {
        pieces += 1;
        free += m.extent.bytes();
        if m.extent.bytes() > largest.bytes() {
            largest = m.extent;
        }
    });
    writeln!(
        out,
        "inventory accepted: usable={} reserved={} free-pieces={pieces} free-pages={}",
        inventory.memory().len(),
        inventory.reserved().len(),
        free / PAGE
    )?;
    if largest.bytes() < 2 * PAGE {
        writeln!(out, "no room for a test claim")?;
        return Ok(false);
    }
    let taken = inventory.reserved().iter().map(|r| r.extent).find(|r| {
        inventory
            .memory()
            .iter()
            .any(|m| m.extent.overlap(*r) == Some(*r))
    });
    let fits = claim(&inventory, largest);
    writeln!(
        out,
        "claim in free memory: {}",
        if fits.is_none() {
            "accepted"
        } else {
            "UNEXPECTED"
        }
    )?;
    let Some(taken) = taken else {
        writeln!(out, "no firmware range inside RAM to test against")?;
        return Ok(false);
    };
    let refused = claim(&inventory, taken);
    let good = matches!(refused, Some(Finding::MemoryReserved { .. }));
    writeln!(
        out,
        "claim in firmware memory: {}",
        refused.map_or("UNEXPECTED", |f| f.code())
    )?;
    Ok(fits.is_none() && good)
}

fn claim(inventory: &Inventory, extent: Extent) -> Option<Finding> {
    let mut extents = [extent];
    let claims = [Claim::new(
        Holder::Partition(1),
        &mut [],
        &mut extents,
        &mut [],
        Wants::default(),
    )];
    let mut first = None;
    // The fixed inventories list no device, so the check needs no scratch.
    let scratch = &mut [];
    openpar_core::check_ownership(
        inventory,
        &claims,
        &mut Budget::default(),
        scratch,
        &mut |f| {
            first.get_or_insert(f);
        },
    );
    first
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn d(kind: u32, start: u64, pages: u64) -> Descriptor {
        Descriptor { kind, start, pages }
    }
    fn run(map: &[Descriptor]) -> (bool, String) {
        let mut out = String::new();
        let ok = check_map(&mut out, map.iter().copied()).unwrap();
        (ok, out)
    }

    #[test]
    fn synthetic_cases_give_the_expected_answers() {
        let mut out = String::new();
        assert!(check_synthetic(&mut out).unwrap(), "{out}");
        assert_eq!(out.lines().count(), 4);
        assert!(!out.contains("UNEXPECTED"));
    }
    #[test]
    fn firmware_map() {
        let map = [
            d(7, 0, 0xa0),
            d(11, 0xb000_0000, 0x10000),
            d(7, 0x10_0000, 0x1000),
            d(4, 0x110_0000, 0x10),
            d(6, 0x111_0000, 0x10),
            d(7, 0x112_0000, 0x100),
        ];
        let (ok, out) = run(&map);
        assert!(ok, "{out}");
        assert!(out.contains("free-pieces=3 free-pages=4512"), "{out}");
        assert!(out.contains("claim in firmware memory: E_MEMORY_RESERVED"));
        let mut turned = map;
        turned.reverse();
        assert_eq!(run(&turned).1, out);
    }
    #[test]
    fn broken_maps_are_refused() {
        let good = [d(7, 0, 64), d(6, 0x4_0000, 4)];
        assert!(run(&good).0);
        for bad in [
            d(7, 0x1000, 4),
            d(7, 0x8_0001, 4),
            d(7, 0x8_0000, 0),
            d(7, u64::MAX - 4095, 2),
            d(7, 0, u64::MAX),
        ] {
            assert!(!run(&[good[0], good[1], bad]).0, "{bad:?}");
        }
        assert!(!run(&[]).0);
        let many: Vec<_> = (0..300).map(|n| d(7, n * 0x2000, 1)).collect();
        assert!(!run(&many).0);
    }
}
