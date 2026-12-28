// SPDX-License-Identifier: Apache-2.0
//! The boot stage's safe logic, run on the host with a simulated firmware.
mod common;
use common::*;
use openpar_boot_stage::*;
use openpar_core::Extent;
use openpar_native_model::bootstrap::{self, MonitorKind};
use openpar_native_model::bundle::*;
use openpar_native_model::handover;
use std::collections::BTreeMap;

/// A MADT with these enabled local APIC identifiers.
fn madt(ids: &[u32]) -> Vec<u8> {
    madt_with(ids, &[])
}

/// A MADT with enabled and disabled local APIC identifiers.
fn madt_with(ids: &[u32], disabled: &[u32]) -> Vec<u8> {
    let mut entries = vec![];
    for &id in ids {
        entries.extend_from_slice(&[0, 8, id as u8, id as u8, 1, 0, 0, 0]);
    }
    for &id in disabled {
        entries.extend_from_slice(&[0, 8, id as u8, id as u8, 0, 0, 0, 0]);
    }
    let length = 44 + entries.len();
    let mut t = vec![0u8; 44];
    t[..4].copy_from_slice(b"APIC");
    t[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    t[8] = 4;
    t.extend_from_slice(&entries);
    let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

struct Sim {
    files: BTreeMap<String, Vec<u8>>,
    vendor: String,
    hv: Option<[u8; 12]>,
    madt: Option<Vec<u8>>,
    memory: Option<Vec<Region>>,
    said: Vec<String>,
}

impl Platform for Sim {
    fn say(&mut self, line: &str) {
        self.said.push(line.into());
    }
    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        self.files.get(name).cloned()
    }
    fn firmware_vendor(&self) -> String {
        self.vendor.clone()
    }
    fn hypervisor(&self) -> Option<[u8; 12]> {
        self.hv
    }
    fn madt(&mut self) -> Option<Vec<u8>> {
        self.madt.clone()
    }
    fn memory(&mut self) -> Option<Vec<Region>> {
        self.memory.clone()
    }
}

fn sim(n: u32, i: Inputs) -> Sim {
    let mut files = BTreeMap::new();
    files.insert(MANIFEST.into(), i.manifest);
    files.insert(INVENTORY.into(), i.inventory);
    files.insert(PLAN.into(), i.plan);
    files.insert(MONITOR.into(), i.monitor);
    Sim {
        files,
        vendor: "EDK II".into(),
        hv: Some(*b"TCGTCGTCGTCG"),
        madt: Some(madt(&(0..n).collect::<Vec<_>>())),
        memory: Some(vec![
            Region {
                kind: 7,
                start: 0,
                pages: 0x9f,
            },
            Region {
                kind: 10,
                start: 0x80_0000,
                pages: 0x100,
            },
            Region {
                kind: 7,
                start: 16 * MIB,
                pages: (1024 - 16) * 256,
            },
        ]),
        said: vec![],
    }
}

#[test]
fn good_inputs_are_ready_for_the_exit_and_never_enter() {
    let mut s = sim(3, good(3));
    let ready = prepare(&mut s).unwrap();
    assert_eq!(ready.entry, bootstrap::Entry::NeverEnter);
    assert_eq!(s.said.last().unwrap(), "verdict ready-for-exit");
    // The host decodes the printed block and finds the same bytes.
    let hex: String = s
        .said
        .iter()
        .filter_map(|l| l.strip_prefix("handover-hex "))
        .collect();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes, ready.block);
    let g = good(3);
    let first = |d: openpar_native_model::bootstrap::Digest| {
        u64::from_be_bytes(d.0[..8].try_into().unwrap())
    };
    let id = openpar_native_model::authorization::PlanId(first(bootstrap::Digest::of(&g.plan)));
    let boot =
        openpar_native_model::authorization::BootId(first(bootstrap::Digest::of(&g.manifest)));
    let block = handover::decode(&bytes, id, boot).unwrap();
    assert_eq!(block.holders.len(), 3, "the monitor and two partitions");
}

fn refusal(change: impl FnOnce(&mut Sim)) -> String {
    let mut s = sim(3, good(3));
    change(&mut s);
    let r = prepare(&mut s).unwrap_err();
    r.text()
}

#[test]
fn each_injection_is_refused_before_anything_changes() {
    let g = good(3);
    assert_eq!(
        refusal(|s| {
            s.files.remove(MANIFEST);
        }),
        "missing MANIFEST.TXT"
    );
    assert!(refusal(|s| {
        s.files
            .insert(MANIFEST.into(), b"openpar-admission 2\n".to_vec());
    })
    .starts_with("manifest AdmissionRecord"));
    let swap = |from: &str, to: &str| {
        let text = String::from_utf8(g.manifest.clone())
            .unwrap()
            .replacen(from, to, 1);
        move |s: &mut Sim| {
            s.files.insert(MANIFEST.into(), text.into_bytes());
        }
    };
    assert_eq!(
        refusal(swap("purpose emulation-only", "purpose physical")),
        "manifest Purpose"
    );
    assert_eq!(
        refusal(swap("admission none", "admission hardware")),
        "manifest Admission"
    );
    assert_eq!(
        refusal(swap("environment qemu-ovmf", "environment physical")),
        "manifest Environment"
    );
    assert_eq!(
        refusal(swap(" inert", " executable")),
        "manifest MonitorNotAllowed"
    );
    // Not under the emulator, or not OVMF.
    assert_eq!(refusal(|s| s.hv = None), "environment not-qemu-ovmf");
    assert_eq!(
        refusal(|s| s.hv = Some(*b"Microsoft Hv")),
        "environment not-qemu-ovmf"
    );
    assert_eq!(
        refusal(|s| s.vendor = "Other".into()),
        "environment not-qemu-ovmf"
    );
    // Digests.
    assert_eq!(
        refusal(|s| {
            s.files.get_mut(PLAN).unwrap().push(0);
        }),
        "digest PLAN.BIN"
    );
    assert_eq!(
        refusal(|s| {
            s.files.get_mut(INVENTORY).unwrap()[9] ^= 1;
        }),
        "digest INVENT.BIN"
    );
    assert_eq!(
        refusal(|s| {
            s.files.get_mut(MONITOR).unwrap()[100] = 0x90;
        }),
        "entry DigestMismatch"
    );
    // Discovery: one processor too many, memory beyond RAM.
    assert!(refusal(|s| s.madt = Some(madt(&[0, 1, 2, 3]))).starts_with("discovery Processors"));
    assert_eq!(refusal(|s| s.madt = None), "discovery NoMadt");
    assert!(refusal(|s| s.memory = Some(vec![Region {
        kind: 7,
        start: 16 * MIB,
        pages: 256 * 64
    }]))
    .starts_with("discovery Memory"));
    // A firmware map with overlapping entries is refused (injection 12).
    assert_eq!(
        refusal(|s| s.memory.as_mut().unwrap().push(Region {
            kind: 4,
            start: 20 * MIB,
            pages: 16
        })),
        "discovery MapOverlaps"
    );
}

#[test]
fn a_plan_that_core_refuses_is_refused() {
    let mut p = plan(3);
    p.claims[2].memory = p.claims[1].memory.clone();
    let inventory = encode_inventory(&inventory(3, Extent::new(32 * MIB, 512 * MIB)));
    let plan = encode_plan(&p);
    let monitor = bootstrap::inert_monitor();
    let manifest = manifest_for(&inventory, &plan, &monitor, MonitorKind::Inert);
    let mut s = sim(
        3,
        Inputs {
            manifest,
            inventory,
            plan,
            monitor,
        },
    );
    let text = prepare(&mut s).unwrap_err().text();
    assert!(text.starts_with("ownership findings="), "{text}");
}

#[test]
fn a_non_inert_monitor_is_never_accepted() {
    let g = good(3);
    let mut image = bootstrap::inert_monitor();
    image[4095] = 1;
    let manifest = manifest_for(&g.inventory, &g.plan, &image, MonitorKind::Inert);
    let mut s = sim(
        3,
        Inputs {
            manifest,
            inventory: g.inventory,
            plan: g.plan,
            monitor: image,
        },
    );
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Entry(bootstrap::EntryError::KindMismatch)
    );
}

#[test]
fn memory_map_helpers_are_exact() {
    let mut raw = vec![0u8; 96];
    raw[0] = 7;
    raw[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
    raw[24..32].copy_from_slice(&16u64.to_le_bytes());
    raw[48] = 11;
    raw[56..64].copy_from_slice(&0xfe00_0000u64.to_le_bytes());
    raw[72..80].copy_from_slice(&1u64.to_le_bytes());
    let r = regions(&raw, 48).unwrap();
    assert_eq!(
        r,
        vec![
            Region {
                kind: 7,
                start: 0x10_0000,
                pages: 16
            },
            Region {
                kind: 11,
                start: 0xfe00_0000,
                pages: 1
            }
        ]
    );
    assert_eq!(regions(&raw, 39), None);
    assert_eq!(regions(&raw[..95], 48), None);
    assert!(readable(&r, 0x10_0000, 16 * 4096));
    assert!(!readable(&r, 0x10_0000, 16 * 4096 + 1));
    assert!(!readable(&r, 0xfe00_0000, 4), "device memory is never read");
    assert!(!readable(&r, 0, 1) && !readable(&r, u64::MAX, 2));
    assert_eq!(ascii(&[0x45, 0x44, 0x4b, 0x20, 0x2603, 0, 0x41]), "EDK ?");
}

#[test]
fn only_enabled_processors_and_ram_count() {
    // A disabled processor in the MADT is not one of the machine's (fault 564).
    let mut s = sim(3, good(3));
    s.madt = Some(madt_with(&[0, 1, 2], &[3]));
    assert!(prepare(&mut s).is_ok());
    // Memory that firmware keeps for ACPI is not RAM a plan may claim (fault 561).
    let mut s = sim(3, good(3));
    s.memory = Some(vec![
        Region {
            kind: 7,
            start: 16 * MIB,
            pages: 256 * 100,
        },
        Region {
            kind: 10,
            start: 116 * MIB,
            pages: 256 * 400,
        },
    ]);
    assert!(prepare(&mut s)
        .unwrap_err()
        .text()
        .starts_with("discovery Memory"));
}

#[test]
fn the_exit_is_tried_twice_at_most_and_always_ends_in_a_halt() {
    assert_eq!(after_exit(1, true), Next::Halt(Terminal::Exited));
    assert_eq!(after_exit(1, false), Next::Retry);
    assert_eq!(after_exit(2, true), Next::Halt(Terminal::Exited));
    assert_eq!(after_exit(2, false), Next::Halt(Terminal::ExitFailed));
    for a in 2..=u8::MAX {
        assert_ne!(after_exit(a, false), Next::Retry, "never a third attempt");
    }
    assert_eq!(ATTEMPTS, 2);
}
