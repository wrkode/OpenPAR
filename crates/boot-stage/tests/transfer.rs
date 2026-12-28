// SPDX-License-Identifier: Apache-2.0
//! The boot stage's safe logic for the transfer to the monitor, run
//! on the host with a simulated firmware that allocates, writes and changes
//! its memory map as real firmware would.
mod common;
use common::*;
use openpar_boot_stage::*;
use openpar_native_model::authorization::BootId;
use openpar_native_model::bootstrap::{self, Digest, Manifest, MonitorKind};
use openpar_native_model::handover_v2 as v2;
use openpar_native_model::handover_v3 as v3;
use std::collections::BTreeMap;

const BASE: u64 = 32 * MIB;

/// A minimal static x86-64 ELF executable: one executable segment of `code`
/// at `base`, entry at `base`, and a bss segment after it.
fn elf(base: u64, code: &[u8], bss: u64) -> Vec<u8> {
    let mut f = vec![0u8; 64 + 2 * 56];
    f[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    let put = |f: &mut Vec<u8>, at: usize, v: u64, n: usize| {
        f[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
    };
    put(&mut f, 16, 2, 2);
    put(&mut f, 18, 62, 2);
    put(&mut f, 20, 1, 4);
    put(&mut f, 24, base, 8);
    put(&mut f, 32, 64, 8);
    put(&mut f, 54, 56, 2);
    put(&mut f, 56, 2, 2);
    let data = f.len() as u64;
    for (i, (flags, offset, addr, file, size)) in [
        (5u64, data, base, code.len() as u64, code.len() as u64),
        (6, data, base + 0x10000, 0, bss),
    ]
    .into_iter()
    .enumerate()
    {
        let h = 64 + i * 56;
        put(&mut f, h, 1, 4);
        put(&mut f, h + 4, flags, 4);
        put(&mut f, h + 8, offset, 8);
        put(&mut f, h + 16, addr, 8);
        put(&mut f, h + 24, addr, 8);
        put(&mut f, h + 32, file, 8);
        put(&mut f, h + 40, size, 8);
    }
    f.extend_from_slice(code);
    f
}

fn monitor_image() -> Vec<u8> {
    elf(BASE, &[0xfa, 0xf4, 0xeb, 0xfd], 0x2000)
}

/// A MADT with enabled APIC identifiers 0 to n - 1 and the local APIC at
/// 0xfee00000.
fn madt(n: u32) -> Vec<u8> {
    let mut entries = vec![];
    for id in 0..n {
        entries.extend_from_slice(&[0, 8, id as u8, id as u8, 1, 0, 0, 0]);
    }
    let mut t = vec![0u8; 44];
    t[..4].copy_from_slice(b"APIC");
    t[4..8].copy_from_slice(&((44 + entries.len()) as u32).to_le_bytes());
    t[8] = 4;
    t[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
    t.extend_from_slice(&entries);
    let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

struct Sim {
    files: BTreeMap<String, Vec<u8>>,
    map: Vec<Region>,
    seed: Option<u64>,
    apic: u32,
    deny_at: bool,
    deny_below: bool,
    deny_write: bool,
    deny_image: bool,
    owned: Vec<(u64, u64)>,
    written: BTreeMap<u64, Vec<u8>>,
    said: Vec<String>,
}

impl Sim {
    /// Turns free pages into loader data, as AllocatePages does.
    fn take(&mut self, start: u64, pages: u64) -> bool {
        let end = start + pages * 4096;
        let Some(i) = self
            .map
            .iter()
            .position(|r| r.kind == 7 && r.start <= start && end <= r.start + r.pages * 4096)
        else {
            return false;
        };
        let r = self.map.remove(i);
        let r_end = r.start + r.pages * 4096;
        for (kind, s, e) in [(7, r.start, start), (2, start, end), (7, end, r_end)] {
            if s < e {
                self.map.push(Region {
                    kind,
                    start: s,
                    pages: (e - s) / 4096,
                });
            }
        }
        self.owned.push((start, end));
        true
    }
}

impl Platform for Sim {
    fn say(&mut self, line: &str) {
        self.said.push(line.into());
    }
    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        self.files.get(name).cloned()
    }
    fn firmware_vendor(&self) -> String {
        "EDK II".into()
    }
    fn hypervisor(&self) -> Option<[u8; 12]> {
        Some(*b"TCGTCGTCGTCG")
    }
    fn madt(&mut self) -> Option<Vec<u8>> {
        Some(madt(3))
    }
    fn memory(&mut self) -> Option<Vec<Region>> {
        Some(self.map.clone())
    }
    fn boot_seed(&mut self) -> Option<u64> {
        self.seed
    }
    fn processor(&self) -> (u32, bool) {
        (self.apic, false)
    }
    fn allocate_at(&mut self, start: u64, pages: u64) -> bool {
        !self.deny_at && self.take(start, pages)
    }
    fn allocate_below(&mut self, limit: u64) -> Option<u64> {
        if self.deny_below {
            return None;
        }
        let page = (0..limit / 4096).rev().map(|p| p * 4096).find(|&a| {
            self.map
                .iter()
                .any(|r| r.kind == 7 && r.start <= a && a + 4096 <= r.start + r.pages * 4096)
        })?;
        self.take(page, 1).then_some(page)
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        let end = address + bytes.len() as u64;
        if self.deny_image && address < BASE + v2::IMAGE_SIZE {
            return false;
        }
        if self.deny_write || !self.owned.iter().any(|&(s, e)| s <= address && end <= e) {
            return false;
        }
        self.written.insert(address, bytes.to_vec());
        true
    }
}

fn sim(i: Inputs) -> Sim {
    let mut files = BTreeMap::new();
    files.insert(MANIFEST.into(), i.manifest);
    files.insert(INVENTORY.into(), i.inventory);
    files.insert(PLAN.into(), i.plan);
    files.insert(MONITOR.into(), i.monitor);
    Sim {
        files,
        map: vec![
            Region {
                kind: 7,
                start: 0,
                pages: 0x9f,
            },
            Region {
                kind: 0,
                start: 0x9f000,
                pages: 0x61,
            },
            Region {
                kind: 7,
                start: MIB,
                pages: 599 * 256,
            },
            Region {
                kind: 10,
                start: 600 * MIB,
                pages: 16,
            },
            Region {
                kind: 4,
                start: 600 * MIB + 0x10000,
                pages: 16,
            },
            Region {
                kind: 7,
                start: 600 * MIB + 0x20000,
                pages: 0x10000,
            },
        ],
        seed: Some(0x5eed_0001),
        apic: 0,
        deny_at: false,
        deny_below: false,
        deny_write: false,
        deny_image: false,
        owned: vec![],
        written: BTreeMap::new(),
        said: vec![],
    }
}

fn good_sim() -> Sim {
    sim(good_n1c(3, &monitor_image()))
}

#[test]
fn good_inputs_load_the_monitor_and_prepare_a_verified_transfer() {
    let mut s = good_sim();
    let ready = prepare(&mut s).expect("ready");
    assert_eq!(s.said.last().unwrap(), "verdict ready-for-transfer");
    assert_eq!(ready.entry, bootstrap::Entry::Enter);
    let t = ready.transfer.expect("transfer");
    let p = v2::placement(BASE, BASE).unwrap();
    assert_eq!(
        (t.entry, t.block_address, t.boot),
        (BASE, p.block.start, 0x5eed_0001)
    );
    assert!(!t.scrub_heap);
    // The block in the block area is the one prepared; it decodes with the
    // monitor's expectation and names the three identities apart.
    let written = &s.written[&p.block.start];
    assert_eq!(written, &ready.block);
    assert_eq!(t.block_length, written.len() as u64);
    let b3 = v3::decode(
        written,
        &v2::Expect {
            boot: BootId(t.boot),
            placement: p,
        },
    )
    .unwrap();
    let g = good_n1c(3, &monitor_image());
    let b = &b3.base;
    assert_eq!(b3.processors.len(), 3);
    assert_eq!(b3.bsp_apic, 0);
    assert_eq!(b.manifest, Digest::of(&g.manifest).0);
    assert_eq!(b.image, Digest::of(&g.monitor).0);
    assert_eq!(b.startup % 4096, 0);
    assert!(b.startup < MIB);
    // The image: code at the base, the bss as zeros.
    assert_eq!(&s.written[&BASE][..4], &[0xfa, 0xf4, 0xeb, 0xfd]);
    assert!(s.written[&(BASE + 0x10000)].iter().all(|&b| b == 0));
    // The block's map is the map after the last allocation, and the map of
    // a later exit attempt agrees with it.
    assert!(final_check(&t, &s.map));
}

#[test]
fn every_boot_gets_its_own_instance_and_keeps_plan_and_artifacts() {
    let mut a = good_sim();
    let mut b = good_sim();
    b.seed = Some(0x5eed_0002);
    let (ra, rb) = (prepare(&mut a).unwrap(), prepare(&mut b).unwrap());
    let p = v2::placement(BASE, BASE).unwrap();
    let decode = |r: &Ready| {
        let t = r.transfer.as_ref().unwrap();
        v3::decode(
            &r.block,
            &v2::Expect {
                boot: BootId(t.boot),
                placement: p,
            },
        )
        .unwrap()
    };
    let (ba, bb) = (decode(&ra), decode(&rb));
    assert_ne!(ba.base.boot, bb.base.boot);
    assert_eq!(
        (ba.base.plan, ba.base.manifest, ba.base.image),
        (bb.base.plan, bb.base.manifest, bb.base.image)
    );
    assert_ne!(ra.block, rb.block);
}

#[test]
fn no_acceptable_identity_is_refused_before_anything_is_allocated() {
    for seed in [None, Some(0), Some(u64::MAX)] {
        let mut s = good_sim();
        s.seed = seed;
        assert_eq!(prepare(&mut s).unwrap_err(), Refusal::Identity, "{seed:?}");
        assert!(s.owned.is_empty() && s.written.is_empty());
    }
    assert_eq!(boot_instance(Some(7)), Ok(7));
}

#[test]
fn unavailable_memory_and_failed_writes_are_refused() {
    let mut s = good_sim();
    s.deny_at = true;
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Unavailable("monitor-memory")
    );
    let mut s = good_sim();
    s.deny_below = true;
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Unavailable("startup-page")
    );
    let mut s = good_sim();
    s.deny_write = true;
    assert_eq!(prepare(&mut s).unwrap_err(), Refusal::Load);
    // Only the image's writes fail: still refused, the block is never written.
    let mut s = good_sim();
    s.deny_image = true;
    assert_eq!(prepare(&mut s).unwrap_err(), Refusal::Load);
    assert!(s.written.is_empty());
    // The monitor's memory already taken: the real allocation fails.
    let mut s = good_sim();
    assert!(s.take(BASE, 1));
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Unavailable("monitor-memory")
    );
}

#[test]
fn the_phases_keep_their_monitors() {
    // A version 2 manifest refuses the inert placeholder; version 1 refuses an executable image.
    let mut g = good_n1c(3, &bootstrap::inert_monitor());
    g.manifest = bootstrap::encode_n1c(&Manifest {
        plan: Digest::of(&g.plan),
        inventory: Digest::of(&g.inventory),
        sequencer: 1,
        monitor: Digest::of(&g.monitor),
        monitor_kind: MonitorKind::Inert,
    })
    .into_bytes();
    assert_eq!(
        prepare(&mut sim(g)).unwrap_err(),
        Refusal::Manifest(bootstrap::ManifestError::MonitorNotAllowed)
    );
    let mut g = good(3);
    g.monitor = monitor_image();
    g.manifest = manifest_for(&g.inventory, &g.plan, &g.monitor, MonitorKind::Executable);
    assert_eq!(
        prepare(&mut sim(g)).unwrap_err(),
        Refusal::Manifest(bootstrap::ManifestError::MonitorNotAllowed)
    );
    // A bootstrap version 2 manifest that says executable but names the placeholder.
    let mut g = good_n1c(3, &monitor_image());
    g.monitor = bootstrap::inert_monitor();
    let mut s = sim(g);
    assert!(matches!(
        prepare(&mut s).unwrap_err(),
        Refusal::Digest(_) | Refusal::Entry(_)
    ));
    // An admission record is refused whatever the phase.
    let mut g = good_n1c(3, &monitor_image());
    g.manifest = b"openpar-admission 2\nplan x\n".to_vec();
    assert_eq!(
        prepare(&mut sim(g)).unwrap_err(),
        Refusal::Manifest(bootstrap::ManifestError::AdmissionRecord)
    );
}

#[test]
fn an_image_that_cannot_be_loaded_is_refused_before_anything_is_allocated() {
    // Not an ELF image, digests right: refused by the image check.
    let mut s = sim(good_n1c(3, &[0x90; 4096]));
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Image(ImageError::NotElf)
    );
    assert!(s.owned.is_empty());
    // An image linked elsewhere than the monitor's memory.
    let mut s = sim(good_n1c(3, &elf(BASE + 16 * MIB, &[0x90], 0x10)));
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Image(ImageError::Placement)
    );
    assert!(s.owned.is_empty());
}

#[test]
fn a_bootstrap_processor_outside_the_inventory_is_refused() {
    let mut s = good_sim();
    s.apic = 9;
    assert_eq!(
        prepare(&mut s).unwrap_err(),
        Refusal::Discovery(Mismatch::Bootstrap)
    );
}

#[test]
fn images_are_read_strictly() {
    let good = monitor_image();
    assert!(image(&good).is_ok());
    let edit = |at: usize, v: u8| {
        let mut b = good.clone();
        b[at] = v;
        image(&b)
    };
    assert_eq!(edit(0, 0), Err(ImageError::NotElf));
    assert_eq!(edit(4, 1), Err(ImageError::NotElf)); // 32-bit
    assert_eq!(edit(16, 3), Err(ImageError::NotElf)); // shared object
    assert_eq!(edit(18, 3), Err(ImageError::NotElf)); // i386
    assert_eq!(edit(54, 32), Err(ImageError::Headers));
    assert_eq!(edit(56, 17), Err(ImageError::Headers));
    assert_eq!(edit(32, 0xf0), Err(ImageError::Headers));
    assert_eq!(image(&good[..100]), Err(ImageError::Headers));
    // A segment: file size above memory size; outside the file; placed
    // elsewhere than its physical address.
    assert_eq!(edit(64 + 40, 1), Err(ImageError::Segment));
    assert_eq!(edit(64 + 8, 0xff), Err(ImageError::Segment));
    assert_eq!(edit(64 + 24 + 3, 0x7f), Err(ImageError::Segment));
    // Overlapping segments; an entry outside the executable segment.
    assert_eq!(
        image(&elf(BASE, &[0x90; 0x20000], 0x10)),
        Err(ImageError::Overlap)
    );
    assert_eq!(edit(24, 4), Err(ImageError::Entry));
    // The entry in the bss segment, which is not executable.
    let mut bss_entry = good.clone();
    bss_entry[24..32].copy_from_slice(&(BASE + 0x10000).to_le_bytes());
    assert_eq!(image(&bss_entry), Err(ImageError::Entry));
    // Placement: inside the monitor's memory, and the footprint too.
    let img = image(&good).unwrap();
    let mem = [openpar_core::Extent::new(BASE, 48 * MIB)];
    assert_eq!(place(&img, &mem), Ok(v2::placement(BASE, BASE).unwrap()));
    let small = [openpar_core::Extent::new(BASE, BASE + 4 * MIB)];
    assert_eq!(place(&img, &small), Err(ImageError::Placement));
    let elsewhere = image(&elf(BASE + 16 * MIB, &[0x90], 0x10)).unwrap();
    assert_eq!(place(&elsewhere, &mem), Err(ImageError::Placement));
    let big = image(&elf(BASE, &[0x90], 3 * MIB)).unwrap();
    assert_eq!(place(&big, &mem), Err(ImageError::Placement));
}

#[test]
fn the_map_of_the_successful_exit_must_agree_or_nothing_is_entered() {
    let mut s = good_sim();
    let t = prepare(&mut s).unwrap().transfer.unwrap();
    // Firmware took free memory as boot services data meanwhile: agrees.
    let mut later = s.map.clone();
    let low = later.iter().position(|r| r.start == 0).unwrap();
    let r = later.remove(low);
    assert_eq!(r.kind, 7);
    later.push(Region {
        kind: 4,
        start: 0,
        pages: 1,
    });
    later.push(Region {
        kind: 7,
        start: 0x1000,
        pages: r.pages - 1,
    });
    assert!(final_check(&t, &later));
    // Another loader allocation after the block was prepared: disagrees.
    assert!(s.take(MIB, 1));
    assert!(!final_check(&t, &s.map));
    assert!(!final_check(&t, &[]));
}

#[test]
fn the_lapic_base_comes_from_the_madt() {
    assert_eq!(lapic_base(&madt(1)), Some(0xfee0_0000));
    assert_eq!(lapic_base(&[0; 40]), None);
    assert_eq!(lapic_base(&[0; 20]), None);
}

#[test]
fn the_processor_table_lists_the_inventory_and_the_madts_disabled_processors() {
    let g = good_n1c(3, &monitor_image());
    let inventory = openpar_native_model::bundle::decode_inventory(&g.inventory).unwrap();
    // The MADT of three enabled processors and two that are not enabled.
    let mut t = madt(3);
    // 2 also appears as not enabled (contradicting the enabled entry): the
    // inventory's enabled processor is kept, not listed twice.
    for apic in [7u8, 8, 2] {
        t.extend_from_slice(&[0, 8, apic, apic, 0, 0, 0, 0]);
    }
    let length = t.len() as u32;
    t[4..8].copy_from_slice(&length.to_le_bytes());
    t[9] = 0;
    let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    let ps = processors(&inventory, &t).unwrap();
    assert_eq!(ps.len(), 5);
    assert!(ps[..3].iter().all(|p| p.state == v3::State::Enabled));
    assert_eq!((ps[1].apic, ps[1].core, ps[1].socket), (1, 1, 0));
    assert_eq!(
        (ps[3].apic, ps[3].core, ps[3].state),
        (7, v3::NONE, v3::State::Unavailable)
    );
    assert_eq!(processors(&inventory, &[0; 10]), None);
}
