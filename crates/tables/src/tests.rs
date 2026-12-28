// SPDX-License-Identifier: Apache-2.0
//! Tables built here byte by byte. Synthetic: they describe no real machine.
extern crate std;
use super::*;
use std::vec;
use std::vec::Vec;

/// A table with a header of `header` bytes and these entries, checksum fixed.
fn table(signature: &[u8; 4], header: usize, entries: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; header];
    t[..4].copy_from_slice(signature);
    t.extend_from_slice(entries);
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    t[8] = 1;
    fix(&mut t);
    t
}

fn fix(t: &mut [u8]) {
    t[9] = 0;
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
}

fn lapic(id: u8, flags: u32) -> Vec<u8> {
    let mut e = vec![0, 8, 0, id];
    e.extend_from_slice(&flags.to_le_bytes());
    e
}

fn x2apic(id: u32, flags: u32) -> Vec<u8> {
    let mut e = vec![9, 16, 0, 0];
    e.extend_from_slice(&id.to_le_bytes());
    e.extend_from_slice(&flags.to_le_bytes());
    e.extend_from_slice(&[0; 4]);
    e
}

fn processors(t: &[u8]) -> Result<Vec<MadtEntry>, Error> {
    let mut found = vec![];
    madt(t, &mut |e| found.push(e))?;
    Ok(found)
}

#[test]
fn madt_lists_processors_and_skips_other_entries() {
    let mut entries = lapic(0, 1);
    entries.extend(lapic(2, 2));
    entries.extend([1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0]); // I/O APIC
    entries.extend(x2apic(300, 1));
    let found = processors(&table(b"APIC", 44, &entries)).unwrap();
    assert_eq!(
        found,
        [
            MadtEntry::Processor {
                apic: 0,
                enabled: true,
                online_capable: false,
                x2apic: false
            },
            MadtEntry::Processor {
                apic: 2,
                enabled: false,
                online_capable: true,
                x2apic: false
            },
            MadtEntry::Other { kind: 1 },
            MadtEntry::Processor {
                apic: 300,
                enabled: true,
                online_capable: false,
                x2apic: true
            },
        ]
    );
}

#[test]
fn every_check_has_its_own_error() {
    let good = table(b"APIC", 44, &lapic(0, 1));
    assert!(processors(&good).is_ok());
    // Missing: no bytes at all, or fewer than the header.
    assert_eq!(processors(&[]), Err(Error::Truncated));
    assert_eq!(processors(&good[..20]), Err(Error::Truncated));
    // The stated length is beyond the bytes.
    assert_eq!(processors(&good[..good.len() - 1]), Err(Error::Truncated));
    let mut bad = good.clone();
    bad[44 + 3] ^= 1;
    assert_eq!(processors(&bad), Err(Error::Checksum));
    assert_eq!(
        processors(&table(b"APIX", 44, &lapic(0, 1))),
        Err(Error::Signature)
    );
    // A length below the header.
    let mut short = good.clone();
    short[4..8].copy_from_slice(&30u32.to_le_bytes());
    fix(&mut short);
    assert_eq!(processors(&short), Err(Error::Length));
    // An entry of length 0 or 1 would never end; one longer than the table is cut.
    for length in [0, 1] {
        let t = table(b"APIC", 44, &[0, length]);
        assert_eq!(processors(&t), Err(Error::Length), "{length}");
    }
    assert_eq!(
        processors(&table(b"APIC", 44, &[0, 40, 0, 0])),
        Err(Error::Truncated)
    );
    // An entry of a processor kind that is too short for its fields.
    assert_eq!(
        processors(&table(b"APIC", 44, &[0, 4, 0, 0])),
        Err(Error::Truncated)
    );
    // Bytes after the stated length do not count.
    let mut longer = good.clone();
    longer.extend([0xff; 7]);
    assert!(processors(&longer).is_ok());
}

#[test]
fn rsdp_and_root_tables() {
    let mut r = vec![0u8; 36];
    r[..8].copy_from_slice(b"RSD PTR ");
    r[15] = 2;
    r[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
    r[20..24].copy_from_slice(&36u32.to_le_bytes());
    r[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
    let sum = |b: &[u8]| b.iter().fold(0u8, |s, x| s.wrapping_add(*x));
    r[8] = 0u8.wrapping_sub(sum(&r[..20]));
    r[32] = 0u8.wrapping_sub(sum(&r));
    assert_eq!(
        rsdp(&r),
        Ok(Rsdp {
            revision: 2,
            rsdt: 0x1000,
            xsdt: Some(0x2000)
        })
    );
    let mut bad = r.clone();
    bad[33] ^= 1;
    assert_eq!(rsdp(&bad), Err(Error::Checksum));
    assert_eq!(rsdp(&r[..30]), Err(Error::Truncated));
    let mut v1 = r[..20].to_vec();
    v1[15] = 0;
    v1[8] = 0;
    v1[8] = 0u8.wrapping_sub(sum(&v1));
    assert_eq!(
        rsdp(&v1),
        Ok(Rsdp {
            revision: 0,
            rsdt: 0x1000,
            xsdt: None
        })
    );
    let mut entries = vec![];
    for a in [0x10u64, 0x20, 0x30] {
        entries.extend(a.to_le_bytes());
    }
    let x = table(b"XSDT", 36, &entries);
    let mut found = vec![];
    root_entries(&x, &mut |a| found.push(a)).unwrap();
    assert_eq!(found, [0x10, 0x20, 0x30]);
    let mut uneven = entries.clone();
    uneven.push(0);
    assert_eq!(
        root_entries(&table(b"XSDT", 36, &uneven), &mut |_| {}),
        Err(Error::Length)
    );
    let r4 = table(b"RSDT", 36, &[0x10, 0, 0, 0, 0x20, 0, 0, 0]);
    found.clear();
    root_entries(&r4, &mut |a| found.push(a)).unwrap();
    assert_eq!(found, [0x10, 0x20]);
    assert_eq!(
        root_entries(&table(b"FACP", 36, &[]), &mut |_| {}),
        Err(Error::Signature)
    );
}

#[test]
fn mcfg_srat_slit() {
    let mut w = vec![];
    w.extend(0xe000_0000u64.to_le_bytes());
    w.extend([0, 0, 0, 0xff, 0, 0, 0, 0]);
    let mut found = vec![];
    mcfg(&table(b"MCFG", 44, &w), &mut |x| found.push(x)).unwrap();
    assert_eq!(
        found,
        [Window {
            segment: 0,
            first: 0,
            last: 0xff,
            base: 0xe000_0000
        }]
    );
    let mut reversed = w.clone();
    reversed[10] = 5;
    reversed[11] = 4;
    assert_eq!(
        mcfg(&table(b"MCFG", 44, &reversed), &mut |_| {}),
        Err(Error::Entry)
    );
    w.push(0);
    assert_eq!(
        mcfg(&table(b"MCFG", 44, &w), &mut |_| {}),
        Err(Error::Length)
    );

    let mut s = vec![0u8, 16, 1, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut m = vec![1u8, 40, 1, 0, 0, 0, 0, 0];
    m.extend(0x1_0000_0000u64.to_le_bytes());
    m.extend(0x4000_0000u64.to_le_bytes());
    m.extend([0, 0, 0, 0, 1, 0, 0, 0]);
    m.extend([0; 8]);
    s.extend(&m);
    let mut entries = vec![];
    srat(&table(b"SRAT", 48, &s), &mut |e| entries.push(e)).unwrap();
    assert_eq!(
        entries,
        [
            SratEntry::Processor {
                apic: 4,
                domain: 1,
                enabled: true
            },
            SratEntry::Memory {
                start: 0x1_0000_0000,
                end: 0x1_4000_0000,
                domain: 1,
                enabled: true,
                hot_pluggable: false
            },
        ]
    );
    let mut wrap = m.clone();
    wrap[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        srat(&table(b"SRAT", 48, &wrap), &mut |_| {}),
        Err(Error::Entry)
    );

    let mut l = 2u64.to_le_bytes().to_vec();
    l.extend([10, 20, 20, 10]);
    assert_eq!(slit(&table(b"SLIT", 36, &l)), Ok(2));
    l.pop();
    assert_eq!(slit(&table(b"SLIT", 36, &l)), Err(Error::Length));
}

#[test]
fn dmar_units_regions_and_scopes() {
    let scope = [1u8, 8, 0, 0, 0, 0, 2, 0]; // endpoint 00:02.0
    let mut unit = vec![0u8, 0, 0, 0, 0, 0, 0, 0];
    unit.extend(0xfed9_0000u64.to_le_bytes());
    unit.extend(scope);
    let n = unit.len() as u16;
    unit[2..4].copy_from_slice(&n.to_le_bytes());
    let mut all = vec![0u8, 0, 0, 0, 1, 0, 0, 0];
    all.extend(0xfed9_1000u64.to_le_bytes());
    let n = all.len() as u16;
    all[2..4].copy_from_slice(&n.to_le_bytes());
    let mut region = vec![1u8, 0, 0, 0, 0, 0, 0, 0];
    region.extend(0x7a00_0000u64.to_le_bytes());
    region.extend(0x7a7f_ffffu64.to_le_bytes());
    region.extend(scope);
    let n = region.len() as u16;
    region[2..4].copy_from_slice(&n.to_le_bytes());
    let mut entries = vec![];
    entries.extend(&unit);
    entries.extend(&all);
    entries.extend(&region);
    entries.extend([5u8, 0, 4, 0]);
    let mut t = table(b"DMAR", 48, &entries);
    t[37] = 1;
    fix(&mut t);
    let mut found = vec![];
    let header = dmar(&t, &mut |e| found.push(e)).unwrap();
    assert_eq!(
        header,
        DmarHeader {
            interrupt_remapping: true,
            x2apic_opt_out: false
        }
    );
    assert_eq!(found.len(), 4);
    let DmarEntry::Unit {
        base,
        include_all: false,
        scopes: s,
        ..
    } = found[0]
    else {
        panic!()
    };
    assert_eq!(base, 0xfed9_0000);
    let mut seen = vec![];
    scopes(s, &mut |x| {
        seen.push((x.kind, x.bus, x.steps().collect::<Vec<_>>()))
    })
    .unwrap();
    assert_eq!(seen, [(1, 0, vec![(2, 0)])]);
    assert!(matches!(
        found[1],
        DmarEntry::Unit {
            include_all: true,
            ..
        }
    ));
    assert!(matches!(
        found[2],
        DmarEntry::Region {
            base: 0x7a00_0000,
            limit: 0x7a7f_ffff,
            ..
        }
    ));
    assert_eq!(found[3], DmarEntry::Other { kind: 5 });
    assert_eq!(
        scopes(&[1, 7, 0, 0, 0, 0, 0], &mut |_| {}),
        Err(Error::Length)
    );
    assert_eq!(
        scopes(&[1, 10, 0, 0, 0, 0, 0, 0], &mut |_| {}),
        Err(Error::Truncated)
    );
    // A region that ends before it starts.
    let mut back = region.clone();
    back[8..16].copy_from_slice(&0x7b00_0000u64.to_le_bytes());
    assert_eq!(
        dmar(&table(b"DMAR", 48, &back), &mut |_| {}),
        Err(Error::Entry)
    );
}

/// SplitMix64.
struct Dice(u64);
impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Changed bytes, with the checksum fixed again so that the entries are read,
/// never panic and never pass a check without its condition.
#[test]
fn hostile_tables_never_panic() {
    let mut d = Dice(11);
    let mut entries = lapic(0, 1);
    entries.extend(x2apic(5, 1));
    let bases = [
        table(b"APIC", 44, &entries),
        table(
            b"SRAT",
            48,
            &[0, 16, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        table(b"MCFG", 44, &[0; 16]),
        table(
            b"DMAR",
            48,
            &[0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        table(b"SLIT", 36, &[1, 0, 0, 0, 0, 0, 0, 0, 10]),
    ];
    for _ in 0..20_000 {
        let mut t = bases[(d.next() % bases.len() as u64) as usize].clone();
        for _ in 0..1 + d.next() % 4 {
            let at = (d.next() % t.len() as u64) as usize;
            t[at] = d.next() as u8;
        }
        if d.next() % 2 == 0 {
            fix(&mut t);
        }
        let cut = (d.next() % (t.len() as u64 + 1)) as usize;
        let t = if d.next() % 4 == 0 { &t[..cut] } else { &t[..] };
        let _ = madt(t, &mut |_| {});
        let _ = srat(t, &mut |_| {});
        let _ = mcfg(t, &mut |_| {});
        let _ = slit(t);
        let _ = dmar(t, &mut |e| {
            if let DmarEntry::Unit { scopes: s, .. } | DmarEntry::Region { scopes: s, .. } = e {
                let _ = scopes(s, &mut |_| {});
            }
        });
        let _ = root_entries(t, &mut |_| {});
        let _ = rsdp(t);
    }
}
