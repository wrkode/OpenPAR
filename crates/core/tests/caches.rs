// SPDX-License-Identifier: Apache-2.0
//! Caches are described and cross-checked. Nothing is concluded from them.
use openpar_core::*;

const L2: (u8, CacheKind) = (2, CacheKind::Unified);
const L3: (u8, CacheKind) = (3, CacheKind::Unified);

/// Level and kind, name, size and core.
type Row = ((u8, CacheKind), u64, u64, u32);

fn run(rows: &[Row]) -> Result<Vec<CacheUse>, Vec<&'static str>> {
    let mut cpus: Vec<_> = (0..6)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            ..Cpu::default()
        })
        .collect();
    let mut caches: Vec<_> = rows
        .iter()
        .map(|&((level, kind), name, bytes, core)| CacheUse {
            level,
            kind,
            core: CoreId(core),
            name,
            bytes,
        })
        .collect();
    let mut nodes = [NodeId(0)];
    let mut memory = [Memory {
        extent: Extent::new(0, 4096),
        node: NodeId(0),
    }];
    let mut core_table = [Core::default(); 6];
    let mut found = vec![];
    let inventory = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        caches: &mut caches,
        ..RawInventory::default()
    }
    .normalize(&mut |f| found.push(f.code()));
    inventory.map(|i| i.caches().to_vec()).ok_or(found)
}

/// Two clusters of three cores. Cores 0 and 1 share a second-level cache.
fn hierarchy() -> Vec<Row> {
    let mut rows = vec![(L2, 50, 2048, 0), (L2, 50, 2048, 1)];
    rows.extend((2..6).map(|c| (L2, 60 + u64::from(c), 2048, c)));
    rows.extend((0..6).map(|c| (L3, 90 + u64::from(c / 3), 8192, c)));
    rows
}

#[test]
fn names_and_order_do_not_matter() {
    let first = run(&hierarchy()).unwrap();
    let mut other = hierarchy();
    other.reverse();
    other.push(other[0]);
    for row in &mut other {
        row.1 = 1_000 - row.1;
    }
    assert_eq!(run(&other).unwrap(), first);
    let l3: Vec<_> = first
        .iter()
        .filter(|c| c.level == 3)
        .map(|c| c.name)
        .collect();
    assert_eq!(l3, [0, 0, 0, 3, 3, 3], "named by the lowest core");
}
#[test]
fn gaps_are_allowed() {
    let mut rows = hierarchy();
    rows.remove(7);
    assert_eq!(run(&rows).unwrap().len(), 11);
    assert!(run(&[]).unwrap().is_empty());
}
#[test]
fn contradictions() {
    let with = |change: &dyn Fn(&mut Vec<Row>)| {
        let mut rows = hierarchy();
        change(&mut rows);
        run(&rows).unwrap_err()[0]
    };
    let odd = "E_CACHE_CONTRADICTORY";
    assert_eq!(with(&|r| r[1].2 = 4096), odd, "two sizes");
    assert_eq!(with(&|r| r.push((L3, 91, 8192, 0))), odd, "two caches");
    // Cores 2 and 3 share a second level, but not the third.
    assert_eq!(with(&|r| r[3].1 = r[2].1), odd);
    let bad = "E_CACHE_INVALID";
    assert_eq!(with(&|r| r.push((L3, 7, 8192, 9))), bad, "no such core");
    assert_eq!(with(&|r| r.push(((0, CacheKind::Data), 7, 1, 0))), bad);
    assert_eq!(with(&|r| r.push(((9, CacheKind::Data), 7, 1, 0))), bad);
    assert_eq!(with(&|r| r.push(((1, CacheKind::Data), 7, 0, 0))), bad);
}
#[test]
fn kinds_are_kept_apart() {
    let mut rows = hierarchy();
    for c in 0..6 {
        rows.push(((1, CacheKind::Data), 7 + c, 64, c as u32));
        rows.push(((1, CacheKind::Instruction), 7 + c, 32, c as u32));
    }
    assert_eq!(run(&rows).unwrap().len(), 24);
}
