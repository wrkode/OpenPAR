// SPDX-License-Identifier: Apache-2.0
use crate::{CoreId, Finding, Sink};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CacheKind {
    Data,
    Instruction,
    #[default]
    Unified,
}

impl CacheKind {
    pub const ALL: [Self; 3] = [Self::Data, Self::Instruction, Self::Unified];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Instruction => "instruction",
            Self::Unified => "unified",
        }
    }
}

/// One core uses one cache. Rows with the same level, kind and name mean the
/// same cache.
///
/// This describes the hardware and promises nothing. Cores with caches of their
/// own still share memory bandwidth, and neither performance nor security
/// follows from owning every core of a cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheUse {
    /// 1 is closest to the core.
    pub level: u8,
    pub kind: CacheKind,
    pub core: CoreId,
    /// Any number in input. Normalized, the lowest core that uses the cache.
    pub name: u64,
    pub bytes: u64,
}

/// Names each cache after its lowest core, sorts by level, kind and core, drops
/// repeated rows and checks that the hierarchy is one. Returns how many rows
/// remain. What is missing stays unknown.
pub(crate) fn normalize(
    rows: &mut [CacheUse],
    exists: &dyn Fn(CoreId) -> bool,
    report: &mut Sink,
) -> usize {
    // Two caches of one level and kind for one core. This has to be seen while
    // the names are still those of the input, because both would get the name
    // of this core.
    rows.sort_unstable();
    for p in rows.windows(2) {
        let place = |r: &CacheUse| (r.level, r.kind, r.core);
        if place(&p[0]) == place(&p[1]) && p[0].name != p[1].name {
            report(Finding::CacheContradictory { core: p[0].core });
        }
    }
    rows.sort_unstable_by_key(|r| (r.level, r.kind, r.name, r.core));
    let mut first: Option<CacheUse> = None;
    for row in rows.iter_mut() {
        let core = row.core;
        if !exists(core) || !(1..=8).contains(&row.level) || row.bytes == 0 {
            report(Finding::CacheInvalid { core });
        }
        let named = *row;
        match first {
            Some(f) if (f.level, f.kind, f.name) == (row.level, row.kind, row.name) => {
                if f.bytes != row.bytes {
                    report(Finding::CacheContradictory { core });
                }
                row.name = u64::from(f.core.0);
            }
            _ => {
                first = Some(named);
                row.name = u64::from(core.0);
            }
        }
    }
    rows.sort_unstable();
    let mut kept: usize = 0;
    for i in 0..rows.len() {
        let row = rows[i];
        match kept.checked_sub(1).map(|last| rows[last]) {
            Some(last) if last == row => {}
            _ => {
                rows[kept] = row;
                kept += 1;
            }
        }
    }
    let rows = &rows[..kept];
    // Cores that share a cache also share every cache further out.
    for row in rows {
        let Ok(leader) = u32::try_from(row.name).map(CoreId) else {
            continue;
        };
        let mut further = &rows[rows.partition_point(|r| r.level <= row.level)..];
        while let Some(next) = further.first() {
            let (level, kind) = (next.level, next.kind);
            let of = |core| find(rows, level, kind, core).map(|r| r.name);
            if let (Some(a), Some(b)) = (of(row.core), of(leader)) {
                if a != b {
                    report(Finding::CacheContradictory { core: row.core });
                }
            }
            let past = further.partition_point(|r| (r.level, r.kind) <= (level, kind));
            further = &further[past..];
        }
    }
    kept
}

/// Needs normalized rows.
pub(crate) fn find(
    rows: &[CacheUse],
    level: u8,
    kind: CacheKind,
    core: CoreId,
) -> Option<&CacheUse> {
    let at = rows.binary_search_by_key(&(level, kind, core), |r| (r.level, r.kind, r.core));
    rows.get(at.ok()?)
}
