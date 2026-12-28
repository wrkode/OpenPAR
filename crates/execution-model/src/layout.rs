// SPDX-License-Identifier: Apache-2.0
//! The guest-visible memory layout (execution contracts, section 5).
//!
//! The layout is what the guest is told its memory is: guest-physical RAM
//! ranges, in address order. It is derived from the mappings that
//! `openpar_native_model::mapping` builds from a validated plan: mappings that
//! are contiguous in guest space form one range, whatever their host extents.
//! Nothing here decides ownership; [`consistent`] only checks what was
//! derived, for tests and proofs.
use openpar_core::{Holder, ValidatedPlan};
use openpar_native_model::mapping::{Mapping, Table, GUEST_LIMIT, HOLE};

/// Guest-physical `guest .. guest + bytes` is RAM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub guest: u64,
    pub bytes: u64,
}

impl Range {
    pub const fn end(&self) -> u64 {
        self.guest + self.bytes
    }
    pub const fn contains(&self, start: u64, bytes: u64) -> bool {
        start >= self.guest && bytes <= self.bytes && start - self.guest <= self.bytes - bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// No mapping: a partition without memory has no layout.
    Empty,
    /// The lent buffer is too short; nothing is half built.
    Capacity { needed: usize },
}

/// The ranges of a partition's mappings, merged where guest-contiguous.
pub fn describe<'o>(maps: &[Mapping], out: &'o mut [Range]) -> Result<&'o [Range], LayoutError> {
    if maps.is_empty() {
        return Err(LayoutError::Empty);
    }
    let mut n = 0usize;
    let mut current: Option<Range> = None;
    for m in maps {
        let bytes = m.host.bytes();
        current = match current {
            Some(r) if r.end() == m.guest => Some(Range {
                guest: r.guest,
                bytes: r.bytes + bytes,
            }),
            Some(r) => {
                if let Some(slot) = out.get_mut(n) {
                    *slot = r;
                }
                n += 1;
                Some(Range {
                    guest: m.guest,
                    bytes,
                })
            }
            None => Some(Range {
                guest: m.guest,
                bytes,
            }),
        };
    }
    if let Some(r) = current {
        if let Some(slot) = out.get_mut(n) {
            *slot = r;
        }
        n += 1;
    }
    if n > out.len() {
        return Err(LayoutError::Capacity { needed: n });
    }
    Ok(&out[..n])
}

/// The layout of a table built by `openpar_native_model::mapping::map`.
pub fn of_table<'o>(
    table: &Table<'_, '_>,
    out: &'o mut [Range],
) -> Result<&'o [Range], LayoutError> {
    describe(table.maps(), out)
}

/// Whether `ranges` is a consistent layout of `holder`'s memory in `plan`:
/// sorted, disjoint and not touching (merged), non-empty, outside the hole,
/// below the guest limit, and exactly as many bytes as the plan gives the
/// holder. A check of derived data, not of the plan.
pub fn consistent(plan: &ValidatedPlan, holder: Holder, ranges: &[Range]) -> bool {
    let Some(claim) = plan.claim(holder) else {
        return false;
    };
    let owned: u64 = claim.memory().iter().map(|e| e.bytes()).sum();
    let mut total: u64 = 0;
    let mut last_end: Option<u64> = None;
    for r in ranges {
        if r.bytes == 0 || r.guest.checked_add(r.bytes).is_none() || r.end() > GUEST_LIMIT {
            return false;
        }
        if r.guest < HOLE.end && r.end() > HOLE.start {
            return false;
        }
        if let Some(end) = last_end {
            // Merged: the next range starts strictly after the previous end.
            if r.guest <= end {
                return false;
            }
        }
        last_end = Some(r.end());
        total += r.bytes;
    }
    !ranges.is_empty() && total == owned
}
