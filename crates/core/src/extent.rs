// SPDX-License-Identifier: Apache-2.0
use crate::NodeId;

/// Half-open interval of host physical bytes. The exclusive end means that the
/// last granule below 2^64 cannot be expressed. It is refused, never wrapped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extent {
    pub start: u64,
    pub end: u64,
}

impl Extent {
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }
    /// Non-empty, ordered and aligned. `granule` must be a power of two.
    pub const fn is_valid(self, granule: u64) -> bool {
        self.start < self.end && (self.start | self.end) & (granule - 1) == 0
    }
    /// Zero for a reversed interval.
    pub const fn bytes(self) -> u64 {
        self.end.saturating_sub(self.start)
    }
    pub fn overlap(self, other: Self) -> Option<Self> {
        let both = Self::new(self.start.max(other.start), self.end.min(other.end));
        (both.start < both.end).then_some(both)
    }
}

/// Usable memory local to one NUMA node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Memory {
    pub extent: Extent,
    pub node: NodeId,
}

/// Why a range must never be handed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReservedKind {
    /// Claimed by platform firmware.
    Firmware,
    /// Target of device traffic that firmware set up before the monitor ran.
    DeviceDma,
    /// Device registers.
    Device,
    Other,
}

/// Reservations may overlap each other and may lie outside usable memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reserved {
    pub extent: Extent,
    pub kind: ReservedKind,
}

/// Memory that an extent touches. Needs normalized memory, which is sorted and
/// disjoint.
pub(crate) fn touched(memory: &[Memory], e: Extent) -> &[Memory] {
    let from = memory.partition_point(|m| m.extent.end <= e.start);
    let to = memory.partition_point(|m| m.extent.start < e.end);
    memory.get(from..to).unwrap_or(&[])
}

/// Sorted extents that may overlap `e`. Skips the ones before it only if the
/// list is known to be disjoint.
pub(crate) fn nearby(sorted: &[Extent], disjoint: bool, e: Extent) -> &[Extent] {
    let to = sorted.partition_point(|o| o.start < e.end);
    let from = if disjoint {
        sorted.partition_point(|o| o.end <= e.start)
    } else {
        0
    };
    sorted.get(from..to).unwrap_or(&[])
}

/// Whether sorted extents leave each other alone.
pub(crate) fn disjoint(sorted: &[Extent]) -> bool {
    let fine = |p: &[Extent]| p[0].start < p[0].end && p[0].end <= p[1].start;
    sorted.windows(2).all(fine) && sorted.last().is_none_or(|e| e.start < e.end)
}

/// Visits the parts of `memory` that no blocker touches, in address order.
pub(crate) fn free<I>(memory: &[Memory], blockers: I, visit: &mut dyn FnMut(Memory))
where
    I: Iterator<Item = Extent> + Clone,
{
    for m in memory {
        let mut at = m.extent.start;
        while at < m.extent.end {
            let covered = blockers
                .clone()
                .filter(|b| b.start <= at)
                .fold(at, |furthest, b| furthest.max(b.end));
            if covered > at {
                at = covered;
                continue;
            }
            let end = blockers
                .clone()
                .filter(|b| b.start > at && b.start < b.end)
                .fold(m.extent.end, |nearest, b| nearest.min(b.start));
            visit(Memory {
                extent: Extent::new(at, end),
                node: m.node,
            });
            at = end;
        }
    }
}
