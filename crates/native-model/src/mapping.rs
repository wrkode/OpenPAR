// SPDX-License-Identifier: Apache-2.0
//! Translation of a validated plan into abstract guest-physical mappings.
//!
//! Each partition sees its claimed memory as one guest-physical space that
//! starts at zero and skips a fixed hole below 4 GiB, where a real platform
//! puts device windows. Host extents are taken in address order and packed
//! without gaps. That is all a mapping is here: no page table format, no page
//! sizes, no caching attributes. Building real tables from these mappings is
//! future work.
//!
//! Every byte the plan gives a partition is mapped exactly once, readable,
//! writable and executable, and nothing else is mapped: no monitor memory, no
//! reserved or unassigned memory, no other holder's memory, no page twice.
//! Devices appear as grants by PCI address only, since the plan names no device
//! windows; they never carry the execute permission.
//!
//! The functions here derive; they do not check. They accept only a
//! [`ValidatedPlan`], so whether the plan is acceptable was decided by
//! `openpar-core` before.
use openpar_core::{Extent, Holder, PciAddress, ValidatedPlan};

/// Guest-physical range that never holds memory: where a platform places device
/// windows below 4 GiB. Aligned to 1 GiB, so every granule stays aligned.
pub const HOLE: Extent = Extent::new(0xC000_0000, 0x1_0000_0000);
/// Guest-physical addresses end here: 46 bits, as an abstract width.
pub const GUEST_LIMIT: u64 = 1 << 46;

/// Permissions of a mapping, as a set of bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Access(pub u8);

impl Access {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(4);
    /// Memory that a partition owns: everything.
    pub const RAM: Self = Self(7);
    /// A device grant: never executable.
    pub const DEVICE: Self = Self(3);
    /// Whether every permission of `want` is granted. Unknown bits are never
    /// granted.
    pub const fn allows(self, want: Self) -> bool {
        want.0 & !self.0 == 0 && want.0 & !7 == 0
    }
}

/// Guest-physical `guest .. guest + host.bytes()` is host `host`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mapping {
    pub guest: u64,
    pub host: Extent,
    pub access: Access,
}

impl Mapping {
    pub const fn guest_end(&self) -> u64 {
        self.guest + self.host.bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The holder is not a partition of the plan.
    NotAPartition,
    /// The lent buffer is too short. Nothing is half built: the caller gets no
    /// table, and learns how many entries a table needs.
    Capacity { needed: usize },
    /// The memory does not fit below [`GUEST_LIMIT`].
    GuestSpace,
}

/// The mappings of one partition, in guest address order, and its device grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table<'t, 'i> {
    pub(crate) holder: Holder,
    pub(crate) maps: &'t [Mapping],
    pub(crate) devices: &'i [PciAddress],
}

/// Result of translating one guest-physical address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Translation {
    Host(u64),
    /// Nothing is mapped there.
    Unmapped,
    /// Mapped, but not with the access asked for.
    Denied,
}

/// Entries that [`map`] needs for a holder, or `None` for a holder that is not
/// a partition or memory that does not fit below [`GUEST_LIMIT`]. At most one more than the number of claimed extents, since the
/// guest addresses cross the hole once.
pub fn entries(plan: &ValidatedPlan, holder: Holder) -> Option<usize> {
    let claim = plan.claim(holder).filter(|_| is_partition(holder))?;
    let mut needed = 0;
    layout(claim.memory(), &mut |_| needed += 1).ok()?;
    Some(needed)
}

/// Builds the table of one partition in `out`. Work is linear in the number of
/// claimed extents.
pub fn map<'t, 'i>(
    plan: &ValidatedPlan<'i>,
    holder: Holder,
    out: &'t mut [Mapping],
) -> Result<Table<'t, 'i>, MapError> {
    let claim = plan
        .claim(holder)
        .filter(|_| is_partition(holder))
        .ok_or(MapError::NotAPartition)?;
    let mut n = 0;
    layout(claim.memory(), &mut |m| {
        if let Some(slot) = out.get_mut(n) {
            *slot = m;
        }
        n += 1;
    })?;
    if n > out.len() {
        return Err(MapError::Capacity { needed: n });
    }
    Ok(Table {
        holder,
        maps: &out[..n],
        devices: claim.devices(),
    })
}

fn is_partition(holder: Holder) -> bool {
    matches!(holder, Holder::Partition(_))
}

/// Visits the mappings of sorted, disjoint host extents in guest order.
pub(crate) fn layout(memory: &[Extent], visit: &mut dyn FnMut(Mapping)) -> Result<(), MapError> {
    let mut guest: u64 = 0;
    for e in memory {
        let mut host = *e;
        while host.start < host.end {
            if (HOLE.start..HOLE.end).contains(&guest) {
                guest = HOLE.end;
            }
            let mut len = host.bytes();
            if guest < HOLE.start {
                len = len.min(HOLE.start - guest);
            }
            let end = guest.checked_add(len).ok_or(MapError::GuestSpace)?;
            if end > GUEST_LIMIT {
                return Err(MapError::GuestSpace);
            }
            let piece = Extent::new(host.start, host.start + len);
            visit(Mapping {
                guest,
                host: piece,
                access: Access::RAM,
            });
            guest = end;
            host.start = piece.end;
        }
    }
    Ok(())
}

impl<'t, 'i> Table<'t, 'i> {
    /// A table over given mappings, not derived from a plan: only for tests of
    /// the invariant checker, which must notice tables that a defective monitor
    /// could build.
    #[doc(hidden)]
    pub fn unchecked_for_tests(
        holder: Holder,
        maps: &'t [Mapping],
        devices: &'i [PciAddress],
    ) -> Self {
        Self {
            holder,
            maps,
            devices,
        }
    }
    pub fn holder(&self) -> Holder {
        self.holder
    }
    pub fn maps(&self) -> &'t [Mapping] {
        self.maps
    }
    pub fn devices(&self) -> &'i [PciAddress] {
        self.devices
    }
    /// Bytes mapped.
    pub fn bytes(&self) -> u64 {
        self.maps.iter().map(|m| m.host.bytes()).sum()
    }
    /// Logarithmic in the number of mappings.
    pub fn translate(&self, guest: u64, want: Access) -> Translation {
        let at = self.maps.partition_point(|m| m.guest_end() <= guest);
        match self.maps.get(at) {
            Some(m) if m.guest <= guest => {
                if m.access.allows(want) {
                    Translation::Host(m.host.start + (guest - m.guest))
                } else {
                    Translation::Denied
                }
            }
            _ => Translation::Unmapped,
        }
    }
    /// Whether the partition was given this device, with which access.
    pub fn grant(&self, device: PciAddress) -> Access {
        if self.devices.binary_search(&device).is_ok() {
            Access::DEVICE
        } else {
            Access::NONE
        }
    }
}
