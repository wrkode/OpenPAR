// SPDX-License-Identifier: Apache-2.0
//! Bounded parsers for the firmware tables that discovery reads, shared by the
//! Linux path (`openpar-capture`) and the UEFI path (`openpar-probe`).
//!
//! Every function takes bytes and nothing else: no I/O, no allocation, no
//! unsafe code, and no knowledge of where the bytes came from. Each table is
//! checked for its signature, length and checksum before anything in it is
//! read, and every entry for its length before its fields are. A table that
//! fails a check is reported with the kind of failure and never read in part.
//! Entries are handed to a visitor in the order of the table, so the caller
//! decides what to keep and how much room it has.
#![no_std]
#![forbid(unsafe_code)]

/// Why a table was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes than the header or an entry says.
    Truncated,
    /// A length below the least that the format allows, or one that does not
    /// divide into whole entries.
    Length,
    /// The bytes do not add up to zero.
    Checksum,
    /// Another table than the one asked for.
    Signature,
    /// An entry whose fields contradict the format, such as a range that ends
    /// before it starts.
    Entry,
}

impl Error {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Truncated => "truncated",
            Self::Length => "invalid-length",
            Self::Checksum => "invalid-checksum",
            Self::Signature => "wrong-signature",
            Self::Entry => "invalid-entry",
        }
    }
}

/// A little-endian number of `bytes` bytes at `at`, if all of it is there.
pub fn word(data: &[u8], at: usize, bytes: usize) -> Option<u64> {
    let part = data.get(at..at.checked_add(bytes)?)?;
    Some(part.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
}

fn need(data: &[u8], at: usize, bytes: usize) -> Result<u64, Error> {
    word(data, at, bytes).ok_or(Error::Truncated)
}

fn sums_to_zero(data: &[u8]) -> bool {
    data.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
}

/// The length that a table's header states, so that a reader knows how much
/// to map before checking it. Nothing else of the header is trusted yet.
pub fn stated_length(header: &[u8]) -> Result<usize, Error> {
    let length = need(header, 4, 4)?;
    usize::try_from(length).map_err(|_| Error::Length)
}

/// The whole table, if signature, length and checksum are right and it is at
/// least `least` bytes long. Bytes after the stated length are ignored.
pub fn checked<'d>(data: &'d [u8], signature: &[u8; 4], least: usize) -> Result<&'d [u8], Error> {
    if data.len() < 8 {
        return Err(Error::Truncated);
    }
    if &data[..4] != signature {
        return Err(Error::Signature);
    }
    let length = stated_length(data)?;
    if length < least.max(36) {
        return Err(Error::Length);
    }
    let data = data.get(..length).ok_or(Error::Truncated)?;
    if !sums_to_zero(data) {
        return Err(Error::Checksum);
    }
    Ok(data)
}

/// The signature of a table, if it has one.
pub fn signature(data: &[u8]) -> Option<[u8; 4]> {
    data.get(..4)?.try_into().ok()
}

/// Where the root tables are, from the Root System Description Pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rsdp {
    pub revision: u8,
    pub rsdt: u32,
    /// From revision 2, when the extended part is checked.
    pub xsdt: Option<u64>,
}

/// Reads the RSDP: 20 bytes with a checksum, and from revision 2 an extended
/// part with a length and a checksum of its own.
pub fn rsdp(data: &[u8]) -> Result<Rsdp, Error> {
    let first = data.get(..20).ok_or(Error::Truncated)?;
    if &first[..8] != b"RSD PTR " {
        return Err(Error::Signature);
    }
    if !sums_to_zero(first) {
        return Err(Error::Checksum);
    }
    let revision = first[15];
    let rsdt = need(first, 16, 4)? as u32;
    if revision < 2 {
        return Ok(Rsdp {
            revision,
            rsdt,
            xsdt: None,
        });
    }
    let length = usize::try_from(need(data, 20, 4)?).map_err(|_| Error::Length)?;
    if length < 36 {
        return Err(Error::Length);
    }
    let all = data.get(..length).ok_or(Error::Truncated)?;
    if !sums_to_zero(all) {
        return Err(Error::Checksum);
    }
    Ok(Rsdp {
        revision,
        rsdt,
        xsdt: Some(need(all, 24, 8)?),
    })
}

/// Addresses of the tables that an RSDT (four bytes each) or an XSDT (eight
/// bytes each) lists, in order.
pub fn root_entries(data: &[u8], visit: &mut dyn FnMut(u64)) -> Result<(), Error> {
    let (data, size) = match signature(data) {
        Some(s) if &s == b"XSDT" => (checked(data, b"XSDT", 36)?, 8),
        Some(s) if &s == b"RSDT" => (checked(data, b"RSDT", 36)?, 4),
        Some(_) => return Err(Error::Signature),
        None => return Err(Error::Truncated),
    };
    let entries = data[36..].chunks_exact(size);
    if !entries.remainder().is_empty() {
        return Err(Error::Length);
    }
    for e in entries {
        visit(need(e, 0, size)?);
    }
    Ok(())
}

/// One entry of the MADT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MadtEntry {
    /// A local APIC (kind 0) or local x2APIC (kind 9).
    Processor {
        apic: u32,
        /// Firmware enabled it.
        enabled: bool,
        /// Not enabled, but could be brought online.
        online_capable: bool,
        x2apic: bool,
    },
    /// Interrupt controllers and everything else, by kind.
    Other { kind: u8 },
}

/// The entries of the MADT, after its 44-byte header.
pub fn madt(data: &[u8], visit: &mut dyn FnMut(MadtEntry)) -> Result<(), Error> {
    let data = checked(data, b"APIC", 44)?;
    let mut at = 44;
    while at < data.len() {
        let kind = need(data, at, 1)? as u8;
        let length = need(data, at + 1, 1)? as usize;
        if length < 2 {
            return Err(Error::Length);
        }
        let entry = data.get(at..at + length).ok_or(Error::Truncated)?;
        at += length;
        let (apic, flags, x2apic) = match kind {
            0 => (need(entry, 3, 1)? as u32, need(entry, 4, 4)?, false),
            9 => (need(entry, 4, 4)? as u32, need(entry, 8, 4)?, true),
            _ => {
                visit(MadtEntry::Other { kind });
                continue;
            }
        };
        visit(MadtEntry::Processor {
            apic,
            enabled: flags & 1 != 0,
            online_capable: flags & 2 != 0,
            x2apic,
        });
    }
    Ok(())
}

/// Where configuration space of a range of buses is, from the MCFG table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Window {
    pub segment: u64,
    pub first: u64,
    pub last: u64,
    pub base: u64,
}

/// The windows of the MCFG table, in its order. A window whose last bus is
/// below its first is an invalid entry.
pub fn mcfg(data: &[u8], visit: &mut dyn FnMut(Window)) -> Result<(), Error> {
    let data = checked(data, b"MCFG", 44)?;
    let entries = data[44..].chunks_exact(16);
    if !entries.remainder().is_empty() {
        return Err(Error::Length);
    }
    for e in entries {
        let w = Window {
            base: need(e, 0, 8)?,
            segment: need(e, 8, 2)?,
            first: need(e, 10, 1)?,
            last: need(e, 11, 1)?,
        };
        if w.first > w.last {
            return Err(Error::Entry);
        }
        visit(w);
    }
    Ok(())
}

/// One entry of the SRAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SratEntry {
    /// Kind 0 (APIC) or 2 (x2APIC).
    Processor {
        apic: u32,
        domain: u32,
        enabled: bool,
    },
    /// Kind 1. `end` is exclusive.
    Memory {
        start: u64,
        end: u64,
        domain: u32,
        enabled: bool,
        hot_pluggable: bool,
    },
    Other {
        kind: u8,
    },
}

/// The entries of the SRAT, after its 48-byte header.
pub fn srat(data: &[u8], visit: &mut dyn FnMut(SratEntry)) -> Result<(), Error> {
    let data = checked(data, b"SRAT", 48)?;
    let mut at = 48;
    while at < data.len() {
        let kind = need(data, at, 1)? as u8;
        let length = need(data, at + 1, 1)? as usize;
        if length < 2 {
            return Err(Error::Length);
        }
        let e = data.get(at..at + length).ok_or(Error::Truncated)?;
        at += length;
        match kind {
            0 => {
                let low = need(e, 2, 1)?;
                let high = need(e, 9, 3)?;
                visit(SratEntry::Processor {
                    apic: need(e, 3, 1)? as u32,
                    domain: (low | high << 8) as u32,
                    enabled: need(e, 4, 4)? & 1 != 0,
                });
            }
            1 => {
                let start = need(e, 8, 8)?;
                let length = need(e, 16, 8)?;
                let end = start.checked_add(length).ok_or(Error::Entry)?;
                let flags = need(e, 28, 4)?;
                visit(SratEntry::Memory {
                    start,
                    end,
                    domain: need(e, 2, 4)? as u32,
                    enabled: flags & 1 != 0,
                    hot_pluggable: flags & 2 != 0,
                });
            }
            2 => visit(SratEntry::Processor {
                apic: need(e, 8, 4)? as u32,
                domain: need(e, 4, 4)? as u32,
                enabled: need(e, 12, 4)? & 1 != 0,
            }),
            _ => visit(SratEntry::Other { kind }),
        }
    }
    Ok(())
}

/// The number of localities that the SLIT describes, and whether its matrix
/// is all there.
pub fn slit(data: &[u8]) -> Result<u64, Error> {
    let data = checked(data, b"SLIT", 44)?;
    let n = need(data, 36, 8)?;
    let cells = n.checked_mul(n).ok_or(Error::Length)?;
    if (data.len() - 44) as u64 != cells {
        return Err(Error::Length);
    }
    Ok(n)
}

/// What the DMAR table's header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarHeader {
    /// Firmware says that interrupt remapping is supported.
    pub interrupt_remapping: bool,
    pub x2apic_opt_out: bool,
}

/// One remapping structure of the DMAR table. `scopes` are the raw device
/// scopes, for [`scopes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarEntry<'d> {
    /// Kind 0, a remapping unit (DRHD).
    Unit {
        base: u64,
        segment: u64,
        /// Serves every device of the segment that no other unit names.
        include_all: bool,
        scopes: &'d [u8],
    },
    /// Kind 1, memory that firmware uses for DMA (RMRR). `limit` is inclusive.
    Region {
        segment: u64,
        base: u64,
        limit: u64,
        scopes: &'d [u8],
    },
    Other {
        kind: u16,
    },
}

/// The remapping structures of the DMAR table, after its 48-byte header.
pub fn dmar<'d>(data: &'d [u8], visit: &mut dyn FnMut(DmarEntry<'d>)) -> Result<DmarHeader, Error> {
    let data = checked(data, b"DMAR", 48)?;
    let header = DmarHeader {
        interrupt_remapping: data[37] & 1 != 0,
        x2apic_opt_out: data[37] & 2 != 0,
    };
    let mut at = 48;
    while at < data.len() {
        let kind = need(data, at, 2)? as u16;
        let length = need(data, at + 2, 2)? as usize;
        let body = data.get(at..at + length).ok_or(Error::Truncated)?;
        if length < 4 {
            return Err(Error::Length);
        }
        at += length;
        match kind {
            0 => visit(DmarEntry::Unit {
                include_all: need(body, 4, 1)? & 1 != 0,
                segment: need(body, 6, 2)?,
                base: need(body, 8, 8)?,
                scopes: body.get(16..).ok_or(Error::Truncated)?,
            }),
            1 => {
                let (base, limit) = (need(body, 8, 8)?, need(body, 16, 8)?);
                if base > limit {
                    return Err(Error::Entry);
                }
                visit(DmarEntry::Region {
                    segment: need(body, 6, 2)?,
                    base,
                    limit,
                    scopes: body.get(24..).ok_or(Error::Truncated)?,
                });
            }
            _ => visit(DmarEntry::Other { kind }),
        }
    }
    Ok(header)
}

/// One device scope of a DMAR structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope<'d> {
    /// 1 an endpoint, 2 a bridge with everything below it, others interrupt
    /// controllers and timers.
    pub kind: u8,
    pub bus: u8,
    /// Pairs of device and function, from the start bus down.
    pub path: &'d [u8],
}

impl Scope<'_> {
    /// The device and function of each step of the path.
    pub fn steps(&self) -> impl Iterator<Item = (u8, u8)> + '_ {
        self.path.chunks_exact(2).map(|p| (p[0], p[1]))
    }
}

/// The device scopes in the bytes of one structure.
pub fn scopes<'d>(data: &'d [u8], visit: &mut dyn FnMut(Scope<'d>)) -> Result<(), Error> {
    let mut at = 0;
    while at < data.len() {
        let kind = need(data, at, 1)? as u8;
        let length = need(data, at + 1, 1)? as usize;
        let entry = data.get(at..at + length).ok_or(Error::Truncated)?;
        if length < 8 || length % 2 != 0 {
            return Err(Error::Length);
        }
        at += length;
        visit(Scope {
            kind,
            bus: entry[5],
            path: &entry[6..],
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
