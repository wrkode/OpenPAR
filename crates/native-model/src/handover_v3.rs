// SPDX-License-Identifier: Apache-2.0
//! Handover contract **version 3**. Safe, host-side, defined before
//! any privileged code.
//!
//! Version 3 is a complete version 2 block, unchanged and checked exactly as
//! before ([`crate::handover_v2::decode`]), followed by a **processor
//! table**: every processor the platform reported before the exit, with its
//! APIC ID, its core and socket in the inventory, and whether it is
//! available. Ownership is not repeated: a processor belongs to whoever holds
//! its core in the version 2 part (the monitor, a partition, or nobody), so
//! the table cannot contradict the plan's ownership without failing a check
//! below. The bootstrap processor is named by APIC ID as well as by core.
//!
//! Layout: magic `OPARHND3`, version 3, the length of the inner version 2
//! block, the inner block (with its own digest), the bootstrap processor's
//! APIC ID, the count, the entries (APIC ID, core, socket, state), and a
//! SHA-256 of everything before it. Version 1 and version 2 blocks, and any
//! other version, are refused as unsupported versions. The checks of
//! the processor table are allocation-free.
use crate::handover_v2::{self as v2, Expect};
use alloc::vec::Vec;
use openpar_digest::Digest;

pub const VERSION: u16 = 3;
pub const MAGIC: &[u8; 8] = b"OPARHND3";
/// At most this many processors.
pub const PROCESSORS: u32 = 256;
/// The core and socket of a processor the platform reported but which is not
/// available (not enabled): unknown.
pub const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Enabled in the platform's table and listed in the inventory.
    Enabled,
    /// Reported but not enabled (for example online-capable, absent): never
    /// started, owned by nobody.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Processor {
    pub apic: u32,
    pub core: u32,
    pub socket: u32,
    pub state: State,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub base: v2::Block,
    pub bsp_apic: u32,
    pub processors: Vec<Processor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    /// Version 1, version 2, or any version but 3.
    Version,
    Truncated,
    Trailing,
    Digest,
    Value,
    /// The inner version 2 block failed decoding, a check or the binding.
    Inner(v2::Error),
    /// No processor, or more than [`PROCESSORS`].
    Count,
    /// One APIC ID listed twice: contradictory identities.
    Duplicate,
    /// An unavailable processor with a core or socket, or an enabled one
    /// without; or the processors of one core on different sockets.
    Contradictory,
    /// A core held by the monitor or a partition without an enabled
    /// processor: ownership that cannot be carried out.
    Missing,
    /// No enabled processor with the bootstrap APIC ID, or not on the
    /// bootstrap core of the inner block.
    Bootstrap,
    /// An enabled processor whose APIC ID is 255 or more. The monitor signals
    /// processors through the 8-bit destination of the xAPIC, where 255 is
    /// the broadcast and larger values do not fit. Refused until
    /// x2APIC operation is specified and has run.
    Unaddressable,
}

/// Prepares a version 3 block from a version 2 block and the processors.
pub fn prepare(base: v2::Block, bsp_apic: u32, mut processors: Vec<Processor>) -> Block {
    processors.sort_by_key(|p| p.apic);
    Block {
        base,
        bsp_apic,
        processors,
    }
}

pub fn encode(b: &Block) -> Vec<u8> {
    let inner = v2::encode(&b.base);
    let mut w = Vec::with_capacity(inner.len() + 64 + 13 * b.processors.len());
    w.extend_from_slice(MAGIC);
    w.extend_from_slice(&VERSION.to_le_bytes());
    w.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    w.extend_from_slice(&inner);
    w.extend_from_slice(&b.bsp_apic.to_le_bytes());
    w.extend_from_slice(&(b.processors.len() as u32).to_le_bytes());
    for p in &b.processors {
        w.extend_from_slice(&p.apic.to_le_bytes());
        w.extend_from_slice(&p.core.to_le_bytes());
        w.extend_from_slice(&p.socket.to_le_bytes());
        w.push(match p.state {
            State::Enabled => 0,
            State::Unavailable => 1,
        });
    }
    let digest = Digest::of(&w);
    w.extend_from_slice(&digest.0);
    w
}

fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    let s = bytes.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decodes and checks, as the monitor does: layout, version, digest, the
/// inner version 2 block (all its checks and its binding), then [`check`].
pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Block, Error> {
    let magic = bytes.get(..8).ok_or(Error::Truncated)?;
    if magic == b"OPARHND1" || magic == v2::MAGIC {
        return Err(Error::Version);
    }
    if magic != MAGIC {
        return Err(Error::BadMagic);
    }
    let version = bytes.get(8..10).ok_or(Error::Truncated)?;
    if u16::from_le_bytes([version[0], version[1]]) != VERSION {
        return Err(Error::Version);
    }
    let body = bytes.len().checked_sub(32).ok_or(Error::Truncated)?;
    if body < 14 {
        return Err(Error::Truncated);
    }
    if Digest::of(&bytes[..body]).0[..] != bytes[body..] {
        return Err(Error::Digest);
    }
    let bytes = &bytes[..body];
    let inner_length = word(bytes, 10)? as usize;
    let inner_end = 14usize.checked_add(inner_length).ok_or(Error::Truncated)?;
    let inner = bytes.get(14..inner_end).ok_or(Error::Truncated)?;
    let base = v2::decode(inner, expect).map_err(Error::Inner)?;
    let bsp_apic = word(bytes, inner_end)?;
    let count = word(bytes, inner_end + 4)?;
    if count == 0 || count > PROCESSORS {
        return Err(Error::Count);
    }
    let table = inner_end + 8;
    let end = table + 13 * count as usize;
    if bytes.len() < end {
        return Err(Error::Truncated);
    }
    if bytes.len() > end {
        return Err(Error::Trailing);
    }
    let mut processors = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let at = table + 13 * i;
        processors.push(Processor {
            apic: word(bytes, at)?,
            core: word(bytes, at + 4)?,
            socket: word(bytes, at + 8)?,
            state: match bytes[at + 12] {
                0 => State::Enabled,
                1 => State::Unavailable,
                _ => return Err(Error::Value),
            },
        });
    }
    let b = Block {
        base,
        bsp_apic,
        processors,
    };
    check(&b)?;
    Ok(b)
}

/// Whether some holder of the inner block holds `core`.
pub fn held(base: &v2::Block, core: u32) -> bool {
    base.cores.contains(&core)
}

/// The broadcast destination of the xAPIC's 8-bit destination field.
pub const XAPIC_BROADCAST: u32 = 255;

/// The checks of the processor table against the inner block. Allocation-free.
pub fn check(b: &Block) -> Result<(), Error> {
    let ps = &b.processors;
    if ps.is_empty() || ps.len() > PROCESSORS as usize {
        return Err(Error::Count);
    }
    for (i, p) in ps.iter().enumerate() {
        if ps[i + 1..].iter().any(|q| q.apic == p.apic) {
            return Err(Error::Duplicate);
        }
        if p.state == State::Enabled && p.apic >= XAPIC_BROADCAST {
            return Err(Error::Unaddressable);
        }
        let known = p.core != NONE && p.socket != NONE;
        let unknown = p.core == NONE && p.socket == NONE;
        match p.state {
            State::Enabled if !known => return Err(Error::Contradictory),
            State::Unavailable if !unknown => return Err(Error::Contradictory),
            _ => {}
        }
        if p.state == State::Enabled
            && ps
                .iter()
                .any(|q| q.state == State::Enabled && q.core == p.core && q.socket != p.socket)
        {
            return Err(Error::Contradictory);
        }
    }
    for &core in &b.base.cores {
        if !ps
            .iter()
            .any(|p| p.state == State::Enabled && p.core == core)
        {
            return Err(Error::Missing);
        }
    }
    let bsp = ps
        .iter()
        .find(|p| p.apic == b.bsp_apic && p.state == State::Enabled);
    if bsp.is_none_or(|p| p.core != b.base.bsp) {
        return Err(Error::Bootstrap);
    }
    Ok(())
}
