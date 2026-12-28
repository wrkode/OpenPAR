// SPDX-License-Identifier: Apache-2.0
//! Guest image requirements and placement (execution contracts, section 4).
//!
//! An image is described by the numbers a boot stage reads from the kernel's
//! boot-protocol header and from the manifest. [`place`] either refuses it
//! with the first requirement it breaks, in a fixed order, or places the
//! boot-parameters page, the command line, the kernel and the initial RAM disk
//! in the guest layout, first fit in address order, disjoint, above the low
//! 1 MiB. Placement is a check of the image against the layout; it never
//! decides ownership.
use crate::layout::Range;

pub const PAGE: u64 = 4096;
/// Nothing is placed below 1 MiB.
pub const LOW: u64 = 1 << 20;
/// The oldest boot-protocol version with the 64-bit entry (boot protocol 2.12).
pub const PROTOCOL: u16 = 0x020c;

/// What a boot stage knows about a guest image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Image {
    pub protocol: u16,
    /// The kernel declares the 64-bit entry.
    pub kernel_64: bool,
    pub relocatable: bool,
    /// Where a non-relocatable kernel must be loaded.
    pub preferred: u64,
    pub kernel_bytes: u64,
    /// Kernel alignment; a power of two, at least a page.
    pub kernel_align: u64,
    /// 0 for no initial RAM disk.
    pub initrd_bytes: u64,
    /// The initial RAM disk must end at or below this guest address.
    pub initrd_max: u64,
    /// With its terminating NUL.
    pub cmdline_bytes: u64,
    pub cmdline_max: u64,
    /// A NUL before the end of the command line.
    pub cmdline_nul_inside: bool,
    /// Memory the image needs beyond what is placed.
    pub min_memory: u64,
    pub processors: u32,
    pub devices: u32,
}

/// The first requirement an image breaks, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refusal {
    /// I1: protocol older than [`PROTOCOL`].
    Protocol,
    /// I1: no 64-bit entry.
    Entry,
    /// I7: the image needs a device.
    Devices,
    /// I5: no processor, or more than the partition's cores.
    Processors,
    /// I4: longer than the kernel allows, or empty.
    CommandLineLength,
    /// I4: a NUL before the end.
    CommandLineContent,
    /// I3: an alignment that is not a power of two of at least a page.
    Alignment,
    /// I6: the memory is smaller than the minimum plus what is placed.
    Memory,
    /// I2: a non-relocatable kernel whose address is not usable.
    Preferred,
    /// I3: an object does not fit.
    Fit(Object),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Object {
    Parameters,
    CommandLine,
    Kernel,
    InitialRamDisk,
}

/// Guest addresses of the placed objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub parameters: u64,
    pub command_line: u64,
    pub kernel: u64,
    pub initial_ram_disk: Option<u64>,
}

const fn align_up(x: u64, align: u64) -> Option<u64> {
    match x.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

/// The lowest address at or above `cursor`, aligned, where `bytes` fit
/// inside one range and end at or below `limit`.
fn fit(ranges: &[Range], cursor: u64, bytes: u64, align: u64, limit: u64) -> Option<u64> {
    for r in ranges {
        let from = if cursor > r.guest { cursor } else { r.guest };
        let Some(start) = align_up(from, align) else {
            continue;
        };
        if r.contains(start, bytes) && start.checked_add(bytes).is_some_and(|e| e <= limit) {
            return Some(start);
        }
    }
    None
}

/// Checks `image` against a partition with `cores` cores and the guest
/// layout `ranges`, and places it.
pub fn place(image: &Image, ranges: &[Range], cores: u32) -> Result<Placement, Refusal> {
    if image.protocol < PROTOCOL {
        return Err(Refusal::Protocol);
    }
    if !image.kernel_64 {
        return Err(Refusal::Entry);
    }
    if image.devices > 0 {
        return Err(Refusal::Devices);
    }
    if image.processors == 0 || image.processors > cores {
        return Err(Refusal::Processors);
    }
    if image.cmdline_bytes == 0 || image.cmdline_bytes > image.cmdline_max {
        return Err(Refusal::CommandLineLength);
    }
    if image.cmdline_nul_inside {
        return Err(Refusal::CommandLineContent);
    }
    if !image.kernel_align.is_power_of_two() || image.kernel_align < PAGE {
        return Err(Refusal::Alignment);
    }
    let total = ranges.iter().fold(0u64, |t, r| t.saturating_add(r.bytes));
    let need = PAGE
        .saturating_add(image.cmdline_bytes)
        .saturating_add(image.kernel_bytes)
        .saturating_add(image.initrd_bytes)
        .saturating_add(image.min_memory);
    if total < need {
        return Err(Refusal::Memory);
    }
    let parameters =
        fit(ranges, LOW, PAGE, PAGE, u64::MAX).ok_or(Refusal::Fit(Object::Parameters))?;
    let command_line = fit(
        ranges,
        parameters + PAGE,
        image.cmdline_bytes,
        PAGE,
        u64::MAX,
    )
    .ok_or(Refusal::Fit(Object::CommandLine))?;
    let after_line = command_line + image.cmdline_bytes;
    let kernel = if image.relocatable {
        fit(
            ranges,
            after_line,
            image.kernel_bytes,
            image.kernel_align,
            u64::MAX,
        )
        .ok_or(Refusal::Fit(Object::Kernel))?
    } else {
        let p = image.preferred;
        let usable = p % image.kernel_align == 0
            && p >= after_line
            && ranges.iter().any(|r| r.contains(p, image.kernel_bytes));
        if !usable {
            return Err(Refusal::Preferred);
        }
        p
    };
    let initial_ram_disk = if image.initrd_bytes == 0 {
        None
    } else {
        Some(
            fit(
                ranges,
                kernel + image.kernel_bytes,
                image.initrd_bytes,
                PAGE,
                image.initrd_max,
            )
            .ok_or(Refusal::Fit(Object::InitialRamDisk))?,
        )
    };
    Ok(Placement {
        parameters,
        command_line,
        kernel,
        initial_ram_disk,
    })
}

/// Whether a placement keeps every object inside one range, disjoint, in
/// order, above [`LOW`], aligned: what any correct placement must satisfy.
pub fn sound(image: &Image, ranges: &[Range], p: &Placement) -> bool {
    let objects = [
        (p.parameters, PAGE, PAGE),
        (p.command_line, image.cmdline_bytes, PAGE),
        (p.kernel, image.kernel_bytes, image.kernel_align),
    ];
    let mut previous_end = LOW;
    for (start, bytes, align) in objects {
        if start < previous_end
            || start % align != 0
            || !ranges.iter().any(|r| r.contains(start, bytes))
        {
            return false;
        }
        previous_end = start + bytes;
    }
    match p.initial_ram_disk {
        None => image.initrd_bytes == 0,
        Some(start) => {
            start >= previous_end
                && start % PAGE == 0
                && ranges.iter().any(|r| r.contains(start, image.initrd_bytes))
                && start + image.initrd_bytes <= image.initrd_max
        }
    }
}
