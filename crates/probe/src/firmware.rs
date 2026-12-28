// SPDX-License-Identifier: Apache-2.0
//! The firmware interface of the probe: every UEFI call and every `unsafe`
//! operation of the probe is in this file
//! (docs/architecture/privileged-boundaries.md). It reads and copies; all interpretation is in the safe library (`discover.rs`).
//!
//! What it does, and nothing else:
//! - prints to the firmware console, which OVMF copies to the serial port;
//! - allocates one block of pages as its working memory, and frees it;
//! - reads the memory map, the configuration table list, the firmware vendor;
//! - copies ACPI tables out of memory that the memory map describes;
//! - runs CPUID on the bootstrap processor;
//! - reads PCI configuration space through the Root Bridge I/O protocol, and
//!   counts the handles of the PCI I/O protocol;
//! - writes one new file, `FACTS.TXT`, to the one volume that holds the
//!   marker file `OPENPAR.EVI`, and only if that file does not exist yet.
//!
//! It starts no processor, writes no device register or configuration space,
//! sizes no BAR, binds or connects no driver, sets no variable, does not end
//! boot services, does not reset the platform, and leaves the watchdog as
//! firmware set it. It returns to firmware when done.
//!
//! Every `unsafe` block says why it is sound. The inventory of them is in
//! docs/architecture/privileged-boundaries.md.
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::ptr;
use openpar_probe::discover::{
    self, bus_range, Acpi, Answer, Cpuid, Fetch, Function, Observations, Out, Pci, Region, Root,
    Scratch, Table, LIMITS,
};
use openpar_probe::{check_map, check_synthetic, Descriptor};

pub type Status = usize;
pub const SUCCESS: Status = 0;
const ERROR_BIT: Status = 1 << (usize::BITS - 1);
pub const FAILED: Status = ERROR_BIT | 1;
const NOT_FOUND: Status = ERROR_BIT | 14;
const NO_MEDIA: Status = ERROR_BIT | 12;

type Handle = *mut c_void;

/// An EFI_GUID in memory order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid([u8; 16]);

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    let a = a.to_le_bytes();
    let (b, c) = (b.to_le_bytes(), c.to_le_bytes());
    Guid([
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ])
}

const ACPI_20: Guid = guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const ACPI_10: Guid = guid(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const SMBIOS: Guid = guid(
    0xeb9d_2d31,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const SMBIOS3: Guid = guid(
    0xf2fd_1544,
    0x9794,
    0x4a2c,
    [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);
const ROOT_BRIDGE_IO: Guid = guid(
    0x2f70_7ebb,
    0x4a1a,
    0x11d4,
    [0x9a, 0x38, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const PCI_IO: Guid = guid(
    0x4cf5_b200,
    0x68b8,
    0x4ca5,
    [0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a],
);
const SIMPLE_FILE_SYSTEM: Guid = guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

// Layouts follow the UEFI specification 2.10, 64-bit. Only the members in use
// are typed; the others are placeholders that keep the offsets right.
#[repr(C)]
struct Header([u64; 3]);

#[repr(C)]
struct TextOutput {
    reset: usize,
    output_string: unsafe extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
}

#[repr(C)]
struct BootServices {
    header: Header,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free_pages: unsafe extern "efiapi" fn(u64, usize) -> Status,
    get_memory_map: unsafe extern "efiapi" fn(
        *mut usize,
        *mut c_void,
        *mut usize,
        *mut usize,
        *mut u32,
    ) -> Status,
    allocate_pool: usize,
    free_pool: unsafe extern "efiapi" fn(*mut c_void) -> Status,
    events_and_interfaces: [usize; 9],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    to_open_protocol: [usize; 19],
    locate_handle_buffer: unsafe extern "efiapi" fn(
        u32,
        *const Guid,
        *const c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
}

#[repr(C)]
struct ConfigurationEntry {
    guid: Guid,
    table: *const c_void,
}

#[repr(C)]
pub struct SystemTable {
    header: Header,
    vendor: *const u16,
    revision: u32,
    console_in_handle: usize,
    console_in: usize,
    console_out_handle: usize,
    console_out: *mut TextOutput,
    standard_error_handle: usize,
    standard_error: usize,
    runtime: usize,
    boot: *const BootServices,
    entries: usize,
    configuration: *const ConfigurationEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawDescriptor {
    kind: u32,
    start: u64,
    virtual_start: u64,
    pages: u64,
    attributes: u64,
}

type PciAccess =
    unsafe extern "efiapi" fn(*mut RootBridgeIo, u32, u64, usize, *mut c_void) -> Status;

#[repr(C)]
struct RootBridgeIo {
    parent: Handle,
    poll_mem: usize,
    poll_io: usize,
    mem: [usize; 2],
    io: [usize; 2],
    pci_read: PciAccess,
    pci_write: usize,
    copy_mem: usize,
    map: usize,
    unmap: usize,
    allocate_buffer: usize,
    free_buffer: usize,
    flush: usize,
    get_attributes: usize,
    set_attributes: usize,
    configuration: unsafe extern "efiapi" fn(*mut RootBridgeIo, *mut *mut c_void) -> Status,
    segment: u32,
}

#[repr(C)]
struct FileSystem {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut FileSystem, *mut *mut File) -> Status,
}

#[repr(C)]
struct File {
    revision: u64,
    open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> Status,
    close: unsafe extern "efiapi" fn(*mut File) -> Status,
    delete: usize,
    read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut c_void) -> Status,
    write: unsafe extern "efiapi" fn(*mut File, *mut usize, *const c_void) -> Status,
    get_position: usize,
    set_position: usize,
    get_info: usize,
    set_info: usize,
    flush: unsafe extern "efiapi" fn(*mut File) -> Status,
}

/// The firmware console. OVMF copies it to the serial port. At most `LINES`
/// lines are written, so a fault cannot flood the log.
pub struct Console {
    out: *mut TextOutput,
    lines: u32,
}

const LINES: u32 = 400;

impl Console {
    pub fn new(table: &SystemTable) -> Self {
        Console {
            out: table.console_out,
            lines: 0,
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut units = [0u16; 64];
        let mut used = 0;
        let out = self.out;
        let send = |units: &mut [u16; 64], used: &mut usize| {
            units[*used] = 0;
            *used = 0;
            // SAFETY: the pointer came from the system table while boot
            // services are active. The buffer is terminated and the firmware
            // only reads it during the call.
            let status = unsafe { ((*out).output_string)(out, units.as_ptr()) };
            if status == SUCCESS {
                Ok(())
            } else {
                Err(fmt::Error)
            }
        };
        for c in text.chars() {
            if c == '\n' {
                self.lines += 1;
            }
            if self.lines > LINES {
                return Ok(());
            }
            if used + 2 >= units.len() {
                send(&mut units, &mut used)?;
            }
            if c == '\n' {
                units[used] = '\r' as u16;
                used += 1;
            }
            units[used] = if c.is_ascii() { c as u16 } else { '?' as u16 };
            used += 1;
        }
        send(&mut units, &mut used)
    }
}

/// Types whose every bit pattern, all zeros included, is a valid value, so a
/// slice of them may be made from zeroed memory.
///
/// # Safety
/// Only for types made of integers and such types.
unsafe trait Plain: Copy {}
// SAFETY: integers, and structures of integers only.
unsafe impl Plain for u8 {}
unsafe impl Plain for u32 {} // SAFETY: an integer.
unsafe impl Plain for Region {} // SAFETY: a structure of integer fields only.
unsafe impl Plain for Function {} // SAFETY: a structure of integer fields only.
unsafe impl Plain for Root {} // SAFETY: a structure of integer fields only.

/// The working memory: one block of pages from firmware, freed at the end.
struct Arena {
    base: u64,
    pages: usize,
}

/// The working memory budget, and the design objective of docs/specifications/firmware-discovery.md.
pub const ARENA_BYTES: usize = 8 << 20;

impl Arena {
    fn new(boot: &BootServices) -> Option<Arena> {
        let pages = ARENA_BYTES / 4096;
        let mut base = 0u64;
        // SAFETY: boot services are active; AllocateAnyPages (0) of
        // EfiLoaderData (2) writes the address of `pages` new pages to `base`.
        let status = unsafe { (boot.allocate_pages)(0, 2, pages, &mut base) };
        (status == SUCCESS && base != 0).then_some(Arena { base, pages })
    }

    /// All of it, zeroed, for as long as the arena is borrowed.
    fn bytes(&mut self) -> &mut [u8] {
        let length = self.pages * 4096;
        // SAFETY: the pages that firmware allocated to this program in `new`,
        // which nothing else uses, and which stay allocated until `free`
        // takes the arena by value, after this borrow has ended.
        unsafe {
            ptr::write_bytes(self.base as *mut u8, 0, length);
            core::slice::from_raw_parts_mut(self.base as *mut u8, length)
        }
    }

    fn free(self, boot: &BootServices) {
        // SAFETY: the same pages that `new` allocated; nothing uses them now.
        let _ = unsafe { (boot.free_pages)(self.base, self.pages) };
    }
}

/// Hands out pieces of the arena, each once, and records what each took.
struct Carver<'a> {
    rest: &'a mut [u8],
    used: usize,
    uses: [(&'static str, usize); 12],
    count: usize,
}

impl<'a> Carver<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Carver {
            rest: bytes,
            used: 0,
            uses: [("", 0); 12],
            count: 0,
        }
    }

    fn take<T: Plain>(&mut self, what: &'static str, n: usize) -> Option<&'a mut [T]> {
        let align = core::mem::align_of::<T>();
        let padding = (align - self.rest.as_ptr() as usize % align) % align;
        let bytes = n.checked_mul(core::mem::size_of::<T>())?;
        if padding.checked_add(bytes)? > self.rest.len() || self.count == self.uses.len() {
            return None;
        }
        let rest = core::mem::take(&mut self.rest);
        let (_, rest) = rest.split_at_mut(padding);
        let (head, tail) = rest.split_at_mut(bytes);
        self.rest = tail;
        self.used += padding + bytes;
        self.uses[self.count] = (what, bytes);
        self.count += 1;
        // SAFETY: `head` is exactly n elements of T long, aligned for T, and
        // zeroed, which is a valid T (`Plain`). It is borrowed exclusively for
        // 'a, like the arena that it comes from.
        Some(unsafe { core::slice::from_raw_parts_mut(head.as_mut_ptr().cast::<T>(), n) })
    }
}

/// Whether [address, address + length) lies in memory that the memory map
/// describes as readable, without a gap.
fn mapped(regions: &[Region], address: u64, length: usize) -> bool {
    let Some(end) = address.checked_add(length as u64) else {
        return false;
    };
    let mut at = address;
    while at < end {
        // Only memory that is RAM or holds firmware's tables: never device
        // ranges (11, 12), unusable (8), PAL code (13), persistent (14) or
        // unaccepted memory (15), where a read can have effects or fault.
        let next = regions.iter().find_map(|r| {
            let readable = matches!(r.kind, 0..=7 | 9 | 10);
            let stop = r.start.checked_add(r.pages.checked_mul(4096)?)?;
            (readable && r.start <= at && at < stop).then_some(stop)
        });
        match next {
            Some(stop) => at = stop,
            None => return false,
        }
    }
    address != 0
}

/// Copies firmware memory into `into`, byte by byte.
fn copy(regions: &[Region], address: u64, into: &mut [u8]) -> bool {
    if !mapped(regions, address, into.len()) {
        return false;
    }
    for (i, b) in into.iter_mut().enumerate() {
        // SAFETY: boot services map memory one to one, and `mapped` showed
        // that the whole range is of a type `mapped` accepts by the memory
        // map: RAM and firmware table memory, and also type 0, reserved
        //, and this program's own loader memory. Under OVMF every
        // such address reads without side effects; that it holds on other
        // firmware is not established. Volatile
        // reads, because firmware may change this memory (ACPI NVS) and no
        // reference to it is ever formed.
        *b = unsafe { ptr::read_volatile((address as usize + i) as *const u8) };
    }
    true
}

/// CPUID on this processor, the bootstrap processor.
fn cpuid() -> Cpuid {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::__cpuid_count;
        // SAFETY: every x86-64 processor has CPUID, and it only reads.
        #[allow(unused_unsafe)]
        let leaf = |a: u32, c: u32| unsafe { __cpuid_count(a, c) };
        let max = leaf(0, 0).eax;
        let vmx = leaf(1, 0).ecx & (1 << 5) != 0;
        let hybrid = max >= 7 && leaf(7, 0).edx & (1 << 15) != 0;
        // Leaf 0x1F, where it has levels, also names dies, modules and
        // tiles; leaf 0xB knows only threads and cores. In both, each level
        // gives the shift to the next one up, and the last one the shift to
        // the package. Level types: 1 thread, 2 core, 3 module, 4 tile, 5 die.
        let topology = if max >= 0x1f && leaf(0x1f, 0).ebx & 0xffff != 0 {
            0x1f
        } else {
            0xb
        };
        let (mut apic, mut smt, mut package, mut die) = (None, None, None, None);
        if max >= 0xb {
            let mut below = None;
            for sub in 0..8 {
                let r = leaf(topology, sub);
                let level = (r.ecx >> 8) & 0xff;
                if level == 0 {
                    break;
                }
                let shift = r.eax & 0x1f;
                apic = Some(r.edx);
                match level {
                    1 => smt = Some(shift),
                    5 => die = below.map(|low| (low, shift)),
                    _ => {}
                }
                below = Some(shift);
                package = Some(shift);
            }
        }
        Cpuid {
            vmx,
            hybrid,
            apic,
            smt_bits: smt,
            package_bits: package,
            die_bits: die,
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Cpuid::default()
    }
}

/// Handles of every instance of a protocol, in a pool that the caller frees.
/// Ok(None) when firmware has no instance; Err when the call failed, which
/// says nothing about whether one exists.
fn handles(boot: &BootServices, protocol: &Guid) -> Result<Option<(*mut Handle, usize)>, Status> {
    let (mut count, mut buffer) = (0usize, ptr::null_mut());
    // SAFETY: boot services are active; ByProtocol (2) with a GUID writes the
    // count and a pool of that many handles.
    let status =
        unsafe { (boot.locate_handle_buffer)(2, protocol, ptr::null(), &mut count, &mut buffer) };
    match status {
        SUCCESS if !buffer.is_null() => Ok(Some((buffer, count))),
        NOT_FOUND => Ok(None),
        SUCCESS => Err(FAILED),
        other => Err(other),
    }
}

fn interface<T>(boot: &BootServices, handle: Handle, protocol: &Guid) -> Option<*mut T> {
    let mut found = ptr::null_mut();
    // SAFETY: a handle from LocateHandleBuffer for the same protocol.
    let status = unsafe { (boot.handle_protocol)(handle, protocol, &mut found) };
    (status == SUCCESS && !found.is_null()).then_some(found.cast())
}

fn handle_at(buffer: *mut Handle, i: usize) -> Handle {
    // SAFETY: i is below the count that firmware returned with the buffer.
    unsafe { *buffer.add(i) }
}

fn free_pool(boot: &BootServices, buffer: *mut Handle) {
    // SAFETY: a pool that LocateHandleBuffer allocated, freed once.
    let _ = unsafe { (boot.free_pool)(buffer.cast()) };
}

/// One read of configuration space. None if firmware reports an error.
fn config(
    bridge: *mut RootBridgeIo,
    bus: u8,
    device: u8,
    function: u8,
    register: u8,
) -> Option<u32> {
    let address = u64::from(register)
        | u64::from(function) << 8
        | u64::from(device) << 16
        | u64::from(bus) << 24;
    let mut value = 0u32;
    // SAFETY: a protocol instance from HandleProtocol; width 2 is 32 bits,
    // count 1, and `value` holds exactly that. A configuration read changes
    // nothing under emulation; on a real bus some devices react to reads,
    // which is not excluded here.
    let status =
        unsafe { ((*bridge).pci_read)(bridge, 2, address, 1, (&mut value as *mut u32).cast()) };
    (status == SUCCESS).then_some(value)
}

fn scan_pci(
    boot: &BootServices,
    regions: &[Region],
    roots: &mut [Root],
    functions: &mut [Function],
    descriptors: &mut [u8],
) -> (Pci<'static>, usize, usize, u32, usize) {
    let mut pci = Pci::default();
    let (mut root_count, mut count, mut reads) = (0, 0, 0u32);
    let (buffer, n) = match handles(boot, &ROOT_BRIDGE_IO) {
        Ok(Some(found)) => found,
        Ok(None) => return (pci, 0, 0, 0, 0),
        // The protocol may well be there: the list of roots is unknown.
        Err(_) => {
            pci.protocol = true;
            pci.unknown_roots = 1;
            return (pci, 0, 0, 0, 0);
        }
    };
    pci.protocol = true;
    for i in 0..n {
        let Some(bridge) = interface::<RootBridgeIo>(boot, handle_at(buffer, i), &ROOT_BRIDGE_IO)
        else {
            pci.unknown_roots += 1;
            continue;
        };
        // SAFETY: a protocol instance from HandleProtocol.
        let segment = unsafe { (*bridge).segment };
        let mut list = ptr::null_mut();
        // SAFETY: Configuration only writes a pointer to firmware's own
        // descriptor list, which this program reads and never frees.
        let status = unsafe { ((*bridge).configuration)(bridge, &mut list) };
        // The list ends with a tag; how long it is shows only by reading it.
        // Shorter copies are tried in turn, so that the copy never reaches
        // past the memory that the map describes.
        let range = (status == SUCCESS && !list.is_null())
            .then(|| {
                [4096usize, 1024, 256, 64].into_iter().find_map(|room| {
                    let room = room.min(descriptors.len());
                    copy(regions, list as u64, &mut descriptors[..room])
                        .then(|| bus_range(&descriptors[..room]))
                        .flatten()
                })
            })
            .flatten();
        let Some((first, last)) = range else {
            pci.unknown_roots += 1;
            continue;
        };
        let Ok(segment) = u16::try_from(segment) else {
            pci.unknown_roots += 1;
            continue;
        };
        // Two roots that claim the same bus would list its functions twice,
        // or one root would hide part of the other: neither is a list.
        if discover::overlaps(&roots[..root_count], segment, first, last) {
            pci.unknown_roots += 1;
            continue;
        }
        if root_count < roots.len() {
            roots[root_count] = Root {
                segment,
                first,
                last,
            };
            root_count += 1;
        } else {
            // A root that cannot be listed: the list of functions is open.
            pci.truncated = true;
        }
        for bus in first..=last {
            for device in 0..32u8 {
                let mut answers = [Answer::default(); 8];
                let mut read = |function, register| config(bridge, bus, device, function, register);
                let (n, made, wrong) = discover::scan_device(&mut read, &mut answers);
                reads += made;
                pci.errors += wrong;
                for a in &answers[..n] {
                    if count == functions.len() {
                        pci.truncated = true;
                        break;
                    }
                    functions[count] = Function {
                        segment,
                        bus,
                        device,
                        function: a.function,
                        class: a.class,
                        header: a.header,
                        secondary: a.secondary,
                        subordinate: a.subordinate,
                    };
                    count += 1;
                }
            }
            if bus == last {
                break;
            }
        }
    }
    free_pool(boot, buffer);
    let io = handles(boot, &PCI_IO).ok().flatten().map_or(0, |(b, n)| {
        free_pool(boot, b);
        n
    });
    (pci, root_count, count, reads, io)
}

/// The name of a file in UCS-2, terminated.
fn name(text: &str, into: &mut [u16; 16]) -> *const u16 {
    for (slot, c) in into.iter_mut().zip(text.bytes()) {
        *slot = u16::from(c);
    }
    into[text.len()] = 0;
    into.as_ptr()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Export {
    Written(usize),
    NoVolume,
    SeveralVolumes,
    /// A volume could not be looked into, so a second marked one cannot be
    /// ruled out.
    Unverifiable,
    /// A file named like the marker does not hold the marker's text.
    MarkerInvalid,
    NotEmpty,
    Failed,
    /// Written without an error, but read back different: nothing counts.
    ReadBackDiffers,
}

/// The text of the marker file, exactly, as tools/uefi/fatimage.py writes it.
pub const MARKER: &[u8] = b"openpar evidence volume\n";

/// Reads at most `into.len()` bytes from an open file. None on an error.
fn read(file: *mut File, into: &mut [u8]) -> Option<usize> {
    let mut size = into.len();
    // SAFETY: an open file; firmware writes at most `size` bytes to `into`
    // and the count back to `size`.
    let status = unsafe { ((*file).read)(file, &mut size, into.as_mut_ptr().cast()) };
    (status == SUCCESS && size <= into.len()).then_some(size)
}

/// Whether the root directory holds the marker: a file whose whole content is
/// [`MARKER`]. A directory of that name reads as something else.
fn marked(root: *mut File, name_buffer: &mut [u16; 16]) -> Result<bool, Export> {
    let mut file = ptr::null_mut();
    // SAFETY: mode 1 opens for reading only; nothing is created.
    let found = unsafe { ((*root).open)(root, &mut file, name("OPENPAR.EVI", name_buffer), 1, 0) };
    match found {
        NOT_FOUND => return Ok(false),
        SUCCESS if !file.is_null() => {}
        _ => return Err(Export::Unverifiable),
    }
    let mut content = [0u8; 64];
    let got = read(file, &mut content);
    // SAFETY: the file just opened, closed once.
    unsafe { ((*file).close)(file) };
    match got {
        Some(n) if &content[..n] == MARKER => Ok(true),
        Some(_) => Err(Export::MarkerInvalid),
        None => Err(Export::Unverifiable),
    }
}

/// Writes the facts to the one volume with the marker file, as a new file,
/// and reads them back. Every volume is looked into: one that cannot be is
/// a reason to write nothing, since it might hold a second marker.
fn export(boot: &BootServices, facts: &[u8]) -> Export {
    let (buffer, n) = match handles(boot, &SIMPLE_FILE_SYSTEM) {
        Ok(Some(found)) => found,
        Ok(None) => return Export::NoVolume,
        Err(_) => return Export::Failed,
    };
    let mut target = None;
    let mut problem = None;
    let mut count = 0;
    let (mut marker, mut facts_name) = ([0u16; 16], [0u16; 16]);
    for i in 0..n {
        let Some(fs) = interface::<FileSystem>(boot, handle_at(buffer, i), &SIMPLE_FILE_SYSTEM)
        else {
            problem = Some(Export::Unverifiable);
            continue;
        };
        let mut root = ptr::null_mut();
        // SAFETY: a protocol instance from HandleProtocol. OpenVolume writes
        // the root directory's file protocol.
        let opened = unsafe { ((*fs).open_volume)(fs, &mut root) };
        if opened == NO_MEDIA {
            continue; // A drive without a medium holds no marker.
        }
        if opened != SUCCESS || root.is_null() {
            problem = Some(Export::Unverifiable);
            continue;
        }
        match marked(root, &mut marker) {
            Ok(true) => {
                count += 1;
                if target.is_none() {
                    target = Some(root);
                    continue;
                }
            }
            Ok(false) => {}
            Err(e) => problem = Some(e),
        }
        // SAFETY: the root directory that OpenVolume gave, closed once.
        unsafe { ((*root).close)(root) };
    }
    free_pool(boot, buffer);
    let result = match (target, count, problem) {
        (_, _, Some(e)) => e,
        (None, _, None) => Export::NoVolume,
        (Some(_), 2.., None) => Export::SeveralVolumes,
        (Some(root), _, None) => write_new(root, name("FACTS.TXT", &mut facts_name), facts),
    };
    if let Some(root) = target {
        // SAFETY: the marked volume's root directory, closed once.
        unsafe { ((*root).close)(root) };
    }
    result
}

/// Creates `path`, which must not exist, writes `facts`, flushes, closes, and
/// reads it back. Only a file that reads back exactly is written.
fn write_new(root: *mut File, path: *const u16, facts: &[u8]) -> Export {
    let mut file = ptr::null_mut();
    // SAFETY: as above, read only, to see whether the file exists.
    let exists = unsafe { ((*root).open)(root, &mut file, path, 1, 0) };
    if exists == SUCCESS {
        // SAFETY: just opened, closed once.
        unsafe { ((*file).close)(file) };
        return Export::NotEmpty;
    }
    if exists != NOT_FOUND {
        return Export::Failed;
    }
    // Create, read and write: the only write of this program.
    let mode = 0x8000_0000_0000_0000 | 3;
    // SAFETY: creates one new file in the marked volume.
    let created = unsafe { ((*root).open)(root, &mut file, path, mode, 0) };
    if created != SUCCESS || file.is_null() {
        return Export::Failed;
    }
    let mut size = facts.len();
    // SAFETY: `size` bytes of `facts` are readable; firmware reads them
    // during the call and writes back the count.
    let wrote = unsafe { ((*file).write)(file, &mut size, facts.as_ptr().cast()) };
    // SAFETY: the file just created and still open. A failed flush, as
    // after a change of medium, fails the export.
    let flushed = unsafe { ((*file).flush)(file) };
    // SAFETY: the same file, closed once; it is not used after this.
    let closed = unsafe { ((*file).close)(file) };
    if wrote != SUCCESS || flushed != SUCCESS || closed != SUCCESS || size != facts.len() {
        return Export::Failed;
    }
    // Read back what the volume now holds, in pieces, and one byte more.
    file = ptr::null_mut();
    // SAFETY: read only, the file just written.
    if unsafe { ((*root).open)(root, &mut file, path, 1, 0) } != SUCCESS || file.is_null() {
        return Export::Failed;
    }
    let mut at = 0;
    let mut same = true;
    let mut piece = [0u8; 512];
    loop {
        match read(file, &mut piece) {
            Some(0) => break,
            Some(n) if facts.get(at..at + n) == Some(&piece[..n]) => at += n,
            _ => {
                same = false;
                break;
            }
        }
    }
    // SAFETY: opened above, closed once.
    unsafe { ((*file).close)(file) };
    if same && at == facts.len() {
        Export::Written(at)
    } else {
        Export::ReadBackDiffers
    }
}

/// Stack measurement is emulation instrumentation only (docs/specifications/firmware-discovery.md, section 7):
/// it writes below the stack pointer, which a probe meant for a physical
/// machine has no need to do. It is compiled only with the feature
/// `emulation-instrumentation`, selected only for probes built for
/// tools/uefi/run.py (docs/verification/emulation.md).
#[cfg(feature = "emulation-instrumentation")]
mod stack {
    use core::ptr;

    /// The deepest stack use, measured by painting: a pattern written below the
    /// stack pointer at the start, and found unchanged at the end below what was
    /// used. Firmware interrupts run on the same stack, so the result can only
    /// be too high, never too low.
    const PAINTED: usize = 64 * 1024;
    const PATTERN: u8 = 0xa5;

    /// Never inlined, so that `mark` is in this function's own frame, which is
    /// the deepest frame at this point: the stack below it is unused.
    #[inline(never)]
    pub fn paint() -> usize {
        let mark = 0u8;
        let top = core::hint::black_box(&mark) as *const u8 as usize;
        let bottom = top - 4096 - PAINTED;
        for at in bottom..top - 4096 {
            // SAFETY: UEFI gives an application at least 128 KiB of stack, and
            // the entry frame takes about 14 KiB. This function is never inlined,
            // so nothing lives below its own frame; the range starts a page below
            // `mark`, under this frame too, and ends 64 KiB further, within the
            // 128 KiB.
            unsafe { ptr::write_volatile(at as *mut u8, PATTERN) };
        }
        top
    }

    /// The bytes used below the painted mark, and whether the painted range was
    /// used up, in which case the use was at least that much.
    pub fn painted_depth(top: usize) -> (usize, bool) {
        let bottom = top - 4096 - PAINTED;
        let untouched = (bottom..top - 4096)
            // SAFETY: the same range that `paint` wrote, still stack.
            .take_while(|at| unsafe { ptr::read_volatile(*at as *const u8) } == PATTERN)
            .count();
        (PAINTED + 4096 - untouched, untouched == 0)
    }
}

fn memory_map(boot: &BootServices, raw: &mut [u8], regions: &mut [Region]) -> Option<usize> {
    let mut size = raw.len();
    let (mut key, mut stride, mut version) = (0, 0, 0);
    // SAFETY: boot services are active. Every pointer refers to a live local
    // or to `raw`, and `size` is its true length.
    let status = unsafe {
        (boot.get_memory_map)(
            &mut size,
            raw.as_mut_ptr().cast(),
            &mut key,
            &mut stride,
            &mut version,
        )
    };
    let sane = status == SUCCESS
        && version == 1
        && size <= raw.len()
        && stride >= core::mem::size_of::<RawDescriptor>()
        && size % stride == 0
        && size / stride <= regions.len();
    if !sane {
        return None;
    }
    let word = |b: &[u8], at: usize| openpar_tables::word(b, at, 8).unwrap_or(0);
    for (slot, d) in regions.iter_mut().zip(raw[..size].chunks_exact(stride)) {
        *slot = Region {
            kind: openpar_tables::word(d, 0, 4).unwrap_or(0) as u32,
            start: word(d, 8),
            pages: word(d, 24),
        };
    }
    Some(size / stride)
}

/// Discovery, from the entry point. Returns the status for firmware.
pub fn run(table: &SystemTable) -> Status {
    #[cfg(feature = "emulation-instrumentation")]
    let top = stack::paint();
    let mut out = Console::new(table);
    let _ = writeln!(out, "\nOPENPAR PROBE 2 discovery={}", discover::VERSION);
    let _ = writeln!(
        out,
        "Read only. No guest, no device configuration, no reset."
    );
    // SAFETY: the firmware guarantees a valid table until boot services end,
    // and this program never ends them.
    let boot = unsafe { &*table.boot };
    let plans = check_synthetic(&mut out).unwrap_or(false);
    let Some(mut arena) = Arena::new(boot) else {
        let _ = writeln!(out, "OPENPAR PROBE RESULT FAIL no working memory");
        return FAILED;
    };
    let (status, uses, count, used) = discover_with(table, boot, arena.bytes(), &mut out, plans);
    arena.free(boot);
    for (what, bytes) in &uses[..count] {
        let _ = writeln!(out, "budget {what} bytes={bytes}");
    }
    let _ = writeln!(out, "budget arena-used bytes={used} of {ARENA_BYTES}");
    #[cfg(feature = "emulation-instrumentation")]
    {
        let (depth, saturated) = stack::painted_depth(top);
        let bound = if saturated { "at-least " } else { "" };
        let _ = writeln!(out, "budget stack bytes={bound}{depth} below-entry-frame");
    }
    #[cfg(not(feature = "emulation-instrumentation"))]
    let _ = writeln!(out, "budget stack not-measured");
    status
}

type Budget = (Status, [(&'static str, usize); 12], usize, usize);

fn discover_with(
    table: &SystemTable,
    boot: &BootServices,
    arena: &mut [u8],
    out: &mut Console,
    plans: bool,
) -> Budget {
    let mut carver = Carver::new(arena);
    let pieces = (
        carver.take::<u8>("memory-map", LIMITS.descriptors * 64),
        carver.take::<Region>("regions", LIMITS.descriptors),
        carver.take::<u8>("tables", 4 << 20),
        carver.take::<u32>("processors", LIMITS.processors),
        carver.take::<Root>("roots", 64),
        carver.take::<Function>("functions", LIMITS.functions),
        carver.take::<u8>("descriptors", 4096),
        carver.take::<u8>("facts", LIMITS.facts_bytes),
    );
    let budget = |status| (status, carver.uses, carver.count, carver.used);
    let (
        Some(raw),
        Some(regions),
        Some(pool),
        Some(processors),
        Some(roots),
        Some(functions),
        Some(descriptors),
        Some(facts),
    ) = pieces
    else {
        let _ = writeln!(out, "OPENPAR PROBE RESULT FAIL working memory too small");
        return budget(FAILED);
    };

    // The memory map, which also bounds every later read of firmware memory.
    let count = memory_map(boot, raw, regions);
    let regions: &[Region] = match count {
        Some(n) => &regions[..n],
        None => &[],
    };
    let memory_ok = count.is_some();
    let map = regions.iter().map(|r| Descriptor {
        kind: r.kind,
        start: r.start,
        pages: r.pages,
    });
    let map_ok = memory_ok && check_map(out, map).unwrap_or(false);

    // Configuration tables, by name only.
    let mut names = [""; 64];
    let mut named = 0;
    let mut rsdp_at = None;
    let configuration_truncated = table.entries > names.len();
    for i in 0..table.entries.min(names.len()) {
        // SAFETY: i is below the number of entries that the system table
        // states, and the array is valid while boot services are.
        let entry = unsafe { &*table.configuration.add(i) };
        let what = match entry.guid {
            g if g == ACPI_20 => "acpi-20",
            g if g == ACPI_10 => "acpi-10",
            g if g == SMBIOS => "smbios",
            g if g == SMBIOS3 => "smbios3",
            _ => "other",
        };
        if (what == "acpi-20" || what == "acpi-10" && rsdp_at.is_none()) && !entry.table.is_null() {
            rsdp_at = Some(entry.table as u64);
        }
        if named < names.len() {
            names[named] = what;
            named += 1;
        }
    }

    // ACPI: the root pointer, the root table, and each table it lists.
    let mut tables: [Option<Table>; 64] = [None; 64];
    let mut pool_rest: &mut [u8] = pool;
    let mut table_count = 0;
    let mut pool_used = 0;
    let acpi = match rsdp_at {
        None => Acpi::Absent,
        Some(at) => {
            let mut rsdp = [0u8; 36];
            let read = copy(regions, at, &mut rsdp[..20]) && {
                let extended = rsdp[15] >= 2;
                !extended || copy(regions, at, &mut rsdp)
            };
            match read.then(|| openpar_tables::rsdp(&rsdp)) {
                None => Acpi::Broken(openpar_tables::Error::Truncated),
                Some(Err(e)) => Acpi::Broken(e),
                Some(Ok(r)) => {
                    let root = r.xsdt.unwrap_or(u64::from(r.rsdt));
                    let mut fetch = |address: u64, used: &mut usize| {
                        fetch_table(regions, &mut pool_rest, used, address)
                    };
                    match fetch(root, &mut pool_used) {
                        Err(_) => Acpi::Broken(openpar_tables::Error::Truncated),
                        Ok(root_table) => {
                            // One place stays free for the mark that some
                            // were left out.
                            let mut addresses = [0u64; LIMITS.tables - 1];
                            let mut listed = 0;
                            let mut over = false;
                            match openpar_tables::root_entries(root_table, &mut |a| {
                                if listed < addresses.len() {
                                    addresses[listed] = a;
                                    listed += 1;
                                } else {
                                    over = true;
                                }
                            }) {
                                Err(e) => Acpi::Broken(e),
                                Ok(()) => {
                                    for a in &addresses[..listed] {
                                        let got = fetch(*a, &mut pool_used);
                                        let signature = match got {
                                            Ok(t) => t[..4].try_into().unwrap_or(*b"????"),
                                            Err(_) => *b"????",
                                        };
                                        tables[table_count] = Some(Table {
                                            signature,
                                            bytes: got,
                                        });
                                        table_count += 1;
                                    }
                                    if over && table_count < tables.len() {
                                        tables[table_count] = Some(Table {
                                            signature: *b"????",
                                            bytes: Err(Fetch::TooMany),
                                        });
                                        table_count += 1;
                                    }
                                    Acpi::Read
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    let mut found: [Table; 64] = [Table {
        signature: [0; 4],
        bytes: Err(Fetch::TooMany),
    }; 64];
    for (slot, t) in found.iter_mut().zip(tables.iter().flatten()) {
        *slot = *t;
    }
    let found = &found[..table_count];

    // The vendor string, at most 64 UCS-2 units, up to its terminator.
    let mut vendor = [0u8; 64];
    let units = (0..64usize).map_while(|i| {
        if table.vendor.is_null() {
            return None;
        }
        // SAFETY: the system table's vendor string is terminated; reading
        // stops at the terminator or after 64 units.
        let u = unsafe { ptr::read_volatile(table.vendor.add(i)) };
        (u != 0).then_some(u)
    });
    let n = discover::vendor_label(units, &mut vendor);
    let vendor = core::str::from_utf8(&vendor[..n]).unwrap_or("unknown");

    let (pci, roots_n, functions_n, reads, io) =
        scan_pci(boot, regions, roots, functions, descriptors);
    let pci = Pci {
        roots: &roots[..roots_n],
        functions: &functions[..functions_n],
        ..pci
    };
    let obs = Observations {
        vendor,
        firmware_revision: table.revision,
        revision: option_env!("OPENPAR_REVISION").unwrap_or("unknown"),
        configuration: &names[..named],
        configuration_truncated,
        memory: memory_ok.then_some(regions),
        acpi,
        tables: found,
        cpuid: cpuid(),
        pci,
    };
    let mut text = Out::new(facts);
    let report = discover::facts(&obs, &mut Scratch { processors }, &mut text);
    let exported = export(boot, text.bytes());
    let _ = writeln!(
        out,
        "discovery processors={} functions={} regions={} tables={} pci-reads={reads} pci-errors={} facts-bytes={} exit={}",
        report.processors, report.functions, report.regions, report.tables, pci.errors, report.bytes, report.exit
    );
    let _ = writeln!(out, "budget tables-copied bytes={pool_used}");
    // The PCI bus driver's view, for comparison only: firmware need not have
    // connected every function, so this count proves nothing by itself.
    let _ = writeln!(out, "pci-io-handles={io} root-bridges={roots_n}");
    let _ = writeln!(out, "export {exported:?}");
    let passed = plans && map_ok && matches!(exported, Export::Written(_)) && report.exit != 4;
    let verdict = if passed { "PASS" } else { "FAIL" };
    let _ = writeln!(
        out,
        "OPENPAR PROBE RESULT {verdict} discovery-exit={}",
        report.exit
    );
    budget(if passed { SUCCESS } else { FAILED })
}

/// Copies one ACPI table into the next piece of the pool: its header first,
/// for the length, then all of it.
fn fetch_table<'a>(
    regions: &[Region],
    rest: &mut &'a mut [u8],
    used: &mut usize,
    address: u64,
) -> Result<&'a [u8], Fetch> {
    let mut header = [0u8; 36];
    if !copy(regions, address, &mut header) {
        return Err(Fetch::Unmapped);
    }
    let length = openpar_tables::stated_length(&header).map_err(|_| Fetch::TooLarge)?;
    if length > LIMITS.table_bytes || length > rest.len() || length < 36 {
        return Err(Fetch::TooLarge);
    }
    let (slot, tail) = core::mem::take(rest).split_at_mut(length);
    *rest = tail;
    *used += length;
    if !copy(regions, address, slot) {
        return Err(Fetch::Unmapped);
    }
    Ok(slot)
}

/// The entry point that firmware calls.
#[no_mangle]
pub extern "efiapi" fn efi_main(_image: usize, table: *const SystemTable) -> Status {
    if table.is_null() {
        return FAILED;
    }
    // SAFETY: the firmware passes a valid system table to the entry point.
    let table = unsafe { &*table };
    // Returns to firmware: no reset, no shutdown.
    run(table)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Nothing can be reported safely here. The harness sees a timeout and a
    // missing verdict, and counts the experiment invalid.
    loop {
        core::hint::spin_loop();
    }
}
