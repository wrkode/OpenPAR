// SPDX-License-Identifier: Apache-2.0
//! The boot stage's **firmware interface**: the declared component
//! "boot stage firmware interface" of docs/development/unsafe-policy.md and the only
//! file of the boot stage with `unsafe` code. Every `unsafe` block says why it
//! is sound in a `SAFETY` comment.
//!
//! It collects what firmware shows (files of its own volume, the MADT, the
//! memory map, CPUID), prints evidence, leaves boot services and halts. It
//! decides nothing: `openpar_boot_stage::prepare` does.
//!
//! Layouts follow the UEFI specification 2.10, 64-bit. Only the members in use
//! are typed; the others are placeholders that keep the offsets right.
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use openpar_boot_stage::{self as stage, Platform, Region, Terminal};

extern crate alloc;

type Status = usize;
type Handle = *mut c_void;
const SUCCESS: Status = 0;
const ERROR_BIT: Status = 1 << (usize::BITS - 1);
const ABORTED: Status = ERROR_BIT | 21;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid([u8; 16]);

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
const LOADED_IMAGE: Guid = guid(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const SIMPLE_FILE_SYSTEM: Guid = guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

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
    free_pages: usize,
    get_memory_map: unsafe extern "efiapi" fn(
        *mut usize,
        *mut c_void,
        *mut usize,
        *mut usize,
        *mut u32,
    ) -> Status,
    allocate_pool: usize,
    free_pool: usize,
    events_and_interfaces: [usize; 9],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    to_exit: [usize; 7],
    exit: usize,
    unload_image: usize,
    exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
}

#[repr(C)]
struct ConfigurationEntry {
    guid: Guid,
    table: *const c_void,
}

#[repr(C)]
struct SystemTable {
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
struct LoadedImage {
    revision: u32,
    parent: Handle,
    system_table: *const SystemTable,
    device: Handle,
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
}

// The working memory: one block of pages from firmware at entry, handed out
// upwards and never returned. It stays this program's after boot services
// end, so nothing allocated before the exit becomes invalid after it.
const HEAP_BYTES: usize = 8 << 20;
static HEAP_BASE: AtomicUsize = AtomicUsize::new(0);
static HEAP_NEXT: AtomicUsize = AtomicUsize::new(0);

struct Bump;

// SAFETY: `alloc` returns either null or a block inside the heap that no
// earlier allocation overlaps, aligned as asked, because HEAP_NEXT only grows
// and every block starts at or after it; `dealloc` never reuses memory. The
// program has one thread, so the load-then-store pair cannot race.
unsafe impl GlobalAlloc for Bump {
    // SAFETY: GlobalAlloc's contract for `alloc`, met as the impl's text says.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = HEAP_BASE.load(Ordering::Relaxed);
        if base == 0 {
            return ptr::null_mut();
        }
        let next = HEAP_NEXT.load(Ordering::Relaxed);
        let Some(start) = next
            .checked_add(layout.align() - 1)
            .map(|n| n & !(layout.align() - 1))
        else {
            return ptr::null_mut();
        };
        match start.checked_add(layout.size()) {
            Some(end) if end <= base + HEAP_BYTES => {
                HEAP_NEXT.store(end, Ordering::Relaxed);
                start as *mut u8
            }
            _ => ptr::null_mut(),
        }
    }
    // SAFETY: never frees, so nothing is ever handed out twice.
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static ALLOCATOR: Bump = Bump;

/// The firmware, as the boot stage's safe logic sees it.
struct Uefi<'t> {
    table: &'t SystemTable,
    boot: &'t BootServices,
    image: Handle,
    lines: u32,
    /// The ranges this program allocated for the monitor and the
    /// start-up page; `write` writes nowhere else.
    owned: Vec<(u64, u64)>,
}

/// At most this many console lines, so that a fault cannot flood the log.
const LINES: u32 = 200;

impl Uefi<'_> {
    fn copy(&self, regions: &[Region], address: u64, length: usize) -> Option<Vec<u8>> {
        if length > stage::FILE_LIMIT || !stage::readable(regions, address, length) {
            return None;
        }
        let mut out = Vec::with_capacity(length);
        for i in 0..length {
            // SAFETY: boot services map memory one to one, and `readable`
            // showed by the memory map that the whole range has one of the
            // types 0 to 7, 9 or 10: RAM, firmware table and runtime memory,
            // and also type 0, reserved (memory attributes are not
            // consulted). Under OVMF these read without side effects; that it
            // holds elsewhere is not established. Volatile, because
            // firmware may change it, and no reference to it is formed.
            out.push(unsafe { ptr::read_volatile((address as usize + i) as *const u8) });
        }
        Some(out)
    }

    /// The raw memory map and its key.
    fn raw_map(&self) -> Option<(Vec<Region>, usize)> {
        let mut buffer: Vec<u8> = alloc::vec![0; 64 * 1024];
        let mut size = buffer.len();
        let (mut key, mut stride, mut version) = (0usize, 0usize, 0u32);
        // SAFETY: boot services are active; every pointer refers to a live
        // local or to `buffer`, whose true length is in `size`.
        let status = unsafe {
            (self.boot.get_memory_map)(
                &mut size,
                buffer.as_mut_ptr().cast(),
                &mut key,
                &mut stride,
                &mut version,
            )
        };
        if status != SUCCESS || version != 1 || size > buffer.len() {
            return None;
        }
        Some((stage::regions(&buffer[..size], stride)?, key))
    }

    fn protocol<T>(&self, handle: Handle, guid: &Guid) -> Option<*mut T> {
        let mut out: *mut c_void = ptr::null_mut();
        // SAFETY: boot services are active; `guid` and `out` are live locals.
        let status = unsafe { (self.boot.handle_protocol)(handle, guid, &mut out) };
        (status == SUCCESS && !out.is_null()).then_some(out.cast())
    }
}

fn ucs2(text: &str) -> Vec<u16> {
    let mut v: Vec<u16> = text
        .chars()
        .map(|c| if c.is_ascii() { c as u16 } else { '?' as u16 })
        .collect();
    v.push(0);
    v
}

impl Platform for Uefi<'_> {
    fn say(&mut self, line: &str) {
        self.lines += 1;
        if self.lines > LINES {
            return;
        }
        let mut text = String::from(line);
        text.push_str("\r\n");
        let units = ucs2(&text);
        let out = self.table.console_out;
        // SAFETY: the console pointer comes from the system table while boot
        // services are active; the buffer is terminated and only read during
        // the call.
        let _ = unsafe { ((*out).output_string)(out, units.as_ptr()) };
    }

    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        let image: *mut LoadedImage = self.protocol(self.image, &LOADED_IMAGE)?;
        // SAFETY: firmware returned this protocol for this image; it stays
        // valid while the image runs and boot services are active.
        let device = unsafe { (*image).device };
        let fs: *mut FileSystem = self.protocol(device, &SIMPLE_FILE_SYSTEM)?;
        let mut root: *mut File = ptr::null_mut();
        // SAFETY: as above, for the file system protocol of our own device.
        if unsafe { ((*fs).open_volume)(fs, &mut root) } != SUCCESS || root.is_null() {
            return None;
        }
        let path = ucs2(name);
        let mut file: *mut File = ptr::null_mut();
        // SAFETY: `root` is an open directory from `open_volume`; `path` is
        // terminated; mode 1 is read only; nothing is created.
        let opened = unsafe { ((*root).open)(root, &mut file, path.as_ptr(), 1, 0) };
        let mut data = Vec::new();
        let mut ok = opened == SUCCESS && !file.is_null();
        if ok {
            let mut chunk = alloc::vec![0u8; 64 * 1024];
            loop {
                let mut size = chunk.len();
                // SAFETY: `file` is open for reading; `chunk` is writable for
                // `size` bytes, and firmware writes at most that many.
                let status = unsafe { ((*file).read)(file, &mut size, chunk.as_mut_ptr().cast()) };
                if status != SUCCESS || size > chunk.len() {
                    ok = false;
                    break;
                }
                if size == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..size]);
                if data.len() > stage::FILE_LIMIT {
                    ok = false;
                    break;
                }
            }
            // SAFETY: `file` was opened above and is closed once.
            let _ = unsafe { ((*file).close)(file) };
        }
        // SAFETY: `root` was opened by `open_volume` and is closed once.
        let _ = unsafe { ((*root).close)(root) };
        ok.then_some(data)
    }

    fn firmware_vendor(&self) -> String {
        let mut units = Vec::new();
        let base = self.table.vendor;
        if base.is_null() {
            return String::new();
        }
        for i in 0..64 {
            // SAFETY: the system table's vendor is a terminated UCS-2 string
            // in firmware memory, valid while boot services are active; at
            // most 64 units are read and reading stops at the terminator.
            let u = unsafe { ptr::read(base.add(i)) };
            if u == 0 {
                break;
            }
            units.push(u);
        }
        stage::ascii(&units)
    }

    fn hypervisor(&self) -> Option<[u8; 12]> {
        use core::arch::x86_64::__cpuid;
        // SAFETY: every x86-64 processor has CPUID; it only reads.
        #[allow(unused_unsafe)]
        let leaf = |a: u32| unsafe { __cpuid(a) };
        if leaf(1).ecx & (1 << 31) == 0 {
            return None;
        }
        let r = leaf(0x4000_0000);
        let mut sig = [0u8; 12];
        sig[..4].copy_from_slice(&r.ebx.to_le_bytes());
        sig[4..8].copy_from_slice(&r.ecx.to_le_bytes());
        sig[8..].copy_from_slice(&r.edx.to_le_bytes());
        Some(sig)
    }

    fn madt(&mut self) -> Option<Vec<u8>> {
        let (regions, _) = self.raw_map()?;
        let mut rsdp_address = 0u64;
        for i in 0..self.table.entries.min(64) {
            // SAFETY: the configuration table holds `entries` entries, valid
            // while boot services are active; `i` is below that count.
            let e = unsafe { &*self.table.configuration.add(i) };
            if e.guid == ACPI_20 {
                rsdp_address = e.table as u64;
            }
        }
        let rsdp = self.copy(&regions, rsdp_address, 36)?;
        let rsdp = openpar_tables::rsdp(&rsdp).ok()?;
        let root = rsdp.xsdt?;
        let header = self.copy(&regions, root, 36)?;
        let length = openpar_tables::stated_length(&header).ok()?;
        let xsdt = self.copy(&regions, root, length)?;
        let mut tables = Vec::new();
        openpar_tables::root_entries(&xsdt, &mut |a| tables.push(a)).ok()?;
        for address in tables {
            let header = self.copy(&regions, address, 36)?;
            if openpar_tables::signature(&header) == Some(*b"APIC") {
                let length = openpar_tables::stated_length(&header).ok()?;
                return self.copy(&regions, address, length);
            }
        }
        None
    }

    fn memory(&mut self) -> Option<Vec<Region>> {
        self.raw_map().map(|(r, _)| r)
    }

    fn boot_seed(&mut self) -> Option<u64> {
        use core::arch::x86_64::{__cpuid, __cpuid_count};
        // SAFETY: every x86-64 processor has CPUID; it only reads. Leaf 7 is
        // asked only if leaf 0 says it exists.
        #[allow(unused_unsafe)]
        let rdseed = unsafe { __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0 };
        if !rdseed {
            return None;
        }
        for _ in 0..64 {
            let (value, ok): (u64, u8);
            // SAFETY: CPUID said RDSEED exists; it writes a register and the
            // carry flag, nothing else.
            unsafe {
                core::arch::asm!("rdseed {v}", "setc {ok}", v = out(reg) value, ok = out(reg_byte) ok, options(nomem, nostack));
            }
            if ok == 1 {
                return Some(value);
            }
        }
        None
    }

    fn processor(&self) -> (u32, bool) {
        use core::arch::x86_64::__cpuid;
        // SAFETY: as in `hypervisor`: CPUID leaf 1 only reads.
        #[allow(unused_unsafe)]
        let r = unsafe { __cpuid(1) };
        (r.ebx >> 24, r.ecx & (1 << 21) != 0)
    }

    fn allocate_at(&mut self, start: u64, pages: u64) -> bool {
        let mut address = start;
        // SAFETY: boot services are active; AllocateAddress (2) of
        // EfiLoaderData (2) allocates exactly these pages or fails, and
        // writes only `address`.
        let status = unsafe { (self.boot.allocate_pages)(2, 2, pages as usize, &mut address) };
        let ok = status == SUCCESS && address == start;
        if ok {
            self.owned.push((start, start + pages * 4096));
        }
        ok
    }

    fn allocate_below(&mut self, limit: u64) -> Option<u64> {
        let mut address = limit - 1;
        // SAFETY: boot services are active; AllocateMaxAddress (1) of
        // EfiLoaderData (2), one page ending at or below `address`, written
        // back to `address`.
        let status = unsafe { (self.boot.allocate_pages)(1, 2, 1, &mut address) };
        if status != SUCCESS || address.checked_add(4096)? > limit {
            return None;
        }
        self.owned.push((address, address + 4096));
        Some(address)
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        let Some(end) = address.checked_add(bytes.len() as u64) else {
            return false;
        };
        if !self.owned.iter().any(|&(s, e)| s <= address && end <= e) {
            return false;
        }
        // SAFETY: the range lies wholly inside pages this program allocated
        // (as loader data, identity-mapped while boot services are active)
        // and has not handed to anyone; `bytes` does not overlap them.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
        true
    }
}

/// Halts this processor for good with `code` in RAX, interrupts masked.
fn halt(code: Terminal) -> ! {
    halt_with(code, [0; 3])
}

/// Halts with the terminal code in RAX and the exit record in RDI (attempts
/// made), RSI and RDX (the status `ExitBootServices` returned to each
/// attempt), for observation from outside; nothing is printed or called.
fn halt_with(code: Terminal, record: [u64; 3]) -> ! {
    let [attempts, first, second] = record;
    // SAFETY: masks interrupts and halts in a loop; touches no memory and
    // never returns. The registers are only for observation from outside.
    unsafe {
        core::arch::asm!("cli", "2:", "hlt", "jmp 2b", in("rax") code as u64, in("rdi") attempts, in("rsi") first, in("rdx") second, options(noreturn, nomem, nostack));
    }
}

#[no_mangle]
extern "efiapi" fn efi_main(image: Handle, table: *const SystemTable) -> Status {
    if table.is_null() {
        return ABORTED;
    }
    // SAFETY: firmware passes a valid system table to the entry point.
    let table = unsafe { &*table };
    if table.boot.is_null() {
        return ABORTED;
    }
    // SAFETY: the boot services table of a valid system table, while active.
    let boot = unsafe { &*table.boot };
    let mut base = 0u64;
    // SAFETY: boot services are active; AllocateAnyPages (0) of EfiLoaderData
    // (2) writes the address of the new pages to `base`.
    let status = unsafe { (boot.allocate_pages)(0, 2, HEAP_BYTES / 4096, &mut base) };
    if status != SUCCESS || base == 0 {
        return ABORTED;
    }
    HEAP_BASE.store(base as usize, Ordering::Relaxed);
    HEAP_NEXT.store(base as usize, Ordering::Relaxed);
    let mut uefi = Uefi {
        table,
        boot,
        image,
        lines: 0,
        owned: Vec::new(),
    };
    match stage::prepare(&mut uefi) {
        Err(refusal) => {
            uefi.say(&alloc::format!("verdict refused {}", refusal.text()));
            // Boundary F0: boot services are still active. What was allocated
            // is not freed. Back to the boot manager.
            ABORTED
        }
        Ok(ready) => transition(&mut uefi, ready.transfer),
    }
}

/// Boundaries F1 and F2, as UEFI 2.10 was found to require
/// (docs/specifications/boot-stage.md): one line before the first
/// attempt; between reading the map and the call, nothing; after the first
/// attempt only `GetMemoryMap` and `ExitBootServices`; at most two attempts;
/// never a return. Every outcome is a halt with its terminal code.
fn transition(uefi: &mut Uefi, transfer: Option<stage::Transfer>) -> ! {
    #[cfg(feature = "emulation-experiments")]
    let mut stale = uefi
        .read("INJECT.TXT")
        .map_or(0, |t| stage::injected_stale_maps(&t));
    uefi.say("exit attempt");
    let mut attempt = 1;
    // Attempts made, and the status of each, kept in locals only.
    let mut record = [0u64; 3];
    loop {
        let Some((last, key)) = uefi.raw_map() else {
            halt_with(Terminal::ExitFailed, record)
        };
        #[cfg(feature = "emulation-experiments")]
        if stale > 0 {
            stale -= 1;
            let mut page = 0u64;
            // SAFETY: AllocatePages is a Memory Allocation Service, which UEFI
            // 2.10 section 7.4.6 still allows after a first exit attempt; it writes
            // the address of one new page to `page`. Its only purpose is to
            // change the memory map after it was read (experiments 7 and 8).
            let _ = unsafe { (uefi.boot.allocate_pages)(0, 2, 1, &mut page) };
        }
        // SAFETY: `image` is this program's handle from the entry point and
        // `key` the key of the map just read. In the default build no
        // firmware call came between; in the experiments build the
        // allocation above may, on purpose, so that the key is stale and the
        // exit is refused (experiments 7 and 8).
        let status = unsafe { (uefi.boot.exit_boot_services)(uefi.image, key) };
        record[0] = u64::from(attempt);
        record[usize::from(attempt)] = status as u64;
        match stage::after_exit(attempt, status == SUCCESS) {
            stage::Next::Retry => attempt += 1,
            stage::Next::Halt(Terminal::Exited) if transfer.is_some() => {
                // Boot services are gone; no firmware call from here.
                let t = transfer.unwrap_or_else(|| halt(Terminal::Panic));
                if !stage::final_check(&t, &last) {
                    halt_with(Terminal::MapChanged, record)
                }
                enter(&t)
            }
            stage::Next::Halt(code) => halt_with(code, record),
        }
    }
}

/// The transfer to the monitor: the last thing this program does.
fn enter(t: &stage::Transfer) -> ! {
    let (entry, address, length, boot) = (t.entry, t.block_address, t.block_length, t.boot);
    // The experiment selector for an experimental monitor; always 0
    // in a default build (`Transfer::selector` is set only by an injection).
    let selector = t.selector;
    #[cfg(feature = "emulation-experiments")]
    if t.scrub_heap {
        let base = HEAP_BASE.load(Ordering::Relaxed);
        // SAFETY: experiment C4 only. The heap is this program's own pages;
        // the values the transfer below uses are copies in registers or on
        // the stack,
        // which is not in the heap; nothing reads the heap after this.
        unsafe { ptr::write_bytes(base as *mut u8, 0xa5, HEAP_BYTES) };
    }
    // SAFETY: `entry` is the monitor image's entry point, loaded into pages
    // this program allocated, inside the monitor's memory; the block is in
    // the monitor's block area; the map of the successful exit agreed with
    // the block's; R8 carries the experiment selector. The monitor masks
    // interrupts, switches to its own stack
    // before writing memory and never returns, so this never returns either.
    unsafe {
        core::arch::asm!("cli", "jmp {entry}", entry = in(reg) entry, in("rdi") address, in("rsi") length, in("rdx") boot, in("r8") selector, options(noreturn));
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    halt(Terminal::Panic)
}
