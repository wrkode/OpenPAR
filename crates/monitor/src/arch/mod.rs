// SPDX-License-Identifier: Apache-2.0
//! The monitor's **privileged interface**: the declared component
//! "monitor privileged interface" of docs/specifications/monitor.md,
//! section 6, with `src/main.rs`. Every `unsafe` block, item and assembly
//! block says why it is sound in a `SAFETY` comment. It decides nothing:
//! `openpar_monitor` does.
//!
//! What it does, in order: take the processor at `_start` with interrupts
//! masked, switch to the monitor's own stack; load the monitor's own global
//! descriptor table, interrupt descriptor table (every exception halts) and
//! page tables (an identity map of the first 4 GiB, in the monitor's image);
//! read back where they are; form the block area's bytes once the safe logic
//! has located the block; write the serial port; halt with a terminal code.
//! It calls no firmware, reads no firmware table and uses nothing of the boot
//! stage's but the registers of the transfer.
//!
//! For processor initialization: a time base calibrated against the PIT; the start-up
//! trampoline, copied into the start-up page the block names, that takes an
//! application processor from real mode to long mode on the monitor's page
//! tables; INIT and start-up signals through the local APIC (xAPIC or
//! x2APIC); the application processors' entry, which loads the monitor's
//! descriptor tables, records a confirmation and parks. Which processors to
//! start, and the verdict, are `openpar_native_model::bringup`'s.
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use openpar_monitor::{self as monitor, Environment, Handed, Linked, Terminal};
use openpar_native_model::bringup::{self, Confirmation};
use openpar_native_model::handover_v3 as v3;

extern crate alloc;

// SAFETY: the entry point. The boot stage jumps here once with interrupts
// masked, the block's address in RDI, its length in RSI, the boot instance in
// RDX and the experiment selector in R8 (0 from a default boot stage); R8 is
// moved to RCX, so the four arrive as `monitor_main`'s arguments. The first instructions mask interrupts again and switch to the
// monitor's own stack, whose top the linker script places inside the
// monitor's memory; nothing is written before that.
global_asm!(
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start:",
    "cli",
    "lea rsp, [rip + __stack_top]",
    "xor ebp, ebp",
    "mov rcx, r8",
    "call {main}",
    "ud2",
    main = sym monitor_main,
);

// SAFETY: the start-up trampoline. It is never executed here: `trampoline`
// copies the bytes from `ap_tramp_start` to `ap_tramp_end` into the start-up
// page (below 1 MiB, the monitor's by the block) and writes its data fields
// once, before the first start-up signal; nothing changes them afterwards.
// An application processor starts at the page in real mode with CS = page /
// 16, IP = 0: it masks interrupts, finds the page base in EBX, loads the
// trampoline's own GDT, enters protected mode, enables PAE, loads CR3 (the
// monitor's page tables, below 4 GiB), sets long mode in EFER, enables
// paging and far-jumps to 64-bit code. That code keeps the page base in R15,
// reads its own APIC identity with CPUID (leaf 0xb when present, else leaf
// 1), and looks it up in the resource table that `bring_up` filled before the
// first signal (`tr_table`, `tr_count`). Found: it loads the stack top of its
// entry, which is its own allocation from the heap, and jumps to `ap_entry`
// with the identity in EDI. Not found: it halts with code 0x4e31c100000000a1
// and the identity in RDI, writing no memory. Every address it uses is the
// page base plus an offset inside the copy, a field written before the first
// signal, or a table entry. Two processors running it at once write nothing
// in common but the accessed bits the processor itself sets in the shared
// GDT copy and page tables, which is benign.
global_asm!(
    ".section .rodata.trampoline, \"a\"",
    ".balign 16",
    ".global ap_tramp_start",
    ".global ap_tramp_end",
    ".global tr_gdt",
    ".global tr_gdtr",
    ".global tr_far32",
    ".global tr_far64",
    ".global tr_cr3",
    ".global tr_table",
    ".global tr_count",
    ".global tr_entry",
    ".global tr_pm",
    ".global tr_lm",
    ".code16",
    "ap_tramp_start:",
    "cli",
    "cld",
    "movw %cs, %ax",
    "movw %ax, %ds",
    "xorl %ebx, %ebx",
    "movw %cs, %bx",
    "shll $4, %ebx",
    "lgdtl tr_gdtr - ap_tramp_start",
    "movl %cr0, %eax",
    "orl $1, %eax",
    "movl %eax, %cr0",
    "ljmpl *(tr_far32 - ap_tramp_start)",
    ".code32",
    "tr_pm:",
    "movw $0x10, %ax",
    "movw %ax, %ds",
    "movw %ax, %es",
    "movw %ax, %ss",
    "movl %cr4, %eax",
    "orl $0x20, %eax",
    "movl %eax, %cr4",
    "movl (tr_cr3 - ap_tramp_start)(%ebx), %eax",
    "movl %eax, %cr3",
    "movl $0xc0000080, %ecx",
    "rdmsr",
    "orl $0x100, %eax",
    "wrmsr",
    "movl %cr0, %eax",
    "orl $0x80000001, %eax",
    "movl %eax, %cr0",
    "ljmpl *(tr_far64 - ap_tramp_start)(%ebx)",
    ".code64",
    "tr_lm:",
    // The processor's own identity: CPUID leaf 0xb (x2APIC ID) when present,
    // else leaf 1 (initial APIC ID). CPUID overwrites RBX: the page base is
    // kept in R15.
    "movq %rbx, %r15",
    "xorl %eax, %eax",
    "cpuid",
    "cmpl $0xb, %eax",
    "jb 6f",
    "movl $0xb, %eax",
    "xorl %ecx, %ecx",
    "cpuid",
    "testl %ebx, %ebx",
    "jz 6f",
    "movl %edx, %esi",
    "jmp 2f",
    "6:",
    "movl $1, %eax",
    "cpuid",
    "shrl $24, %ebx",
    "movl %ebx, %esi",
    // Its entry in the resource table (identity, experiment, stack top),
    // written before the first start signal and never changed.
    "2:",
    "movq (tr_table - ap_tramp_start)(%r15), %r8",
    "movl (tr_count - ap_tramp_start)(%r15), %ecx",
    "3:",
    "testl %ecx, %ecx",
    "jz 9f",
    "cmpl (%r8), %esi",
    "je 4f",
    "addq $16, %r8",
    "decl %ecx",
    "jmp 3b",
    "4:",
    "movq 8(%r8), %rsp",
    "movl %esi, %edi",
    "jmpq *(tr_entry - ap_tramp_start)(%r15)",
    // Not in the table: halt here, writing no memory, identity in RDI.
    "9:",
    "movabsq $0x4e31c100000000a1, %rax",
    "movl %esi, %edi",
    "5:",
    "cli",
    "hlt",
    "jmp 5b",
    ".balign 8",
    "tr_gdt:",
    ".quad 0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff",
    "tr_gdtr:",
    ".word 31",
    ".long 0",
    "tr_far32:",
    ".long 0",
    ".word 0x08",
    "tr_far64:",
    ".long 0",
    ".word 0x18",
    "tr_cr3:",
    ".long 0",
    ".balign 8",
    "tr_table:",
    ".quad 0",
    "tr_count:",
    ".quad 0",
    "tr_entry:",
    ".quad 0",
    "ap_tramp_end:",
    ".text",
    options(att_syntax),
);

// SAFETY: an application processor's 64-bit entry, reached from the
// trampoline with its own stack (from the monitor's heap) in RSP and
// interrupts masked; it aligns the stack and calls `ap_main`, which never
// returns.
global_asm!(
    ".section .text",
    ".global ap_entry",
    "ap_entry:",
    "and rsp, -16",
    "call {main}",
    "ud2",
    main = sym ap_main,
);

// SAFETY: one stub per exception vector 0 to 31. A vector for which the
// processor pushes no error code (all but 8, 10-14, 17, 21, 29, 30) pushes a
// zero in its place, so every stub leaves the same frame: vector, error code,
// then the processor's RIP. The common part passes the four values (CR2 read
// last) to `monitor_exception`, which never returns, so nothing is popped
// back. `isr_table` lists the stubs' addresses for the IDT.
global_asm!(
    ".section .text",
    "isr_common:",
    "pop rdi",
    "pop rsi",
    "mov rdx, [rsp]",
    "mov rcx, cr2",
    "and rsp, -16",
    "call {exception}",
    "ud2",
    ".irp v, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
    "isr_\\v:",
    ".if (\\v != 8) && (\\v < 10 || \\v > 14) && (\\v != 17) && (\\v != 21) && (\\v != 29) && (\\v != 30)",
    "push 0",
    ".endif",
    "push \\v",
    "jmp isr_common",
    ".endr",
    ".section .rodata",
    ".balign 8",
    ".global isr_table",
    "isr_table:",
    ".irp v, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
    ".quad isr_\\v",
    ".endr",
    exception = sym monitor_exception,
);

// The linker script's symbols (`crates/monitor/link.ld`) and the labels of
// the assembly above. Not an `unsafe` site by the policy's measure, but a
// foreign interface: the names and types must match link.ld and
// the assembly, which nothing checks but the link. Only addresses are taken
// (`linked`, `trampoline`), except `isr_table`, which is read once in
// `own_environment` under its own SAFETY explanation; `_start` and
// `ap_entry` are only named, never called from Rust.
extern "C" {
    static __image_start: u8;
    static __image_used: u8;
    static __stack_bottom: u8;
    static __stack_top: u8;
    static __block_start: u8;
    static __block_end: u8;
    static __heap_start: u8;
    static __heap_end: u8;
    static isr_table: [u64; 32];
    static ap_tramp_start: u8;
    static ap_tramp_end: u8;
    static tr_gdt: u8;
    static tr_gdtr: u8;
    static tr_far32: u8;
    static tr_far64: u8;
    static tr_cr3: u8;
    static tr_table: u8;
    static tr_count: u8;
    static tr_entry: u8;
    static tr_pm: u8;
    static tr_lm: u8;
    fn _start() -> !;
    fn ap_entry() -> !;
}

/// The linker's symbols, as numbers. Taking the address of a symbol reads
/// nothing and needs no `unsafe`.
fn linked() -> Linked {
    Linked {
        image_start: ptr::addr_of!(__image_start) as u64,
        image_used: ptr::addr_of!(__image_used) as u64,
        entry: _start as *const () as u64,
        stack_bottom: ptr::addr_of!(__stack_bottom) as u64,
        stack_top: ptr::addr_of!(__stack_top) as u64,
        block_start: ptr::addr_of!(__block_start) as u64,
        block_end: ptr::addr_of!(__block_end) as u64,
        heap_start: ptr::addr_of!(__heap_start) as u64,
        heap_end: ptr::addr_of!(__heap_end) as u64,
    }
}

// The heap: the contract's heap area, handed out upwards, never returned.
static HEAP: monitor::Heap = monitor::Heap::new();
// Set by the first exception that reports.
static REPORTED: AtomicBool = AtomicBool::new(false);

struct Bump;

// SAFETY: `alloc` returns null or a block `monitor::Heap::take` placed in
// the monitor's heap area, which `monitor_main` sets once from the linker's
// symbols before anything allocates and before any other processor starts.
// That the area is the contract's, inside the image and disjoint from
// everything else the monitor uses rests on link.ld; `monitor::layout`
// checks it afterwards, and a refusal by that check already formats its
// line from this heap. The block is
// aligned as asked and disjoint from every other block for any number of
// callers on any processors at once, interrupted or not: the heap moves
// only by a compare-exchange from the value the block was placed after.
// `dealloc` never reuses memory. Nothing else writes the area.
unsafe impl GlobalAlloc for Bump {
    // SAFETY: GlobalAlloc's contract for `alloc`, met as the impl's text says;
    // a zero-sized layout gets an empty block at the free part's start.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = HEAP.take(layout.size() as u64, layout.align() as u64);
        block.map_or(ptr::null_mut(), |start| start as *mut u8)
    }
    // SAFETY: never frees, so nothing is ever handed out twice.
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static ALLOCATOR: Bump = Bump;

/// The monitor's own descriptor and page tables, in its image (bss). Atomic
/// words have the layout of plain ones; they let safe code fill the tables.
#[repr(C, align(4096))]
struct Tables {
    pml4: [AtomicU64; 512],
    pdpt: [AtomicU64; 512],
    pd: [[AtomicU64; 512]; 4],
    idt: [AtomicU64; 64],
    gdt: [AtomicU64; 3],
}

static TABLES: Tables = Tables {
    pml4: [const { AtomicU64::new(0) }; 512],
    pdpt: [const { AtomicU64::new(0) }; 512],
    pd: [const { [const { AtomicU64::new(0) }; 512] }; 4],
    idt: [const { AtomicU64::new(0) }; 64],
    gdt: [const { AtomicU64::new(0) }; 3],
};

#[repr(C, packed)]
struct Pointer {
    limit: u16,
    base: u64,
}

const COM1: u16 = 0x3f8;

fn out(port: u16, value: u8) {
    // SAFETY: port I/O touches no memory. Every caller is in this file and
    // names its port as a constant: the first serial port (COM1, 0x3f8 to
    // 0x3ff, `serial_init` and `say`), and in `calibrate` the timer's channel
    // 2 and mode register (0x42, 0x43) and port 0x61, of which it sets only
    // the channel 2 gate and clears the speaker bit. The experimental machine
    // (QEMU's PC) has all three. Several processors may write COM1 at once
    // (`say` from an exception); the effect is interleaved text, not a memory
    // effect. The argument is not restricted by type: a new caller
    // with another port needs this text reassessed.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags))
    }
}

fn inp(port: u16) -> u8 {
    let value: u8;
    // SAFETY: as for `out`: a read of COM1's line status (0x3fd) or of port
    // 0x61, by callers in this file only; no memory.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags))
    }
    value
}

/// The serial port set up by the monitor itself: 115200 baud, 8N1, FIFO.
fn serial_init() {
    for (offset, value) in [
        (1, 0x00),
        (3, 0x80),
        (0, 0x01),
        (1, 0x00),
        (3, 0x03),
        (2, 0xc7),
        (4, 0x0b),
    ] {
        out(COM1 + offset, value);
    }
}

fn say(line: &str) {
    for b in line.bytes().chain(*b"\r\n") {
        // Bounded wait for the transmitter: a missing port cannot hang us.
        for _ in 0..100_000 {
            if inp(COM1 + 5) & 0x20 != 0 {
                break;
            }
        }
        out(COM1, b);
    }
}

/// Halts this processor for good: the terminal code in RAX, and in RDI, RSI,
/// RDX what the outcome records (refusal code or vector; boot instance; plan).
fn halt(code: Terminal, record: [u64; 3]) -> ! {
    let [a, b, c] = record;
    // SAFETY: masks interrupts and halts in a loop; touches no memory and
    // never returns. The registers are only for observation from outside.
    unsafe {
        asm!("cli", "2:", "hlt", "jmp 2b", in("rax") code as u64, in("rdi") a, in("rsi") b, in("rdx") c, options(noreturn, nomem, nostack));
    }
}

/// Builds the monitor's GDT, IDT and identity page tables in its own image
/// and loads them; returns where the processor's environment now is.
fn own_environment() -> Environment {
    let t = &TABLES;
    let set = |word: &AtomicU64, value: u64| word.store(value, Ordering::Relaxed);
    for (i, pd) in t.pd.iter().enumerate() {
        for (j, entry) in pd.iter().enumerate() {
            set(entry, monitor::large_page(i as u64, j as u64));
        }
        set(&t.pdpt[i], monitor::table(pd.as_ptr() as u64));
    }
    set(&t.pml4[0], monitor::table(t.pdpt.as_ptr() as u64));
    for (word, value) in t.gdt.iter().zip(monitor::GDT) {
        set(word, value);
    }
    // SAFETY: `isr_table` is the stubs' address table that the assembly above
    // defines in read-only data; it is copied, never written.
    let stubs = unsafe { isr_table };
    for (pair, handler) in t.idt.chunks(2).zip(stubs) {
        let [low, high] = monitor::gate(handler);
        set(&pair[0], low);
        set(&pair[1], high);
    }
    let gdt = Pointer {
        limit: 23,
        base: t.gdt.as_ptr() as u64,
    };
    let idt = Pointer {
        limit: 32 * 16 - 1,
        base: t.idt.as_ptr() as u64,
    };
    load_tables(&gdt, &idt);
    // SAFETY: one processor, interrupts masked. The page tables (filled
    // above, in the monitor's image) identity-map 0 to 4 GiB, the mapping
    // firmware left in force, so no address in use changes meaning.
    unsafe { asm!("mov cr3, {}", in(reg) t.pml4.as_ptr() as u64, options(nostack)) };
    let (mut gdt, mut idt) = (Pointer { limit: 0, base: 0 }, Pointer { limit: 0, base: 0 });
    let (rsp, cr3): (u64, u64);
    // SAFETY: reads the stack pointer, the descriptor table registers into
    // the two locals, and CR3; changes nothing.
    unsafe {
        asm!(
            "mov {rsp}, rsp",
            "sgdt [{gdt}]",
            "sidt [{idt}]",
            "mov {cr3}, cr3",
            rsp = out(reg) rsp,
            cr3 = out(reg) cr3,
            gdt = in(reg) ptr::addr_of_mut!(gdt),
            idt = in(reg) ptr::addr_of_mut!(idt),
            options(nostack),
        );
    }
    Environment {
        stack_pointer: rsp,
        gdt_base: gdt.base,
        idt_base: idt.base,
        page_tables: cr3 & !0xfff,
    }
}

/// Loads the monitor's GDT and IDT on this processor, reloading CS and the
/// data segment registers. Used by the bootstrap processor and by every
/// application processor.
fn load_tables(gdt: &Pointer, idt: &Pointer) {
    // SAFETY: interrupts are masked. The GDT's code and data descriptors are
    // flat 64-bit ones in the monitor's image (filled by the bootstrap
    // processor before any application processor starts); every IDT gate
    // leads to a stub that halts. After `lgdt` the far return reloads CS,
    // then the data segment registers.
    unsafe {
        asm!(
            "lgdt [{gdt}]", "push {code}", "lea {tmp}, [rip + 2f]", "push {tmp}", "retfq", "2:",
            "mov ds, {sel:e}", "mov es, {sel:e}", "mov ss, {sel:e}", "mov fs, {sel:e}", "mov gs, {sel:e}",
            "lidt [{idt}]",
            gdt = in(reg) gdt as *const Pointer, idt = in(reg) idt as *const Pointer,
            code = const monitor::CODE as u64, sel = in(reg) u64::from(monitor::DATA), tmp = out(reg) _,
        );
    }
}

fn tables() -> (Pointer, Pointer) {
    let t = &TABLES;
    (
        Pointer {
            limit: 23,
            base: t.gdt.as_ptr() as u64,
        },
        Pointer {
            limit: 32 * 16 - 1,
            base: t.idt.as_ptr() as u64,
        },
    )
}

fn rdtsc() -> u64 {
    // SAFETY: reads the time-stamp counter; no memory, no side effect.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn rdmsr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: only IA32_APIC_BASE (0x1b) is read, which every x86-64
    // processor with a local APIC has; no memory.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack))
    };
    u64::from(high) << 32 | u64::from(low)
}

/// Sends an interprocessor interrupt: `low` is the ICR's low word (delivery
/// mode and vector), `dest` the destination APIC ID. Waits a bounded time
/// for delivery in xAPIC mode; returns whether it was accepted.
fn send_ipi(lapic: u64, x2apic: bool, dest: u32, low: u32) -> bool {
    if x2apic {
        let value = u64::from(dest) << 32 | u64::from(low);
        // SAFETY: x2APIC mode (IA32_APIC_BASE bit 10): MSR 0x830 is the
        // interrupt command register; writing it sends the interrupt.
        unsafe {
            asm!("wrmsr", in("ecx") 0x830u32, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nomem, nostack));
        }
        return true;
    }
    let (high_reg, low_reg) = ((lapic + 0x310) as *mut u32, (lapic + 0x300) as *mut u32);
    // SAFETY: xAPIC mode: the local APIC's registers are at `lapic`, the base
    // the block gives (from firmware's table, page-aligned, below 4 GiB and
    // identity-mapped by the monitor's tables); the interrupt command
    // register is written high word first, and read only for its delivery
    // status bit. Volatile, because these are device registers.
    unsafe {
        ptr::write_volatile(high_reg, dest << 24);
        ptr::write_volatile(low_reg, low);
        for _ in 0..1_000_000 {
            if ptr::read_volatile(low_reg) & (1 << 12) == 0 {
                return true;
            }
        }
    }
    false
}

/// Time-stamp counter ticks per millisecond, measured against PIT channel 2
/// for 10 ms; `None` if the PIT does not answer within a bounded time.
fn calibrate() -> Option<u64> {
    out(0x61, (inp(0x61) & 0xfd) | 0x01);
    out(0x43, 0xb0);
    let [low, high] = monitor::PIT_TICKS.to_le_bytes();
    out(0x42, low);
    out(0x42, high);
    let start = rdtsc();
    for _ in 0..100_000_000u64 {
        if inp(0x61) & 0x20 != 0 {
            return monitor::per_ms(rdtsc() - start);
        }
    }
    None
}

fn wait_ms(ms: u64, per_ms: u64) {
    let start = rdtsc();
    while monitor::ms(start, rdtsc(), per_ms) < ms {
        core::hint::spin_loop();
    }
}

// The bring-up's shared state.
// TABLE: one entry per processor to start, (identity | experiment << 32,
// stack top), written completely before the first start signal and never
// changed: a processor finds its own entry by its hardware identity, in the
// trampoline, so a processor that starts late can use nothing but its own
// resources. LOG: one record per confirmation, (target, reported, time,
// stack pointer, complete); the completion flag is written last, and a
// record without it is a processor whose state cannot be established.
const MAX_STARTS: usize = 256;
static TABLE: [AtomicU64; 2 * MAX_STARTS] = [const { AtomicU64::new(0) }; 2 * MAX_STARTS];
static PER_MS: AtomicU64 = AtomicU64::new(1);
const LOG_ENTRIES: usize = 64;
const LOG_WORDS: usize = 5;
static LOG: [AtomicU64; LOG_WORDS * LOG_ENTRIES] =
    [const { AtomicU64::new(0) }; LOG_WORDS * LOG_ENTRIES];
static LOG_LEN: AtomicU64 = AtomicU64::new(0);
/// The stack each processor gets, from the monitor's heap.
const AP_STACK: u64 = 16 << 10;

fn log_confirmation(target: u64, reported: u64) {
    let rsp: u64;
    // SAFETY: reads the stack pointer into a local; no memory, no effect.
    unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)) };
    let i = LOG_LEN.fetch_add(1, Ordering::SeqCst) as usize;
    if i < LOG_ENTRIES {
        let r = &LOG[LOG_WORDS * i..LOG_WORDS * (i + 1)];
        r[0].store(target, Ordering::Relaxed);
        r[1].store(reported, Ordering::Relaxed);
        r[2].store(rdtsc(), Ordering::Relaxed);
        r[3].store(rsp, Ordering::Relaxed);
        r[4].store(1, Ordering::Release);
    }
}

/// This processor's APIC ID from CPUID: leaf 0xb (x2APIC ID) when present,
/// else leaf 1 (initial APIC ID).
fn own_apic() -> u32 {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    // SAFETY: CPUID only reads; leaf 0xb is asked only if leaf 0 says it
    // exists.
    #[allow(unused_unsafe)]
    unsafe {
        if __cpuid(0).eax >= 0xb && __cpuid_count(0xb, 0).ebx != 0 {
            __cpuid_count(0xb, 0).edx
        } else {
            __cpuid(1).ebx >> 24
        }
    }
}

/// Copies the trampoline into the start-up page and fills the fields that do
/// not change between processors.
fn trampoline(page: u64, cr3: u64, count: u64) {
    let start = ptr::addr_of!(ap_tramp_start) as u64;
    let length = ptr::addr_of!(ap_tramp_end) as u64 - start;
    let at = |symbol: *const u8| page + (symbol as u64 - start);
    // SAFETY: the start-up page is the monitor's (the block names it; the
    // contract checks it is a loader page below 1 MiB that nobody else
    // holds), identity-mapped, and no processor runs in it yet: `bring_up`
    // calls this once, before the first INIT or start-up signal of this
    // boot, and the boot stage starts no processor. The trampoline is
    // shorter than a page (checked); every field written lies inside the
    // copy.
    unsafe {
        assert!(length < 4096);
        ptr::copy_nonoverlapping(start as *const u8, page as *mut u8, length as usize);
        ptr::write_unaligned(
            (at(ptr::addr_of!(tr_gdtr)) + 2) as *mut u32,
            at(ptr::addr_of!(tr_gdt)) as u32,
        );
        ptr::write_unaligned(
            at(ptr::addr_of!(tr_far32)) as *mut u32,
            at(ptr::addr_of!(tr_pm)) as u32,
        );
        ptr::write_unaligned(
            at(ptr::addr_of!(tr_far64)) as *mut u32,
            at(ptr::addr_of!(tr_lm)) as u32,
        );
        ptr::write_unaligned(at(ptr::addr_of!(tr_cr3)) as *mut u32, cr3 as u32);
        ptr::write_unaligned(
            at(ptr::addr_of!(tr_entry)) as *mut u64,
            ap_entry as *const () as u64,
        );
        ptr::write_unaligned(
            at(ptr::addr_of!(tr_table)) as *mut u64,
            TABLE.as_ptr() as u64,
        );
        ptr::write_unaligned(at(ptr::addr_of!(tr_count)) as *mut u64, count);
    }
}

/// Starts the processors the block says must start and records
/// their confirmations. Every processor's resources are prepared before the
/// first signal (see TABLE); then, in the default mode, one processor at a
/// time, each waited for up to the deadline. Experiment `concurrent` signals
/// all of them back to back, so that each processor consumes its state while
/// others are still being prepared or started.
fn bring_up(
    block: &v3::Block,
    per_ms: u64,
    selector: u64,
) -> Result<alloc::vec::Vec<Confirmation>, monitor::Refusal> {
    let base = &block.base;
    let x2apic = rdmsr(0x1b) & (1 << 10) != 0;
    let vector = (base.startup >> 12) as u32;
    let targets: alloc::vec::Vec<u32> = block
        .processors
        .iter()
        .filter(|p| bringup::must_start(block, p))
        .map(|p| p.apic)
        .take(MAX_STARTS)
        .collect();
    let _ = selector;
    // Exhaustion is refused before anything is allocated or signalled.
    #[cfg(feature = "emulation-experiments")]
    if monitor::experiment(selector) == monitor::Experiment::ExhaustHeap {
        let free = HEAP.free();
        let _: &'static mut [u8] = alloc::vec![0u8; (free - (8 << 10)) as usize].leak();
    }
    let free = HEAP.free();
    // Each stack is a separate allocation, so a little room is kept for
    // alignment and the vectors of the report.
    if !bringup::resources_fit(
        targets.len() as u64,
        AP_STACK + 64,
        free.saturating_sub(64 << 10),
    ) {
        return Err(monitor::Refusal::Resources);
    }
    // Every entry before any signal; never changed afterwards.
    for (i, &apic) in targets.iter().enumerate() {
        let stack: &'static mut [u8] = alloc::vec![0u8; AP_STACK as usize].leak();
        let top = (stack.as_ptr() as u64 + AP_STACK) & !15;
        #[allow(unused_mut)]
        let mut experiment = 0u64;
        #[cfg(feature = "emulation-experiments")]
        if i + 1 == targets.len() {
            experiment = selector;
        }
        TABLE[2 * i].store(u64::from(apic) | experiment << 32, Ordering::SeqCst);
        TABLE[2 * i + 1].store(top, Ordering::SeqCst);
    }
    trampoline(
        base.startup,
        ptr::addr_of!(TABLES.pml4) as u64,
        targets.len() as u64,
    );
    #[cfg(feature = "emulation-experiments")]
    let concurrent = monitor::experiment(selector) == monitor::Experiment::Concurrent;
    #[cfg(not(feature = "emulation-experiments"))]
    let concurrent = false;
    let confirmed = |apic: u32| {
        let n = (LOG_LEN.load(Ordering::SeqCst) as usize).min(LOG_ENTRIES);
        (0..n).any(|k| {
            LOG[LOG_WORDS * k + 4].load(Ordering::Acquire) == 1
                && LOG[LOG_WORDS * k].load(Ordering::SeqCst) == u64::from(apic)
        })
    };
    let mut sent = alloc::vec::Vec::with_capacity(targets.len());
    let signal = |apic: u32| {
        send_ipi(base.lapic_base, x2apic, apic, 0x4500);
        wait_ms(monitor::INIT_MS, per_ms);
        send_ipi(base.lapic_base, x2apic, apic, 0x4600 | vector);
        wait_ms(monitor::SIPI_MS, per_ms);
        send_ipi(base.lapic_base, x2apic, apic, 0x4600 | vector);
    };
    if concurrent {
        // INIT to every processor, then the start-up signals to every
        // processor: all of them run the trampoline at once.
        let at = rdtsc();
        for &apic in &targets {
            sent.push((apic, at));
            send_ipi(base.lapic_base, x2apic, apic, 0x4500);
        }
        wait_ms(monitor::INIT_MS, per_ms);
        for _ in 0..2 {
            for &apic in &targets {
                send_ipi(base.lapic_base, x2apic, apic, 0x4600 | vector);
            }
            wait_ms(monitor::SIPI_MS, per_ms);
        }
    }
    for (i, &apic) in targets.iter().enumerate().filter(|_| !concurrent) {
        let at = rdtsc();
        sent.push((apic, at));
        #[cfg(feature = "emulation-experiments")]
        let skip =
            i + 1 == targets.len() && monitor::experiment(selector) == monitor::Experiment::Missing;
        #[cfg(not(feature = "emulation-experiments"))]
        let skip = {
            let _ = i;
            false
        };
        if !skip {
            signal(apic);
        }
        while monitor::ms(at, rdtsc(), per_ms) <= monitor::DEADLINE_MS && !confirmed(apic) {
            core::hint::spin_loop();
        }
    }
    wait_ms(monitor::GRACE_MS, per_ms);
    let stack_of =
        |apic: u32| bringup::slot(&targets, apic).map(|i| TABLE[2 * i + 1].load(Ordering::SeqCst));
    let written = LOG_LEN.load(Ordering::SeqCst) as usize;
    let n = written.min(LOG_ENTRIES);
    let mut log: alloc::vec::Vec<Confirmation> = (0..n)
        .map(|k| {
            let w = |o: usize| LOG[LOG_WORDS * k + o].load(Ordering::SeqCst);
            let complete = LOG[LOG_WORDS * k + 4].load(Ordering::Acquire) == 1;
            let (target, reported, tsc, rsp) = (w(0), w(1), w(2), w(3));
            let from = sent
                .iter()
                .find(|s| u64::from(s.0) == target)
                .map_or(tsc, |s| s.1);
            let own_stack =
                stack_of(target as u32).is_some_and(|top| rsp <= top && rsp > top - AP_STACK);
            Confirmation {
                target: target as u32,
                reported: reported as u32,
                after: monitor::ms(from, tsc, per_ms),
                own_stack,
                complete,
            }
        })
        .collect();
    // Records the full log could not keep are lost: each counts as
    // an incomplete record, whose processor's state cannot be established.
    for _ in n..written {
        log.push(Confirmation {
            target: 0,
            reported: 0,
            after: 0,
            own_stack: false,
            complete: false,
        });
    }
    // Hold every processor that is not running monitor code: INIT only.
    for p in block
        .processors
        .iter()
        .filter(|p| bringup::hold(block, p, &log))
    {
        send_ipi(base.lapic_base, x2apic, p.apic, 0x4500);
    }
    Ok(log)
}

/// An application processor, from the trampoline, with the identity under
/// which it found its entry in RDI: the monitor's tables, one confirmation,
/// parked.
extern "C" fn ap_main(target: u64) -> ! {
    let (gdt, idt) = tables();
    load_tables(&gdt, &idt);
    let apic = own_apic();
    #[allow(unused_mut)]
    let mut reported = u64::from(apic);
    #[cfg(feature = "emulation-experiments")]
    {
        let per_ms = PER_MS.load(Ordering::SeqCst);
        let entry = (0..MAX_STARTS)
            .map(|i| TABLE[2 * i].load(Ordering::SeqCst))
            .find(|e| e & 0xffff_ffff == target)
            .unwrap_or(0);
        match monitor::experiment(entry >> 32) {
            monitor::Experiment::Delayed => wait_ms(400, per_ms),
            monitor::Experiment::Late => wait_ms(1800, per_ms),
            monitor::Experiment::Duplicate => log_confirmation(target, reported),
            monitor::Experiment::Identity => reported ^= 0x40,
            monitor::Experiment::ApFault => {
                // SAFETY: experiment only: an invalid opcode before the
                // confirmation, which the IDT sends to `monitor_exception`,
                // which halts this processor.
                unsafe { asm!("ud2", options(nomem, nostack)) };
            }
            monitor::Experiment::FloodLog => {
                for _ in 0..70 {
                    log_confirmation(target, reported);
                }
            }
            _ => {}
        }
    }
    log_confirmation(target, reported);
    halt(Terminal::Parked, [u64::from(apic), target, 0])
}

extern "C" fn monitor_main(block_address: u64, block_length: u64, boot: u64, selector: u64) -> ! {
    serial_init();
    say(monitor::NAME);
    // The heap before the IDT and before anything allocates. A
    // refused set-up leaves every allocation refused; `layout` refuses below.
    let l = linked();
    let _ = HEAP.init(l.heap_start, l.heap_end);
    let env = own_environment();
    let handed = Handed {
        block_address,
        block_length,
        boot,
    };
    let refuse = |r: monitor::Refusal| -> ! {
        say(&alloc::format!("monitor verdict refused {}", r.text()));
        halt(Terminal::Refused, [r.code(), boot, 0])
    };
    let placement = monitor::layout(&l).unwrap_or_else(|r| refuse(r));
    monitor::environment(&placement, &env).unwrap_or_else(|r| refuse(r));
    say("monitor environment own stack gdt idt page-tables");
    let length = monitor::locate(&handed, &placement).unwrap_or_else(|r| refuse(r));
    // SAFETY: `locate` showed that the block starts at the start of the
    // monitor's block area and is no longer than it; the area lies in the
    // monitor's memory, identity-mapped, and nothing writes it while the
    // slice lives.
    let bytes = unsafe { core::slice::from_raw_parts(block_address as *const u8, length) };
    let block = monitor::verify(&handed, &placement, bytes).unwrap_or_else(|r| refuse(r));
    for line in monitor::report(&block, bytes) {
        say(&line);
    }
    #[cfg(feature = "emulation-experiments")]
    if monitor::experiment(selector) == monitor::Experiment::Exception {
        say("monitor injected-exception");
        // SAFETY: experiment C5 only: an invalid opcode, which the IDT sends
        // to `monitor_exception`, which halts.
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
    #[cfg(not(feature = "emulation-experiments"))]
    let _ = selector;
    // Memory accounting, time base, processors.
    let memory = bringup::memory(&block).unwrap_or_else(|| refuse(monitor::Refusal::Memory));
    let per_ms = calibrate().unwrap_or_else(|| refuse(monitor::Refusal::Timer));
    PER_MS.store(per_ms, Ordering::SeqCst);
    say(&alloc::format!("monitor time-base tsc-per-ms={per_ms}"));
    let started = rdtsc();
    let log = bring_up(&block, per_ms, selector).unwrap_or_else(|r| refuse(r));
    let starts = block
        .processors
        .iter()
        .filter(|p| bringup::must_start(&block, p))
        .count() as u64;
    let elapsed = monitor::ms(started, rdtsc(), per_ms);
    say(&alloc::format!(
        "monitor bring-up elapsed-ms={elapsed} bound-ms={}",
        monitor::bound(starts)
    ));
    let mut outcomes = alloc::vec![bringup::Outcome::NotStarted; block.processors.len()];
    let (account, verdict) = bringup::account(&block, &log, monitor::limits(), &mut outcomes);
    for c in &log {
        say(&alloc::format!(
            "monitor confirmation target={} reported={} after-ms={} own-stack={} complete={}",
            c.target,
            c.reported,
            c.after,
            if c.own_stack { "yes" } else { "no" },
            if c.complete { "yes" } else { "no" }
        ));
    }
    for line in monitor::bringup_report(&block, &log, &memory, &account, &outcomes, &verdict) {
        say(&line);
    }
    match verdict {
        bringup::Verdict::Initialized => halt(
            Terminal::Initialized,
            [
                u64::from(account.observed),
                block.base.boot.0,
                block.base.plan.0,
            ],
        ),
        bringup::Verdict::Failed(f) => {
            let (kind, apic) = monitor::failure_record(&f);
            halt(Terminal::BringupFailed, [kind, apic, block.base.boot.0])
        }
    }
}

/// Any processor's exception, from the stubs. Allocates nothing:
/// it works with the heap unset, used up or in use by another processor.
/// Only the first exception in the monitor writes its line; any other, a
/// nested one included, halts at once with its vector in RDI.
extern "C" fn monitor_exception(vector: u64, error: u64, rip: u64, cr2: u64) -> ! {
    if monitor::first(&REPORTED) {
        let mut buf = [0u8; monitor::EXCEPTION_LINE];
        say(monitor::exception_line(vector, error, rip, cr2, &mut buf));
    }
    halt(Terminal::Exception, [vector, 0, 0])
}

/// A refused allocation ends here too (Rust's default for `no_std`); the
/// line says so when the heap has refused a request.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    say(if HEAP.refused() > 0 {
        "monitor panic heap-refused"
    } else {
        "monitor panic"
    });
    halt(Terminal::Panic, [0; 3])
}
