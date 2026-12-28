// SPDX-License-Identifier: Apache-2.0
//! OpenPAR: the experimental monitor's **safe logic**.
//!
//! Declared component "monitor safe logic" of
//! docs/specifications/monitor.md, section 6: this crate forbids `unsafe`.
//! Everything the monitor decides at entry is here, as pure functions that run
//! and are tested on the host. The privileged interface (`src/arch/`) only
//! switches to the monitor's own stack, descriptor tables and page tables,
//! forms the byte slice of the block area, writes the serial port and halts.
//!
//! Scope: under QEMU with OVMF; monitor entry, handover validation and
//! processor initialization; no guest runs, no virtualization extension is
//! used.
//!
//! At entry, in this order (monitor specification, section 3):
//!
//! 1. the layout the monitor was linked with is the contract's ([`layout`]);
//! 2. its execution environment is its own: stack, descriptor tables and page
//!    tables inside its image or stack ([`environment`]);
//! 3. the block is where the contract puts it and no longer than its area
//!    ([`locate`]);
//! 4. the block decodes and passes every check of contract version 2, and is
//!    bound to the boot instance handed over in a register and to the
//!    monitor's own placement ([`verify`]);
//! 5. the report is printed, and processor initialization follows. A refusal
//!    at any step halts with a terminal code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use openpar_native_model::authorization::BootId;
use openpar_native_model::bringup::{self, Account, Failure, Outcome, Owner, Verdict};
use openpar_native_model::handover_v2::{self as v2, Expect, Placement};
use openpar_native_model::handover_v3::{self as v3, Block};

pub use openpar_native_model::handover_v2::BLOCK_SIZE;

/// This program's name and version on its first console line.
pub const NAME: &str = "openpar-monitor 2 n1-c2";

/// What the boot stage hands over, in registers, at the transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handed {
    pub block_address: u64,
    pub block_length: u64,
    pub boot: u64,
}

/// The addresses the linker gave the monitor (from its linker script's
/// symbols), as the privileged interface reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Linked {
    pub image_start: u64,
    /// The end of what the image really uses: code, data, bss.
    pub image_used: u64,
    pub entry: u64,
    pub stack_bottom: u64,
    pub stack_top: u64,
    pub block_start: u64,
    pub block_end: u64,
    pub heap_start: u64,
    pub heap_end: u64,
}

/// Where the processor's execution environment lives after the monitor
/// switched to its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Environment {
    pub stack_pointer: u64,
    pub gdt_base: u64,
    pub idt_base: u64,
    pub page_tables: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The monitor was not linked with the contract's layout: a build defect.
    Layout,
    /// Stack, descriptor tables or page tables outside the monitor.
    Environment,
    /// The block is not at the start of the block area.
    BlockOutside,
    /// The block is empty or longer than the block area.
    BlockLength,
    /// The block failed decoding, a check or the binding (contract
    /// version 3, which contains version 2).
    Handover(v3::Error),
    /// The time base could not be calibrated (no PIT response).
    Timer,
    /// The memory accounting does not add up (never expected: the
    /// contract's checks make it impossible).
    Memory,
    /// The stacks of the processors to start do not fit the heap:
    /// refused before any start signal.
    Resources,
}

fn inner_code(e: &v2::Error) -> u64 {
    use v2::Error as E;
    match e {
        E::BadMagic => 1,
        E::Version => 2,
        E::Truncated => 3,
        E::Trailing => 4,
        E::Digest => 5,
        E::Value => 6,
        E::Identity => 7,
        E::Binding => 8,
        E::Structure(_) => 9,
        E::Bounds => 10,
        E::Overlap => 11,
        E::Map => 12,
        E::Placement => 13,
        E::MapInconsistent => 14,
        E::Startup => 15,
        E::Processor => 16,
    }
}

impl Refusal {
    /// A number for the refusal, left in RDI at the halt. The codes are
    /// stable: a layout or digest error of version 3 has the code
    /// of the same error of version 2.
    pub fn code(&self) -> u64 {
        use v3::Error as E;
        match self {
            Refusal::Layout => 1,
            Refusal::Environment => 2,
            Refusal::BlockOutside => 3,
            Refusal::BlockLength => 4,
            Refusal::Timer => 5,
            Refusal::Memory => 6,
            Refusal::Resources => 7,
            Refusal::Handover(e) => {
                0x100
                    + match e {
                        E::BadMagic => 1,
                        E::Version => 2,
                        E::Truncated => 3,
                        E::Trailing => 4,
                        E::Digest => 5,
                        E::Value => 6,
                        E::Inner(inner) => inner_code(inner),
                        E::Count => 0x11,
                        E::Duplicate => 0x12,
                        E::Contradictory => 0x13,
                        E::Missing => 0x14,
                        E::Bootstrap => 0x15,
                        E::Unaddressable => 0x16,
                    }
            }
        }
    }
    pub fn text(&self) -> String {
        match self {
            Refusal::Layout => "layout".into(),
            Refusal::Environment => "environment".into(),
            Refusal::BlockOutside => "block-outside".into(),
            Refusal::BlockLength => "block-length".into(),
            Refusal::Handover(v3::Error::Inner(e)) => format!("handover {e:?}"),
            Refusal::Handover(e) => format!("handover {e:?}"),
            Refusal::Timer => "timer".into(),
            Refusal::Memory => "memory".into(),
            Refusal::Resources => "resources".into(),
        }
    }
}

/// How the monitor ends: the code in RAX while the processor halts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Terminal {
    /// The block verified. Reserved: every run goes on to processor
    /// initialization, so no run halts with this code.
    Verified = 0x4e31_c100_0000_0001,
    /// A refusal; its code in RDI.
    Refused = 0x4e31_c100_0000_0002,
    /// Every processor that must start confirmed; accounting
    /// printed; RDI the processors observed, RSI the boot instance, RDX the
    /// plan identity.
    Initialized = 0x4e31_c100_0000_0003,
    /// Bring-up failed; RDI the failure ([`failure_record`]), RSI
    /// the APIC ID concerned, RDX the boot instance.
    BringupFailed = 0x4e31_c100_0000_0004,
    /// An application processor parked by the monitor; RDI its APIC
    /// ID as it read it.
    Parked = 0x4e31_c100_0000_00a0,
    /// A processor exception; its vector in RDI.
    Exception = 0x4e31_c100_0000_00fe,
    /// A panic.
    Panic = 0x4e31_c100_0000_00ff,
}

/// Step 1: the placement the monitor was linked for, if it is exactly the
/// contract's for its base and the image fits its area.
pub fn layout(l: &Linked) -> Result<Placement, Refusal> {
    let p = v2::placement(l.image_start, l.entry).ok_or(Refusal::Layout)?;
    let linked = [
        (l.stack_bottom, l.stack_top, p.stack),
        (l.block_start, l.block_end, p.block),
        (l.heap_start, l.heap_end, p.heap),
    ];
    let same = linked.iter().all(|&(s, e, x)| s == x.start && e == x.end);
    let fits = l.image_start <= l.image_used && l.image_used <= p.image.end;
    let entry = p.image.start <= l.entry && l.entry < l.image_used;
    if !(same && fits && entry && l.image_start % v2::PAGE == 0) {
        return Err(Refusal::Layout);
    }
    Ok(p)
}

fn inside(address: u64, start: u64, end: u64) -> bool {
    start <= address && address < end
}

/// Step 2: the stack pointer in the monitor's stack; the descriptor tables
/// and the page tables in the monitor's image. Nothing of the boot stage's or
/// of firmware's is used from here on.
pub fn environment(p: &Placement, e: &Environment) -> Result<(), Refusal> {
    let (img, stk) = (p.image, p.stack);
    let ok = inside(e.stack_pointer, stk.start, stk.end + 1)
        && e.stack_pointer > stk.start
        && inside(e.gdt_base, img.start, img.end)
        && inside(e.idt_base, img.start, img.end)
        && inside(e.page_tables, img.start, img.end)
        && e.page_tables % v2::PAGE == 0;
    if ok {
        Ok(())
    } else {
        Err(Refusal::Environment)
    }
}

/// Step 3: the length of the block to read, if it lies at the start of the
/// block area and fits it. Only then may the privileged interface form a byte
/// slice of it.
pub fn locate(h: &Handed, p: &Placement) -> Result<usize, Refusal> {
    if h.block_address != p.block.start {
        return Err(Refusal::BlockOutside);
    }
    let room = p.block.end - p.block.start;
    if h.block_length == 0 || h.block_length > room {
        return Err(Refusal::BlockLength);
    }
    Ok(h.block_length as usize)
}

/// Step 4: decode, check and bind.
pub fn verify(h: &Handed, p: &Placement, bytes: &[u8]) -> Result<Block, Refusal> {
    let expect = Expect {
        boot: BootId(h.boot),
        placement: *p,
    };
    v3::decode(bytes, &expect).map_err(Refusal::Handover)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for n in [b >> 4, b & 15] {
            s.push(char::from_digit(u32::from(n), 16).unwrap_or('0'));
        }
    }
    s
}

/// Step 5: the report, one line each, after a verified block: its size and
/// digest, the three identities kept apart, and what the block hands the
/// monitor.
pub fn report(block: &Block, bytes: &[u8]) -> Vec<String> {
    let b = &block.base;
    let digest = openpar_native_model::bootstrap::Digest::of(bytes);
    let monitor_cores = b.holders[0].cores as usize;
    let monitor_extents = b.holders[0].extents as usize;
    let memory: u64 = b.memory[..monitor_extents]
        .iter()
        .map(|e| e.end - e.start)
        .sum();
    alloc::vec![
        format!(
            "monitor block bytes={} digest={}",
            bytes.len(),
            hex(&digest.0)
        ),
        format!("monitor identity plan={:016x}", b.plan.0),
        format!("monitor identity boot-instance={:016x}", b.boot.0),
        format!("monitor identity manifest={}", hex(&b.manifest)),
        format!("monitor identity image={}", hex(&b.image)),
        format!(
            "monitor processors listed={} bsp-apic={}",
            block.processors.len(),
            block.bsp_apic
        ),
        format!(
            "monitor owns cores={} memory-bytes={} partitions={} startup-page={:#x} bsp={}",
            monitor_cores,
            memory,
            b.holders.len() - 1,
            b.startup,
            b.bsp
        ),
        "monitor verdict verified".into(),
    ]
}

/// The monitor's global descriptor table: null, 64-bit code ([`CODE`]),
/// data ([`DATA`]), flat.
pub const GDT: [u64; 3] = [0, 0x00af_9a00_0000_ffff, 0x00cf_9200_0000_ffff];
pub const CODE: u16 = 0x08;
pub const DATA: u16 = 0x10;

/// Entry `entry` of page directory `directory` of the identity map of the
/// first 4 GiB: a present, writable 2 MiB page at the same address.
pub const fn large_page(directory: u64, entry: u64) -> u64 {
    (directory << 30) | (entry << 21) | 0x83
}

/// A present, writable entry pointing at the next table.
pub const fn table(address: u64) -> u64 {
    address | 0x03
}

/// An interrupt gate (type 0x8e) to `handler` through the code selector, as
/// the two 64-bit halves of an IDT entry.
pub const fn gate(handler: u64) -> [u64; 2] {
    [
        (handler & 0xffff)
            | ((CODE as u64) << 16)
            | (0x8e << 40)
            | (((handler >> 16) & 0xffff) << 48),
        handler >> 32,
    ]
}

/// The bump allocator's one decision: where a block of `size` bytes aligned
/// to `align` (a power of two) starts when the free part of the heap begins
/// at `next` and ends at `end`, and where the free part begins after it.
/// `None` when the heap is not set up (`next` is 0) or the block does not fit.
pub fn bump(next: u64, end: u64, size: u64, align: u64) -> Option<(u64, u64)> {
    if next == 0 || !align.is_power_of_two() {
        return None;
    }
    let start = next.checked_add(align - 1)? & !(align - 1);
    let after = start.checked_add(size)?;
    (after <= end).then_some((start, after))
}

/// The monitor's heap as shared state: the free part
/// `[next, end)`, handed out upwards and never returned, by any number of
/// callers at once on any processors. `next` changes only through one
/// compare-exchange from the value a caller placed its block after, so two
/// callers can never be given overlapping blocks.
///
/// Contract: [`Heap::init`] once, before any allocation and before any other
/// processor is started; until then, and after a refused `init`, every
/// request is refused. A refusal leaves the heap unchanged and is counted.
pub struct Heap {
    next: AtomicU64,
    end: AtomicU64,
    refused: AtomicU64,
}

/// One attempt to place a block ([`Heap::attempt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The block starts here; the heap now begins after it.
    Placed(u64),
    /// Another caller moved the heap since `seen`; it now begins here.
    Moved(u64),
    /// The block does not fit, or the heap is not set up.
    Refused,
}

impl Heap {
    pub const fn new() -> Self {
        Heap {
            next: AtomicU64::new(0),
            end: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    /// Sets the heap to `[start, end)`. Refused, leaving it unusable, when it
    /// is already set, `start` is 0 or `start > end`.
    pub fn init(&self, start: u64, end: u64) -> bool {
        if start == 0 || start > end || self.next.load(Ordering::Acquire) != 0 {
            return false;
        }
        self.end.store(end, Ordering::Relaxed);
        // Release: a caller that sees `next` set also sees `end`.
        self.next
            .compare_exchange(0, start, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    }

    /// One step: place the block after `seen`, the start of the free part a
    /// caller last observed, if the heap still begins there.
    pub fn attempt(&self, seen: u64, size: u64, align: u64) -> Attempt {
        let end = self.end.load(Ordering::Relaxed);
        let Some((start, after)) = bump(seen, end, size, align) else {
            return Attempt::Refused;
        };
        match self
            .next
            .compare_exchange(seen, after, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Attempt::Placed(start),
            Err(now) => Attempt::Moved(now),
        }
    }

    /// A block of `size` bytes aligned to `align`, or `None` (counted) when
    /// it does not fit. Terminates: an attempt fails only when another
    /// caller's succeeded and moved `next` strictly upwards, which can happen
    /// at most `end - next` times.
    pub fn take(&self, size: u64, align: u64) -> Option<u64> {
        let mut seen = self.next.load(Ordering::Acquire);
        loop {
            match self.attempt(seen, size, align) {
                Attempt::Placed(start) => return Some(start),
                Attempt::Moved(now) => seen = now,
                Attempt::Refused => {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        }
    }

    /// Bytes still free (0 before `init`).
    pub fn free(&self) -> u64 {
        let next = self.next.load(Ordering::Acquire);
        if next == 0 {
            return 0;
        }
        self.end.load(Ordering::Relaxed).saturating_sub(next)
    }

    /// How many requests were refused.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

/// True for the first caller only: the exception path reports at
/// most once in the whole monitor, so a nested exception on the reporting
/// processor, or a second processor's exception, halts without writing and
/// without recursing. Its vector stays in its registers.
pub fn first(flag: &AtomicBool) -> bool {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Room for the longest [`exception_line`].
pub const EXCEPTION_LINE: usize = 128;

/// "monitor exception vector=V error=0x.. rip=0x.. cr2=0x..", written into
/// `buf` without allocating.
pub fn exception_line(
    vector: u64,
    error: u64,
    rip: u64,
    cr2: u64,
    buf: &mut [u8; EXCEPTION_LINE],
) -> &str {
    let mut w = Writer { buf, len: 0 };
    w.text("monitor exception vector=");
    w.decimal(vector);
    for (name, value) in [(" error=0x", error), (" rip=0x", rip), (" cr2=0x", cr2)] {
        w.text(name);
        w.hex(value);
    }
    let len = w.len;
    // Only ASCII is written, so this never fails.
    core::str::from_utf8(&buf[..len]).unwrap_or("monitor exception")
}

struct Writer<'a> {
    buf: &'a mut [u8; EXCEPTION_LINE],
    len: usize,
}

impl Writer<'_> {
    fn byte(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }
    fn text(&mut self, s: &str) {
        s.bytes().for_each(|b| self.byte(b));
    }
    fn decimal(&mut self, mut v: u64) {
        let mut digits = [0u8; 20];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        digits[..n].iter().rev().for_each(|&d| self.byte(d));
    }
    fn hex(&mut self, v: u64) {
        let digits = (64 - v.leading_zeros()).div_ceil(4).max(1);
        for i in (0..digits).rev() {
            self.byte(b"0123456789abcdef"[((v >> (4 * i)) & 0xf) as usize]);
        }
    }
}

/// Bring-up limits, in milliseconds of the calibrated time base. Generous for
/// emulation (TCG): a confirmation after [`PROMPT_MS`] is delayed, after
/// [`DEADLINE_MS`] late; after the last start the monitor waits [`GRACE_MS`]
/// more for late and duplicate confirmations before it judges.
pub const PROMPT_MS: u64 = 100;
pub const DEADLINE_MS: u64 = 1000;
pub const GRACE_MS: u64 = 2500;
/// INIT to the first start-up signal, and between the two.
pub const INIT_MS: u64 = 10;
pub const SIPI_MS: u64 = 1;
/// The PIT counts 1,193,182 times a second; the calibration counts 11,932
/// ticks, 10 ms.
pub const PIT_TICKS: u16 = 11_932;
pub const PIT_MS: u64 = 10;

pub fn limits() -> bringup::Limits {
    bringup::Limits {
        prompt: PROMPT_MS,
        deadline: DEADLINE_MS,
    }
}

/// Time-stamp counter ticks per millisecond from a PIT calibration; `None`
/// if the measurement is implausible (zero).
pub fn per_ms(ticks: u64) -> Option<u64> {
    (ticks / PIT_MS).checked_sub(0).filter(|&t| t > 0)
}

/// Whole milliseconds between two time-stamp counter readings.
pub fn ms(from: u64, to: u64, per_ms: u64) -> u64 {
    to.saturating_sub(from) / per_ms.max(1)
}

/// The terminal record of a failed bring-up: (kind, APIC ID).
pub fn failure_record(f: &Failure) -> (u64, u64) {
    match *f {
        Failure::Contradictory { reported } => (1, u64::from(reported)),
        Failure::Duplicate { apic } => (2, u64::from(apic)),
        Failure::Missing { apic } => (3, u64::from(apic)),
        Failure::Interference { apic } => (4, u64::from(apic)),
        Failure::Incomplete { records } => (5, u64::from(records)),
    }
}

fn owner_text(o: Owner) -> String {
    match o {
        Owner::Monitor => "monitor".into(),
        Owner::Partition(p) => format!("partition-{p}"),
        Owner::Unassigned => "unassigned".into(),
        Owner::Unavailable => "unavailable".into(),
    }
}

/// The accounting line the harness compares, in a fixed order.
pub fn account_line(a: &Account) -> String {
    format!(
        "monitor processors expected={} observed={} monitor={} partition={} unassigned={} unavailable={} started={} missing={} duplicate={} delayed={} late={} contradictory={} incomplete={} interference={}",
        a.expected, a.observed, a.monitor, a.partition, a.unassigned, a.unavailable,
        a.started, a.missing, a.duplicate, a.delayed, a.late, a.contradictory, a.incomplete,
        a.interference
    )
}

/// The report of processor initialization: memory, one line per processor, the accounting, the
/// verdict.
pub fn bringup_report(
    b: &Block,
    log: &[bringup::Confirmation],
    memory: &bringup::Memory,
    a: &Account,
    outcomes: &[Outcome],
    v: &Verdict,
) -> Vec<String> {
    let mut lines = alloc::vec![format!(
        "monitor memory total={} monitor={} partitions={} startup={} boot-stage={} unassigned={} reserved={}",
        memory.total, memory.monitor, memory.partitions, memory.startup, memory.boot_stage,
        memory.unassigned, memory.reserved
    )];
    for (p, o) in b.processors.iter().zip(outcomes) {
        let outcome = match o {
            Outcome::Bootstrap => "bootstrap",
            Outcome::Confirmed => "confirmed",
            Outcome::Delayed => "delayed",
            Outcome::Missing => "missing",
            Outcome::NotStarted => "not-started",
        };
        let known = |v: u32| {
            if v == v3::NONE {
                "none".into()
            } else {
                format!("{v}")
            }
        };
        let asked = bringup::requested(b, p, log);
        let state = match bringup::derived(b, p, log, limits()) {
            bringup::Derived::Bootstrap => "bootstrap",
            bringup::Derived::Unassigned => "unassigned",
            bringup::Derived::Unavailable => "unavailable",
            bringup::Derived::Initialized => "initialized",
            bringup::Derived::ContainmentUnknown => "containment-unknown-quarantined",
        };
        let recovery = match bringup::eligibility(bringup::derived(b, p, log, limits())) {
            bringup::Eligibility::NotApplicable => "not-applicable".into(),
            bringup::Eligibility::Ineligible { unmet } => format!("ineligible-{unmet}-unmet"),
            bringup::Eligibility::Quarantined { unmet } => format!("quarantined-{unmet}-unmet"),
        };
        lines.push(format!(
            "monitor processor apic={} requested={}{} reported={} state={} recovery={}",
            p.apic,
            if asked.initialization { "init" } else { "none" },
            if asked.hold { "+hold" } else { "" },
            outcome,
            state,
            recovery
        ));
        lines.push(format!(
            "monitor processor apic={} core={} socket={} owner={} outcome={} held={}",
            p.apic,
            known(p.core),
            known(p.socket),
            owner_text(bringup::owner(b, p)),
            outcome,
            if bringup::hold(b, p, log) {
                "init"
            } else {
                "no"
            }
        ));
    }
    lines.push(account_line(a));
    let normal = bringup::normalized(b, log, limits(), a);
    let digest = openpar_native_model::bootstrap::Digest::of(normal.as_bytes());
    lines.push(format!(
        "monitor accounting-normal digest={}",
        hex(&digest.0)
    ));
    lines.push(match v {
        Verdict::Initialized => "monitor verdict initialized".into(),
        Verdict::Failed(f) => {
            let (kind, apic) = failure_record(f);
            let name = [
                "",
                "contradictory",
                "duplicate",
                "missing",
                "interference",
                "incomplete",
            ][kind as usize];
            format!("monitor verdict bringup-failed {name} apic={apic}")
        }
    });
    lines
}

/// Bring-up failure injection, `emulation-experiments` builds only: what the
/// boot stage asks for in R8.
#[cfg(feature = "emulation-experiments")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Experiment {
    None,
    /// C5: an invalid opcode after the block is verified.
    Exception,
    /// The last processor that must start is never sent its start signal.
    Missing,
    /// The last processor confirms after the prompt limit, within the deadline.
    Delayed,
    /// The last processor confirms after the deadline.
    Late,
    /// The last processor confirms twice.
    Duplicate,
    /// The last processor reports another identity than its own.
    Identity,
    /// Every processor signalled back to back, none waited for: each
    /// consumes its initialization state while others are being prepared
    /// or started (the late-initialization question).
    Concurrent,
    /// The last processor takes an exception during initialization,
    /// before it confirms: interrupted initialization.
    ApFault,
    /// The heap is used up before the stacks are allocated.
    ExhaustHeap,
    /// The last processor writes more records than the log holds.
    FloodLog,
}

#[cfg(feature = "emulation-experiments")]
pub fn experiment(selector: u64) -> Experiment {
    match selector {
        1 => Experiment::Exception,
        2 => Experiment::Missing,
        3 => Experiment::Delayed,
        4 => Experiment::Late,
        5 => Experiment::Duplicate,
        6 => Experiment::Identity,
        7 => Experiment::Concurrent,
        8 => Experiment::ApFault,
        9 => Experiment::ExhaustHeap,
        10 => Experiment::FloodLog,
        _ => Experiment::None,
    }
}

/// The slack the bound allows for the work between waits.
pub const SLACK_MS: u64 = 1000;

/// The longest a bring-up of `starts` processors may take.
pub fn bound(starts: u64) -> u64 {
    bringup::bound_ms(starts, INIT_MS, SIPI_MS, limits(), GRACE_MS, SLACK_MS)
}
