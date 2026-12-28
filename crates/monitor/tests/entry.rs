// SPDX-License-Identifier: Apache-2.0
//! The monitor's entry decisions, on the host. Every refusal of
//! `layout`, `environment`, `locate` and `verify`, the report, and the
//! terminal and refusal codes the harness reads from outside.
use openpar_core::*;
use openpar_monitor::*;
use openpar_native_model::authorization::{BootId, PlanId};
use openpar_native_model::bundle::*;
use openpar_native_model::handover_v2::{self as v2, MapKind as K};
use openpar_native_model::handover_v3 as v3;

const MIB: u64 = 1 << 20;
const BASE: u64 = 32 * MIB;
const BOOT: u64 = 0x5eed_0001;

fn linked() -> Linked {
    let p = v2::placement(BASE, BASE).unwrap();
    Linked {
        image_start: BASE,
        image_used: BASE + 0x12000,
        entry: BASE,
        stack_bottom: p.stack.start,
        stack_top: p.stack.end,
        block_start: p.block.start,
        block_end: p.block.end,
        heap_start: p.heap.start,
        heap_end: p.heap.end,
    }
}

fn placement() -> v2::Placement {
    layout(&linked()).unwrap()
}

/// A version 3 block for three processors, the monitor at 32 MiB.
fn block(boot: u64) -> Vec<u8> {
    let inventory = InventoryBundle {
        platform: "synthetic".into(),
        granule: 4096,
        smt: Smt::Off,
        nodes: vec![0],
        cpus: (0..3)
            .map(|i| Cpu {
                id: CpuId(i),
                core: CoreId(i),
                socket: SocketId(0),
                node: NodeId(0),
                kind: CoreKind::Uniform,
            })
            .collect(),
        memory: vec![Memory {
            extent: Extent::new(32 * MIB, 512 * MIB),
            node: NodeId(0),
        }],
        reserved: vec![],
    };
    let plan = PlanBundle {
        monitor: MonitorCpu::Dedicated,
        claims: vec![
            ClaimBundle {
                holder: Holder::Monitor,
                cores: vec![CoreId(0)],
                memory: vec![Extent::new(BASE, 48 * MIB)],
            },
            ClaimBundle {
                holder: Holder::Partition(1),
                cores: vec![CoreId(1)],
                memory: vec![Extent::new(64 * MIB, 128 * MIB)],
            },
        ],
    };
    let map = vec![
        (K::Usable, Extent::new(0, 0x9e000)),
        (K::Loader, Extent::new(0x9e000, 0x9f000)),
        (K::Reserved, Extent::new(0x9f000, MIB)),
        (K::Usable, Extent::new(MIB, BASE)),
        (K::Loader, Extent::new(BASE, 48 * MIB)),
        (K::Usable, Extent::new(48 * MIB, 1024 * MIB)),
    ];
    validate(&inventory, &plan, |valid| {
        let base = v2::prepare(
            &valid,
            PlanId(0x0a11),
            BootId(boot),
            [1; 32],
            [2; 32],
            placement(),
            0x9e000,
            0,
            0xfee0_0000,
            false,
            map,
        );
        let on = |apic| v3::Processor {
            apic,
            core: apic,
            socket: 0,
            state: v3::State::Enabled,
        };
        v3::encode(&v3::prepare(base, 0, vec![on(0), on(1), on(2)]))
    })
    .unwrap()
}

fn handed(bytes: &[u8]) -> Handed {
    Handed {
        block_address: placement().block.start,
        block_length: bytes.len() as u64,
        boot: BOOT,
    }
}

#[test]
fn a_good_block_verifies_and_is_reported() {
    let bytes = block(BOOT);
    let h = handed(&bytes);
    assert_eq!(locate(&h, &placement()), Ok(bytes.len()));
    let b = verify(&h, &placement(), &bytes).unwrap();
    assert_eq!(b.base.boot, BootId(BOOT));
    assert_eq!(b.processors.len(), 3);
    let lines = report(&b, &bytes);
    assert!(lines[0].starts_with(&format!("monitor block bytes={} digest=", bytes.len())));
    assert_eq!(lines[1], "monitor identity plan=0000000000000a11");
    assert_eq!(lines[2], "monitor identity boot-instance=000000005eed0001");
    assert_eq!(
        lines[3],
        format!("monitor identity manifest={}", "01".repeat(32))
    );
    assert_eq!(
        lines[4],
        format!("monitor identity image={}", "02".repeat(32))
    );
    assert_eq!(lines[5], "monitor processors listed=3 bsp-apic=0");
    assert_eq!(
        lines[6],
        "monitor owns cores=1 memory-bytes=16777216 partitions=1 startup-page=0x9e000 bsp=0"
    );
    assert_eq!(lines.last().unwrap(), "monitor verdict verified");
}

#[test]
fn the_layout_must_be_the_contracts() {
    assert!(layout(&linked()).is_ok());
    for change in [
        (|l: &mut Linked| l.stack_top += 16) as fn(&mut Linked),
        |l| l.block_start += 4096,
        |l| l.heap_end -= 4096,
        |l| l.image_used = l.image_start + v2::IMAGE_SIZE + 1,
        |l| l.image_used = l.image_start - 1,
        |l| l.entry = l.image_used,
        |l| {
            l.image_start += 1;
            l.entry += 1;
            l.image_used += 1;
        },
    ] {
        let mut l = linked();
        change(&mut l);
        assert_eq!(layout(&l), Err(Refusal::Layout), "{l:?}");
    }
    let mut l = linked();
    l.image_start = u64::MAX - MIB;
    assert_eq!(layout(&l), Err(Refusal::Layout));
}

#[test]
fn the_environment_must_be_the_monitors_own() {
    let p = placement();
    let own = Environment {
        stack_pointer: p.stack.end - 64,
        gdt_base: BASE + 0x10000,
        idt_base: BASE + 0x10100,
        page_tables: BASE + 0x11000,
    };
    assert_eq!(environment(&p, &own), Ok(()));
    // The very top of the stack, before anything is pushed, is its own.
    let top = Environment {
        stack_pointer: p.stack.end,
        ..own
    };
    assert_eq!(environment(&p, &top), Ok(()));
    for e in [
        Environment {
            stack_pointer: 0x7f00_0000,
            ..own
        },
        Environment {
            stack_pointer: p.stack.start,
            ..own
        },
        Environment {
            stack_pointer: p.stack.end + 8,
            ..own
        },
        Environment {
            gdt_base: 0x7f00_0000,
            ..own
        },
        Environment {
            idt_base: p.stack.start,
            ..own
        },
        Environment {
            page_tables: 0x7f00_0000,
            ..own
        },
        Environment {
            page_tables: 0x1000,
            ..own
        },
        Environment {
            page_tables: BASE + 0x11010,
            ..own
        },
    ] {
        assert_eq!(environment(&p, &e), Err(Refusal::Environment), "{e:?}");
    }
}

#[test]
fn the_block_must_be_where_the_contract_puts_it() {
    let p = placement();
    let at = |address, length| Handed {
        block_address: address,
        block_length: length,
        boot: BOOT,
    };
    assert_eq!(
        locate(&at(p.block.start + 4096, 100), &p),
        Err(Refusal::BlockOutside)
    );
    assert_eq!(
        locate(&at(p.block.start - 1, 100), &p),
        Err(Refusal::BlockOutside)
    );
    assert_eq!(locate(&at(p.block.start, 0), &p), Err(Refusal::BlockLength));
    assert_eq!(
        locate(&at(p.block.start, BLOCK_SIZE + 1), &p),
        Err(Refusal::BlockLength)
    );
    assert_eq!(
        locate(&at(p.block.start, BLOCK_SIZE), &p),
        Ok(BLOCK_SIZE as usize)
    );
}

#[test]
fn altered_stale_or_foreign_blocks_are_refused() {
    let p = placement();
    let bytes = block(BOOT);
    let h = handed(&bytes);
    let e = |r: Result<_, Refusal>| r.map(|_| ()).unwrap_err();
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    assert_eq!(
        e(verify(&h, &p, &flipped)),
        Refusal::Handover(v3::Error::Digest)
    );
    assert_eq!(
        e(verify(&h, &p, &bytes[..bytes.len() - 1])),
        Refusal::Handover(v3::Error::Digest)
    );
    // Another boot instance's block: stale.
    assert_eq!(
        e(verify(&h, &p, &block(BOOT + 1))),
        Refusal::Handover(v3::Error::Inner(v2::Error::Binding))
    );
    // Built for another placement.
    let other = layout(&Linked {
        image_start: BASE + 8 * MIB,
        image_used: BASE + 8 * MIB + 0x12000,
        entry: BASE + 8 * MIB,
        stack_bottom: BASE + 10 * MIB,
        stack_top: BASE + 10 * MIB + v2::STACK_SIZE,
        block_start: BASE + 11 * MIB,
        block_end: BASE + 11 * MIB + v2::BLOCK_SIZE,
        heap_start: BASE + 12 * MIB,
        heap_end: BASE + 16 * MIB,
    })
    .unwrap();
    assert_eq!(
        e(verify(&h, &other, &bytes)),
        Refusal::Handover(v3::Error::Inner(v2::Error::Placement))
    );
}

#[test]
fn codes_are_distinct_and_named() {
    use openpar_native_model::handover::HandoverError as H;
    use v2::Error as E;
    use v3::Error as X;
    let inner = |e| Refusal::Handover(X::Inner(e));
    let all = [
        Refusal::Layout,
        Refusal::Environment,
        Refusal::BlockOutside,
        Refusal::BlockLength,
        Refusal::Timer,
        Refusal::Memory,
        Refusal::Resources,
        Refusal::Handover(X::BadMagic),
        Refusal::Handover(X::Version),
        Refusal::Handover(X::Truncated),
        Refusal::Handover(X::Trailing),
        Refusal::Handover(X::Digest),
        Refusal::Handover(X::Value),
        inner(E::Identity),
        inner(E::Binding),
        inner(E::Structure(H::Holders)),
        inner(E::Bounds),
        inner(E::Overlap),
        inner(E::Map),
        inner(E::Placement),
        inner(E::MapInconsistent),
        inner(E::Startup),
        inner(E::Processor),
        Refusal::Handover(X::Count),
        Refusal::Handover(X::Duplicate),
        Refusal::Handover(X::Contradictory),
        Refusal::Handover(X::Missing),
        Refusal::Handover(X::Bootstrap),
    ];
    let mut codes: Vec<u64> = all.iter().map(|r| r.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
    // The codes the experiments expect; the monitor entry's are kept for the same
    // errors whether version 3 itself or its inner version 2 block finds them.
    assert_eq!(Refusal::Handover(X::Digest).code(), 0x105);
    assert_eq!(inner(E::Digest).code(), 0x105);
    assert_eq!(Refusal::Handover(X::Version).code(), 0x102);
    assert_eq!(inner(E::Binding).code(), 0x108);
    assert_eq!(Refusal::Handover(X::Duplicate).code(), 0x112);
    assert_eq!(Refusal::BlockOutside.code(), 3);
    assert_eq!(Refusal::Resources.code(), 7);
    assert_eq!(Refusal::Resources.text(), "resources");
    assert_eq!(Refusal::Handover(X::Digest).text(), "handover Digest");
    assert_eq!(inner(E::Binding).text(), "handover Binding");
    assert_eq!(Terminal::Verified as u64, 0x4e31_c100_0000_0001);
    assert_eq!(Terminal::Refused as u64, 0x4e31_c100_0000_0002);
    assert_eq!(Terminal::Initialized as u64, 0x4e31_c100_0000_0003);
    assert_eq!(Terminal::BringupFailed as u64, 0x4e31_c100_0000_0004);
    assert_eq!(Terminal::Parked as u64, 0x4e31_c100_0000_00a0);
    assert_eq!(Terminal::Exception as u64, 0x4e31_c100_0000_00fe);
}

#[test]
fn time_is_measured_in_calibrated_milliseconds() {
    assert_eq!(per_ms(10_000_000), Some(1_000_000));
    assert_eq!(per_ms(9), None);
    assert_eq!(ms(1_000, 3_001_000, 1_000_000), 3);
    assert_eq!(
        ms(5, 4, 1_000_000),
        0,
        "a counter that went back counts nothing"
    );
    assert_eq!(ms(0, 10, 0), 10, "no division by zero");
    const { assert!(PROMPT_MS < DEADLINE_MS && DEADLINE_MS < GRACE_MS) };
    assert_eq!(limits().deadline, DEADLINE_MS);
}

#[test]
fn bring_up_reports_every_processor_and_the_accounting() {
    use openpar_native_model::bringup::{self as bu, Confirmation, Failure, Verdict};
    let bytes = block(BOOT);
    let b = verify(&handed(&bytes), &placement(), &bytes).unwrap();
    let log = [Confirmation {
        target: 1,
        reported: 1,
        after: 10,
        own_stack: true,
        complete: true,
    }];
    let mut out = vec![bu::Outcome::NotStarted; 3];
    let (a, v) = bu::account(&b, &log, limits(), &mut out);
    let m = bu::memory(&b).unwrap();
    let lines = bringup_report(&b, &log, &m, &a, &out, &v);
    assert!(lines[0].starts_with("monitor memory total="));
    let want = [
        "monitor processor apic=0 requested=none reported=bootstrap state=bootstrap recovery=not-applicable",
        "monitor processor apic=0 core=0 socket=0 owner=monitor outcome=bootstrap held=no",
        "monitor processor apic=1 requested=init reported=confirmed state=initialized recovery=ineligible-6-unmet",
        "monitor processor apic=1 core=1 socket=0 owner=partition-0 outcome=confirmed held=no",
        "monitor processor apic=2 requested=none+hold reported=not-started state=unassigned recovery=not-applicable",
        "monitor processor apic=2 core=2 socket=0 owner=unassigned outcome=not-started held=init",
        "monitor processors expected=3 observed=2 monitor=1 partition=1 unassigned=1 unavailable=0 started=1 missing=0 duplicate=0 delayed=0 late=0 contradictory=0 incomplete=0 interference=0",
        "monitor verdict initialized",
    ];
    // The normalized accounting's digest comes just before the verdict.
    assert!(lines[lines.len() - 2].starts_with("monitor accounting-normal digest="));
    let mut kept = lines[1..].to_vec();
    kept.remove(kept.len() - 2);
    assert_eq!(&kept, &want);
    assert_eq!(failure_record(&Failure::Interference { apic: 2 }), (4, 2));
    assert_eq!(failure_record(&Failure::Incomplete { records: 9 }), (5, 9));

    let failed = bringup_report(
        &b,
        &[],
        &m,
        &a,
        &out,
        &Verdict::Failed(Failure::Missing { apic: 1 }),
    );
    assert_eq!(
        failed.last().unwrap(),
        "monitor verdict bringup-failed missing apic=1"
    );
    assert_eq!(
        failure_record(&Failure::Contradictory { reported: 67 }),
        (1, 67)
    );
    assert_eq!(failure_record(&Failure::Duplicate { apic: 3 }), (2, 3));
    assert_eq!(failure_record(&Failure::Missing { apic: 3 }), (3, 3));
}

#[test]
fn the_heap_hands_out_aligned_blocks_inside_it_only() {
    assert_eq!(bump(0, 100, 1, 1), None, "not set up");
    assert_eq!(bump(16, 100, 8, 8), Some((16, 24)));
    assert_eq!(bump(17, 100, 8, 8), Some((24, 32)));
    assert_eq!(bump(17, 100, 0, 16), Some((32, 32)));
    assert_eq!(bump(96, 100, 4, 4), Some((96, 100)));
    assert_eq!(bump(96, 100, 5, 4), None);
    assert_eq!(bump(97, 100, 1, 8), None);
    assert_eq!(bump(8, 100, 1, 3), None, "alignment not a power of two");
    assert_eq!(bump(u64::MAX - 2, u64::MAX, 1, 8), None, "overflow");
    assert_eq!(bump(8, u64::MAX, u64::MAX, 1), None, "overflow");
}

#[test]
fn the_tables_are_an_identity_map_and_halting_gates() {
    // Every 2 MiB page of the first 4 GiB maps to itself, present and
    // writable; nothing above is mapped by the four directories.
    for directory in 0..4u64 {
        for entry in [0u64, 1, 255, 511] {
            let e = large_page(directory, entry);
            assert_eq!(e & !0x1f_ffff, (directory << 30) | (entry << 21));
            assert_eq!(e & 0x1ff, 0x83);
        }
    }
    assert_eq!(large_page(3, 511) & !0x1f_ffff, (4 << 30) - (2 << 20));
    assert_eq!(table(0x2010_0000), 0x2010_0003);
    let [low, high] = gate(0x0000_1234_5678_9abc);
    assert_eq!(low & 0xffff, 0x9abc);
    assert_eq!((low >> 16) & 0xffff, u64::from(CODE));
    assert_eq!((low >> 40) & 0xff, 0x8e);
    assert_eq!(low >> 48, 0x5678);
    assert_eq!(high, 0x1234);
    assert_eq!(GDT[(CODE / 8) as usize] >> 40 & 0xff, 0x9a);
    assert_eq!(GDT[(DATA / 8) as usize] >> 40 & 0xff, 0x92);
}
