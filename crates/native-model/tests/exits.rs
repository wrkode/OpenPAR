// SPDX-License-Identifier: Apache-2.0
//! Invariants E1 to E5: exit decoding and handling.
mod common;
use common::*;
use openpar_core::Holder;
use openpar_native_model::exit::*;
use openpar_native_model::invariant::{exit_stays_local, msr_table_is_local};
use openpar_native_model::mapping::{map, Access, Mapping, Table};

fn with_table(then: impl FnOnce(&Table)) {
    let (m, a) = plain(1);
    with_plan(&m, a, |plan| {
        let mut buffer = [Mapping::default(); 2];
        let table = map(&plan, Holder::Partition(1), &mut buffer).unwrap();
        then(&table);
    });
}

fn raw(reason: u32) -> RawExit {
    RawExit {
        reason,
        ..RawExit::default()
    }
}

/// Every reason value with these details: all 2^16 basic reasons, with and
/// without the entry-failure bit, and with each bit of 16 to 30 set.
fn every_reason(detail: RawExit, check: &mut dyn FnMut(RawExit)) {
    for basic in 0..=0xffffu32 {
        for high in [0, reason::ENTRY_FAILED] {
            check(RawExit {
                reason: basic | high,
                ..detail
            });
        }
    }
    for bit in 16..31 {
        for basic in [0, reason::CPUID, reason::EPT_VIOLATION, 0xffff] {
            check(RawExit {
                reason: basic | 1 << bit,
                ..detail
            });
        }
    }
}

#[test]
fn every_exit_has_one_outcome_and_guest_exits_stay_local() {
    // E1, E2 and E3 over the whole reason space, for addresses inside and
    // outside the partition's memory, writes, fetches, ports and registers.
    with_table(|table| {
        let inside = table.maps()[0].guest + 4096;
        let outside = table.maps()[0].guest_end();
        let mut seen = 0u64;
        for address in [inside, outside, u64::MAX] {
            for (write, fetch) in [(false, false), (true, false), (false, true)] {
                for detail in [0, 2, 6, MACHINE_CHECK_VECTOR, u64::MAX] {
                    let base = RawExit {
                        detail,
                        address,
                        write,
                        fetch,
                        port: port::RESET,
                        msr: 0x610,
                        ..RawExit::default()
                    };
                    every_reason(base, &mut |r| {
                        let exit = decode(r);
                        let outcome = handle(exit, table);
                        assert!(
                            exit_stays_local(exit, outcome),
                            "{r:?} {exit:?} {outcome:?}"
                        );
                        if let Exit::Unknown { .. } = exit {
                            assert!(matches!(outcome, Outcome::Fail(Cause::Unhandled { .. })));
                        }
                        seen += 1;
                    });
                }
            }
        }
        assert_eq!(seen, 45 * (2 * 65_536 + 15 * 4));
    });
}

#[test]
fn unknown_reasons_fail_the_partition() {
    with_table(|table| {
        for r in [5, 9, 64, 65, 0xffff, 1 << 20, 0x7fff_ffff] {
            let exit = decode(raw(r));
            assert_eq!(exit, Exit::Unknown { reason: r });
            assert_eq!(
                handle(exit, table),
                Outcome::Fail(Cause::Unhandled { reason: r })
            );
        }
        // A failed entry is not the exit of the same number.
        let failed = decode(raw(reason::INVALID_GUEST_STATE | reason::ENTRY_FAILED));
        assert_eq!(
            failed,
            Exit::EntryFailed {
                reason: reason::INVALID_GUEST_STATE
            }
        );
        assert_eq!(
            decode(raw(reason::CPUID | reason::ENTRY_FAILED)),
            Exit::EntryFailed {
                reason: reason::CPUID
            }
        );
        assert_eq!(decode(raw(reason::CPUID)), Exit::Cpuid);
    });
}

#[test]
fn memory_exits_fail_only_the_partition() {
    with_table(|table| {
        let end = table.maps()[0].guest_end();
        let violation = |address, write, fetch| {
            handle(
                decode(RawExit {
                    reason: reason::EPT_VIOLATION,
                    address,
                    write,
                    fetch,
                    ..RawExit::default()
                }),
                table,
            )
        };
        assert_eq!(
            violation(end, true, false),
            Outcome::Fail(Cause::OutsideMemory { address: end })
        );
        assert_eq!(
            violation(u64::MAX, false, true),
            Outcome::Fail(Cause::OutsideMemory { address: u64::MAX })
        );
        // An access the table allows cannot exit: if it does, the table is
        // wrong, which the monitor reports and contains in the partition.
        assert_eq!(
            violation(0, true, false),
            Outcome::Fail(Cause::TablesStale { address: 0 })
        );
        let misconfigured = decode(RawExit {
            reason: reason::EPT_MISCONFIGURATION,
            ..RawExit::default()
        });
        assert!(matches!(
            handle(misconfigured, table),
            Outcome::Platform(Cause::TablesInconsistent { .. })
        ));
    });
}

#[test]
fn machine_checks_are_attributed_by_address() {
    with_table(|table| {
        let check = |address, entry| {
            let reason = if entry {
                reason::MACHINE_CHECK_AT_ENTRY | reason::ENTRY_FAILED
            } else {
                reason::EXCEPTION
            };
            handle(
                decode(RawExit {
                    reason,
                    detail: MACHINE_CHECK_VECTOR,
                    address,
                    ..RawExit::default()
                }),
                table,
            )
        };
        for entry in [false, true] {
            assert_eq!(
                check(4096, entry),
                Outcome::Fail(Cause::MachineCheck { address: 4096 })
            );
            let beyond = table.maps()[0].guest_end();
            assert_eq!(
                check(beyond, entry),
                Outcome::Platform(Cause::MachineCheckUnattributed { address: beyond })
            );
        }
    });
}

#[test]
fn the_guest_can_ask_for_its_own_reboot_and_shutdown_only() {
    with_table(|table| {
        let io = |port, write, detail| {
            handle(
                decode(RawExit {
                    reason: reason::IO,
                    port,
                    write,
                    detail,
                    ..RawExit::default()
                }),
                table,
            )
        };
        assert_eq!(
            io(port::RESET, true, 6),
            Outcome::Request(GuestRequest::Reboot)
        );
        assert_eq!(
            io(port::RESET, true, 0xe),
            Outcome::Request(GuestRequest::Reboot)
        );
        assert_eq!(
            io(port::RESET, true, 2),
            Outcome::Emulate(Device::Unclaimed)
        );
        assert_eq!(
            io(port::RESET, false, 6),
            Outcome::Emulate(Device::Unclaimed)
        );
        assert_eq!(
            io(port::SHUTDOWN, true, SHUTDOWN_VALUE),
            Outcome::Request(GuestRequest::Shutdown)
        );
        assert_eq!(
            io(port::SERIAL + 5, false, 0),
            Outcome::Emulate(Device::Serial)
        );
        assert_eq!(
            io(port::SERIAL + 8, true, 0),
            Outcome::Emulate(Device::Unclaimed)
        );
        let call = |number| {
            handle(
                decode(RawExit {
                    reason: reason::VMCALL,
                    detail: number,
                    ..RawExit::default()
                }),
                table,
            )
        };
        assert_eq!(
            call(hypercall::REBOOT),
            Outcome::Request(GuestRequest::Reboot)
        );
        assert_eq!(
            call(hypercall::SHUTDOWN),
            Outcome::Request(GuestRequest::Shutdown)
        );
        assert_eq!(call(hypercall::CONSOLE), Outcome::Emulate(Device::Serial));
        assert_eq!(call(3), Outcome::Inject(GuestFault::InvalidOpcode));
        // No request outcome names a partition: there is nothing to name.
    });
}

#[test]
fn registers_that_reach_other_cores_never_pass_through() {
    // E4.
    assert!(msr_table_is_local());
    with_table(|table| {
        let msr = |index, write| {
            handle(
                decode(RawExit {
                    reason: if write { reason::WRMSR } else { reason::RDMSR },
                    msr: index,
                    ..RawExit::default()
                }),
                table,
            )
        };
        let gp = Outcome::Inject(GuestFault::GeneralProtection);
        for (index, scope, _) in MSRS {
            if scope == MsrScope::Package {
                assert_eq!(msr(index, true), gp, "{index:#x}");
            }
        }
        assert_eq!(msr(0x610, false), gp);
        assert_eq!(msr(0x199, false), Outcome::Emulate(Device::Msr));
        assert_eq!(msr(0xdead, true), gp, "unknown registers are refused");
        assert_eq!(msr(0xdead, false), gp);
        assert_eq!(msr(0x277, true), Outcome::Emulate(Device::Msr));
    });
}

#[test]
fn the_outcome_depends_on_the_exiting_partitions_table_only() {
    // E5: handle takes one table. Two partitions whose tables translate an
    // address alike get the same outcome, whatever the other holds.
    let (m, a) = plain(2);
    with_plan(&m, a, |plan| {
        let (mut x, mut y) = ([Mapping::default(); 1], [Mapping::default(); 1]);
        let one = map(&plan, Holder::Partition(1), &mut x).unwrap();
        let two = map(&plan, Holder::Partition(2), &mut y).unwrap();
        let mut rng = Rng(0x4e30_0003);
        for _ in 0..20_000 {
            let r = RawExit {
                reason: rng.below(70) as u32,
                detail: rng.below(20),
                address: rng.below(512 * MIB),
                port: [port::RESET, port::SERIAL, port::SHUTDOWN, 0x80][rng.below(4) as usize],
                msr: MSRS[rng.below(10) as usize].0,
                write: rng.chance(50),
                fetch: rng.chance(10),
            };
            let exit = decode(r);
            let same = |t: &Table| t.translate(r.address, Access::NONE);
            if same(&one) == same(&two) {
                assert_eq!(handle(exit, &one), handle(exit, &two), "{r:?}");
            }
        }
    });
}

#[test]
fn outcomes_are_classified_by_how_far_they_reach() {
    use openpar_native_model::authorization::Part;
    use openpar_native_model::scope::{Containment, Parts};
    let p = Part(2);
    let class = |o| containment(o, p);
    assert_eq!(class(Outcome::Resume), None);
    assert_eq!(
        class(Outcome::Fail(Cause::TripleFault)),
        Some(Containment::Partitions(Parts::one(p)))
    );
    assert_eq!(
        class(Outcome::Platform(Cause::TablesInconsistent { address: 0 })),
        Some(Containment::MonitorIntegrity)
    );
    assert_eq!(
        class(Outcome::Platform(Cause::MonitorIntegrity { reason: 34 })),
        Some(Containment::MonitorIntegrity)
    );
    assert_eq!(
        class(Outcome::Platform(Cause::MachineCheckUnattributed {
            address: 0
        })),
        Some(Containment::Platform)
    );
    assert_eq!(
        class(Outcome::Platform(Cause::EntryUnknown { reason: 40 })),
        Some(Containment::Unknown)
    );
    with_table(|table| {
        let entry = |r| handle(decode(raw(r | reason::ENTRY_FAILED)), table);
        assert_eq!(
            entry(reason::INVALID_GUEST_STATE),
            Outcome::Fail(Cause::EntryFailed { reason: 33 })
        );
        assert_eq!(
            entry(reason::MSR_LOADING),
            Outcome::Platform(Cause::MonitorIntegrity { reason: 34 })
        );
        assert_eq!(
            entry(40),
            Outcome::Platform(Cause::EntryUnknown { reason: 40 })
        );
    });
}
