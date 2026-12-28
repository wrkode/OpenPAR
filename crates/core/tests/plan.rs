// SPDX-License-Identifier: Apache-2.0
//! Ownership checks on the shared synthetic machine.
#[path = "../examples/common/mod.rs"]
mod common;
use common::*;
use openpar_core::*;
use Holder::{Held, Monitor, Partition};

/// Highest aligned exclusive end that 64 bits can hold.
const TOP: u64 = !4095;

type Owned = (Holder, Vec<u32>, Vec<(u64, u64)>, Locality);

fn own(holder: Holder, cores: &[u32], memory: &[(u64, u64)]) -> Owned {
    (holder, cores.to_vec(), memory.to_vec(), Locality::Any)
}
fn good() -> Vec<Owned> {
    vec![
        own(Monitor, &[0], &[(0x20_0000, 0x400_0000)]),
        own(Partition(1), &[1], &[(0x400_0000, 0x4000_0000)]),
        own(Partition(2), &[2, 3], &[(0x4000_0000, 0x8000_0000)]),
    ]
}
fn check_on(mut machine: Parts, monitor: MonitorCpu, owned: &[Owned]) -> Vec<Finding> {
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    let mut buffers: Vec<(Vec<CoreId>, Vec<Extent>)> = owned
        .iter()
        .map(|(_, cores, memory, _)| {
            (
                cores.iter().copied().map(CoreId).collect(),
                memory.iter().map(|&(a, b)| Extent::new(a, b)).collect(),
            )
        })
        .collect();
    let mut claims: Vec<Claim> = owned
        .iter()
        .zip(&mut buffers)
        .map(|(o, (cores, memory))| {
            let wants = Wants {
                locality: o.3,
                ..Wants::default()
            };
            Claim::new(o.0, cores, memory, &mut [], wants)
        })
        .collect();
    let plan = Plan::new(monitor, &mut claims);
    let mut findings = vec![];
    let valid = plan.validate(
        &inventory,
        &mut vec![None; inventory.origins_needed()],
        &mut |f| findings.push(f),
    );
    assert_eq!(valid.is_some(), findings.is_empty());
    if let Some(v) = valid {
        let a = v.account();
        assert_eq!(
            a.cores_total,
            a.cores_monitor + a.cores_partitions + a.cores_held + a.cores_unassigned
        );
        assert_eq!(
            a.bytes_total,
            a.bytes_reserved
                + a.bytes_monitor
                + a.bytes_partitions
                + a.bytes_held
                + a.bytes_unassigned
        );
    }
    findings
}
fn check(owned: &[Owned]) -> Vec<Finding> {
    check_on(MACHINE, MonitorCpu::Dedicated, owned)
}

#[test]
fn accepts_the_shared_example() {
    assert_eq!(check(&good()), []);
    let mut machine = MACHINE;
    let inventory = machine.raw().normalize(&mut |f| panic!("{f}")).unwrap();
    let mut wants = EXAMPLE;
    let mut claims = wants.claims();
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    assert!(plan
        .validate(
            &inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| panic!("{f}")
        )
        .is_some());
}

#[test]
fn absent_monitor() {
    assert_eq!(check(&good()[1..]), [Finding::MonitorMissing]);
    assert_eq!(
        check(&[]),
        [Finding::MonitorMissing, Finding::PartitionMissing]
    );
}
#[test]
fn no_guests() {
    assert_eq!(check(&good()[..1]), [Finding::PartitionMissing]);
}
#[test]
fn monitor_without_its_own_core_must_be_declared() {
    let mut p = good();
    p[0].1.clear();
    assert_eq!(check(&p), [Finding::CoresNotClaimed { holder: Monitor }]);
    assert_eq!(check_on(MACHINE, MonitorCpu::Resident, &p), []);
    assert_eq!(
        check_on(MACHINE, MonitorCpu::Resident, &good()),
        [Finding::ResidentMonitorClaimsCores]
    );
    // It runs wherever the partitions run, so it cannot promise a node.
    p[0].3 = Locality::SingleNode;
    assert_eq!(
        check_on(MACHINE, MonitorCpu::Resident, &p),
        [Finding::ResidentMonitorLocality]
    );
    p[0].3 = Locality::Any;
    p[0].2.clear();
    assert_eq!(
        check_on(MACHINE, MonitorCpu::Resident, &p),
        [Finding::MemoryNotClaimed { holder: Monitor }]
    );
}
#[test]
fn partitions_need_cores_and_memory() {
    let holder = Partition(2);
    let mut p = good();
    p[2].1.clear();
    assert_eq!(check(&p), [Finding::CoresNotClaimed { holder }]);
    p = good();
    p[2].2.clear();
    assert_eq!(check(&p), [Finding::MemoryNotClaimed { holder }]);
}
#[test]
fn held_resources_are_explicit_and_exclusive() {
    let mut p = good();
    p[2].1 = vec![2];
    p.push(own(Held(0), &[3], &[]));
    assert_eq!(check(&p), []);
    p.push(own(Held(1), &[], &[]));
    assert_eq!(check(&p), [Finding::CoresNotClaimed { holder: Held(1) }]);
    p[4].1 = vec![2];
    assert_eq!(
        check(&p),
        [Finding::CoreConflict {
            core: CoreId(2),
            first: Partition(2),
            second: Held(1)
        }]
    );
}
#[test]
fn cores() {
    let holder = Partition(2);
    let mut p = good();
    p[2].1 = vec![2, 4];
    let core = CoreId(4);
    assert_eq!(check(&p), [Finding::CoreUnknown { holder, core }]);
    p[2].1 = vec![2, 2];
    let core = CoreId(2);
    assert_eq!(check(&p), [Finding::CoreRepeated { holder, core }]);
    p[2].1 = vec![0, 1, 2];
    let (first, second) = (Monitor, Partition(2));
    assert_eq!(
        check(&p),
        [
            Finding::CoreConflict {
                core: CoreId(0),
                first,
                second
            },
            Finding::CoreConflict {
                core: CoreId(1),
                first: Partition(1),
                second
            }
        ]
    );
}
#[test]
fn duplicate_holder() {
    let mut p = good();
    p[2].0 = Partition(1);
    assert_eq!(
        check(&p),
        [Finding::HolderDuplicate {
            holder: Partition(1)
        }]
    );
}
#[test]
fn memory() {
    let holder = Partition(2);
    let end = 0x8000_0000;
    let bad = |memory: &[(u64, u64)]| {
        let mut p = good();
        p[2].2 = memory.to_vec();
        check(&p)
    };
    for (a, b) in [
        (0x4000_0001, end),
        (0x4000_0000, 0x4000_0000),
        (0x5000, 0x4000),
    ] {
        let extent = Extent::new(a, b);
        assert_eq!(
            bad(&[(a, b)]),
            [Finding::ClaimExtentInvalid { holder, extent }]
        );
    }
    let extent = Extent::new(0x4000_0000, end + 4096);
    assert_eq!(
        bad(&[(0x4000_0000, end + 4096)]),
        [Finding::MemoryOutside { holder, extent }]
    );
    assert_eq!(
        bad(&[(0x4000_0000, 0x5000_0000), (0x4fff_f000, end)]),
        [Finding::MemoryRepeated {
            holder,
            extent: Extent::new(0x4fff_f000, 0x5000_0000)
        }]
    );
    assert_eq!(
        bad(&[(0x3fff_f000, end)]),
        [Finding::MemoryConflict {
            extent: Extent::new(0x3fff_f000, 0x4000_0000),
            first: Partition(1),
            second: holder
        }]
    );
    assert_eq!(
        bad(&[(0x1f_f000, 0x20_0000)]),
        [Finding::MemoryReserved {
            holder,
            extent: Extent::new(0x1f_f000, 0x20_0000),
            kind: ReservedKind::Firmware
        }]
    );
    // Two misaligned halves do not become one good extent.
    let halves = bad(&[(0x4000_0000, 0x4000_1001), (0x4000_1001, 0x4000_2000)]);
    assert_eq!(halves.len(), 2);
    // Several pieces are fine, touching or not.
    assert_eq!(
        bad(&[(0x6000_0000, 0x7000_0000), (0x4000_0000, 0x5000_0000)]),
        []
    );
}
#[test]
fn upper_address_boundary() {
    let machine = |end| {
        let mut m = MACHINE;
        m.memory[0].extent.end = end;
        m
    };
    let mut p = good();
    p[2].2 = vec![(TOP - 4096, TOP)];
    assert_eq!(check_on(machine(TOP), MonitorCpu::Dedicated, &p), []);
    assert_eq!(
        check_on(machine(TOP - 4096), MonitorCpu::Dedicated, &p),
        [Finding::MemoryOutside {
            holder: Partition(2),
            extent: Extent::new(TOP - 4096, TOP)
        }]
    );
    for (a, b) in [(TOP, TOP), (TOP, u64::MAX), (TOP, 0)] {
        p[2].2 = vec![(a, b)];
        let extent = Extent::new(a, b);
        assert_eq!(
            check_on(machine(TOP), MonitorCpu::Dedicated, &p),
            [Finding::ClaimExtentInvalid {
                holder: Partition(2),
                extent
            }]
        );
    }
}
#[test]
fn reports_everything_in_one_pass() {
    let mut p = good();
    p[1].1 = vec![0, 9];
    p[2].2 = vec![(0x1f_f000, 0x8000_0000)];
    let codes: Vec<_> = check(&p).iter().map(Finding::code).collect();
    assert_eq!(
        codes,
        [
            "E_CORE_UNKNOWN",
            "E_CORE_CONFLICT",
            "E_MEMORY_RESERVED",
            "E_MEMORY_CONFLICT",
            "E_MEMORY_CONFLICT"
        ]
    );
}
#[test]
fn codes_are_unique_and_text_is_stable() {
    let mut codes: Vec<_> = Finding::CODES
        .iter()
        .chain(capability::Refusal::CODES)
        .collect();
    let all = codes.len();
    codes.sort();
    codes.dedup();
    // Both kinds of check can stop early, and say so with the same two codes.
    assert_eq!(codes.len(), all - 2);
    assert!(codes.iter().all(|c| c.starts_with("E_")));
    let f = Finding::MemoryConflict {
        extent: Extent::new(4096, 8192),
        first: Monitor,
        second: Held(3),
    };
    assert_eq!(
        f.to_string(),
        "E_MEMORY_CONFLICT extent=[0x1000,0x2000) first=monitor second=held:3"
    );
}
