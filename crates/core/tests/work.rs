// SPDX-License-Identifier: Apache-2.0
//! The work a check is charged has to count what it looks at.
//!
//! `docs/specifications/resource-model.md`: steps count "one for each item that is looked at
//! or compared". The origin of every device is found once per
//! validation, in scratch the caller lends, and the neighbor search looks each
//! origin up. These tests count what is looked at independently of the meter,
//! require the meter to have been charged at least that much, and require the
//! charge to grow linearly with the depth of a chain of bridges. No clock is
//! involved.
use openpar_core::*;

fn at(bus: u8, device: u8, function: u8) -> PciAddress {
    PciAddress::new(0, bus, device, function)
}

/// A chain of `depth` bridges below the root, and `endpoints` endpoints on the
/// bus below the last one, each with a DMA, interrupt and reset domain of its
/// own. Returns the devices, the domains and the endpoints.
fn chain(depth: u8, endpoints: u8) -> (Vec<Device>, Vec<Membership>, Vec<PciAddress>) {
    let mut devices = vec![];
    let mut parent = Parent::Root;
    for bus in 0..depth {
        let address = at(bus, 0, 0);
        devices.push(Device {
            address,
            class: 0x06_0400,
            role: Role::Bridge {
                secondary: bus + 1,
                subordinate: depth,
            },
            parent,
            firmware_dma: Known::No,
            remapped: Known::Yes,
            ..Device::default()
        });
        parent = Parent::Bridge(address);
    }
    let mut domains = vec![];
    let mut ends = vec![];
    for n in 0..endpoints {
        let address = at(depth, n / 8 + 1, n % 8);
        devices.push(Device {
            address,
            class: 0x02_0000,
            role: Role::Endpoint,
            parent,
            firmware_dma: Known::No,
            remapped: Known::Yes,
            ..Device::default()
        });
        for kind in DomainKind::ISOLATION {
            domains.push(Membership {
                kind,
                resource: Resource::Device(address),
                domain: Domain::Label(u64::from(n) + 1),
                basis: Basis::Reported,
            });
        }
        ends.push(address);
    }
    (devices, domains, ends)
}

/// Validates a plan in which partition 1 claims every endpoint of the chain.
/// Returns whether it passed and the work it used.
fn validate(depth: u8, endpoints: u8, work: u64) -> (bool, u64) {
    let mut scratch = vec![None; usize::from(depth) + usize::from(endpoints)];
    let (valid, used, found) = run(depth, endpoints, work, &mut scratch);
    // Nothing is wrong with the plan; only work can run out.
    assert!(
        found.iter().all(|&f| f == "E_BUDGET_EXHAUSTED"),
        "{found:?}"
    );
    assert_eq!(valid, found.is_empty());
    (valid, used)
}

/// As [`validate`], with the scratch given, and every reason returned.
fn run(
    depth: u8,
    endpoints: u8,
    work: u64,
    scratch: &mut [Option<PciAddress>],
) -> (bool, u64, Vec<&'static str>) {
    let (mut devices, mut domains, mut ends) = chain(depth, endpoints);
    let mut cpus: Vec<_> = (0..2)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            node: NodeId(0),
            ..Cpu::default()
        })
        .collect();
    let mut memory = [Memory {
        extent: Extent::new(0, 1 << 30),
        node: NodeId(0),
    }];
    let mut by_domain = vec![Membership::default(); domains.len()];
    let mut nodes = [NodeId(0)];
    let mut core_table = [Core::default(); 2];
    let raw = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        pci: Completeness::Complete,
        devices: &mut devices,
        memberships: &mut domains,
        by_domain: &mut by_domain,
        ..RawInventory::default()
    };
    let inventory = raw.normalize(&mut |f| panic!("{f}")).unwrap();
    let (mut c0, mut c1) = ([CoreId(0)], [CoreId(1)]);
    let mut m0 = [Extent::new(0, 1 << 20)];
    let mut m1 = [Extent::new(1 << 20, 2 << 20)];
    let mut claims = [
        Claim::new(Holder::Monitor, &mut c0, &mut m0, &mut [], Wants::default()),
        Claim::new(
            Holder::Partition(1),
            &mut c1,
            &mut m1,
            &mut ends,
            Wants::default(),
        ),
    ];
    let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
    let mut budget = Budget {
        work,
        reasons: 1_000,
    };
    assert_eq!(inventory.origins_needed(), inventory.devices().len());
    let mut found = vec![];
    let valid = plan.validate_within(&inventory, &mut budget, scratch, &mut |f| {
        found.push(f.code())
    });
    (valid.is_some(), work - budget.work, found)
}

/// What device validation looks at, counted without the meter:
/// the origin of each of the `n` devices once, then, for each
/// claimed endpoint, every device once for its relatives (physical and virtual
/// functions) and once for each kind whose neighbors are looked for (DMA and
/// reset; interrupts are not).
fn looked(depth: u8, endpoints: u8) -> u64 {
    let n = u64::from(depth) + u64::from(endpoints);
    let e = u64::from(endpoints);
    n + e * 3 * n
}

#[test]
fn the_neighbor_search_is_charged_what_it_looks_at() {
    for (depth, endpoints) in [(0, 2), (1, 2), (4, 8), (32, 16), (64, 24), (254, 64)] {
        let (passed, used) = validate(depth, endpoints, Budget::DEFAULT.work);
        assert!(passed, "{depth} {endpoints}");
        let looked = looked(depth, endpoints);
        assert!(
            used >= looked,
            "depth {depth}, {endpoints} endpoints: {used} steps charged, {looked} looked at"
        );
    }
}

/// The charge grows with the depth of the chain by the same amount for every
/// further bridge: nothing walks a path any more. Were paths walked, every
/// endpoint's path was walked for every claimed endpoint, which grew with
/// depth times endpoints squared.
#[test]
fn the_charge_is_linear_in_the_depth() {
    let e = 24;
    let used = |depth| validate(depth, e, Budget::DEFAULT.work).1;
    let (a, b, c, d) = (used(16), used(32), used(64), used(128));
    assert_eq!(b - a, (c - b) / 2);
    assert_eq!(c - b, (d - c) / 2);
    assert_eq!(
        b - a,
        16 * (1 + 3 * u64::from(e)),
        "one origin and 3e looks per bridge"
    );
}

/// A budget below what the search looks at stops the check, and the exact
/// amount the check used is enough to pass.
#[test]
fn a_deep_chain_cannot_pass_on_less_than_it_looks_at() {
    let (depth, endpoints) = (64, 24);
    let looked = looked(depth, endpoints);
    let (passed, _) = validate(depth, endpoints, looked - 1);
    assert!(!passed);
    let (_, needed) = validate(depth, endpoints, Budget::DEFAULT.work);
    assert!(validate(depth, endpoints, needed).0, "exactly enough");
    assert!(!validate(depth, endpoints, needed - 1).0);
}

/// The caller lends the scratch: one entry per device. Less is
/// refused at once, before any work, with the reason; more is fine; what the
/// scratch held before makes no difference, because every entry is written
/// before it is read.
#[test]
fn the_scratch_is_the_callers_and_its_size_is_checked_first() {
    let (depth, endpoints) = (8, 4);
    let n = 12;
    let work = Budget::DEFAULT.work;
    let (valid, used, found) = run(depth, endpoints, work, &mut vec![None; n - 1]);
    assert!(!valid);
    assert_eq!(used, 0, "nothing checked");
    assert_eq!(found, ["E_BUFFER_TOO_SMALL"]);
    let (valid, used, found) = run(depth, endpoints, work, &mut []);
    assert_eq!((valid, used, found), (false, 0, vec!["E_BUFFER_TOO_SMALL"]));

    let clean = run(depth, endpoints, work, &mut vec![None; n]);
    assert!(clean.0);
    let longer = run(depth, endpoints, work, &mut vec![None; n + 100]);
    assert_eq!(clean, longer);
    let junk = Some(PciAddress::new(7, 7, 7, 7));
    let mut dirty = vec![junk; n];
    assert_eq!(clean, run(depth, endpoints, work, &mut dirty));
    // Reused for a second validation: the same again.
    assert_eq!(clean, run(depth, endpoints, work, &mut dirty));
}
