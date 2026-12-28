// SPDX-License-Identifier: Apache-2.0
//! Devices, their place in the topology and their dependency domains.
use openpar_core::*;
use std::collections::{BTreeMap, BTreeSet};
use DomainKind::*;

fn at(bus: u8, device: u8, function: u8) -> PciAddress {
    PciAddress::new(0, bus, device, function)
}
fn end(address: PciAddress, parent: Parent) -> Device {
    Device {
        address,
        class: 0x02_0000,
        role: Role::Endpoint,
        parent,
        firmware_dma: Known::No,
        remapped: Known::Yes,
        ..Device::default()
    }
}
fn bridge(address: PciAddress, secondary: u8, subordinate: u8, parent: Parent) -> Device {
    Device {
        role: Role::Bridge {
            secondary,
            subordinate,
        },
        class: 0x06_0400,
        ..end(address, parent)
    }
}
fn dev(kind: DomainKind, address: PciAddress, domain: Domain) -> Membership {
    Membership {
        kind,
        resource: Resource::Device(address),
        domain,
        basis: Basis::Reported,
    }
}

#[derive(Clone)]
struct Given {
    devices: Vec<Device>,
    domains: Vec<Membership>,
    pci: Completeness,
}
/// Two cards on root ports of their own, with separate domains of each kind.
fn base() -> Given {
    let cards = [at(1, 0, 0), at(2, 0, 0)];
    let ports = [at(0, 1, 0), at(0, 2, 0)];
    let mut domains = vec![];
    for kind in DomainKind::ISOLATION {
        for (n, &c) in cards.iter().enumerate() {
            domains.push(dev(kind, c, Domain::Label(n as u64 + 40)));
        }
    }
    Given {
        devices: vec![
            end(cards[1], Parent::Bridge(ports[1])),
            bridge(ports[0], 1, 1, Parent::Root),
            end(cards[0], Parent::Bridge(ports[0])),
            bridge(ports[1], 2, 2, Parent::Root),
        ],
        domains,
        pci: Completeness::Complete,
    }
}

fn on<R>(g: &Given, then: impl FnOnce(&Inventory) -> R) -> Result<R, Vec<Finding>> {
    let mut g = g.clone();
    let mut cpus: Vec<_> = (0..4)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            node: NodeId(n / 2),
            ..Cpu::default()
        })
        .collect();
    let mut memory = [0, 1].map(|n| Memory {
        extent: Extent::new(u64::from(n) << 20, u64::from(n + 1) << 20),
        node: NodeId(n),
    });
    let mut by_domain = vec![Membership::default(); g.domains.len()];
    let mut findings = vec![];
    let mut nodes = [NodeId(0), NodeId(1)];
    let mut core_table = [Core::default(); 4];
    let raw = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        pci: g.pci,
        devices: &mut g.devices,
        memberships: &mut g.domains,
        by_domain: &mut by_domain,
        ..RawInventory::default()
    };
    let inventory = raw.normalize(&mut |f| findings.push(f));
    inventory.map(|i| then(&i)).ok_or(findings)
}
fn refused(change: impl FnOnce(&mut Given)) -> Vec<&'static str> {
    let mut g = base();
    change(&mut g);
    let found = on(&g, |_| ()).unwrap_err();
    found.iter().map(Finding::code).collect()
}

/// Claims of the monitor and of partitions 1 and up. Core and memory follow
/// from the position.
fn check(g: &Given, owners: &[(Holder, Vec<PciAddress>, Wants)]) -> Vec<Finding> {
    on(g, |inventory| {
        let mut parts: Vec<_> = owners
            .iter()
            .enumerate()
            .map(|(n, (_, devices, _))| {
                let start = (n as u64) << 19;
                (
                    [CoreId(n as u32)],
                    [Extent::new(start, start + 4096)],
                    devices.clone(),
                )
            })
            .collect();
        let mut claims: Vec<_> = owners
            .iter()
            .zip(&mut parts)
            .map(|((holder, _, wants), (cores, memory, devices))| {
                Claim::new(*holder, cores, memory, devices, *wants)
            })
            .collect();
        let plan = Plan::new(MonitorCpu::Dedicated, &mut claims);
        let mut findings = vec![];
        let valid = plan.validate(
            inventory,
            &mut vec![None; inventory.origins_needed()],
            &mut |f| findings.push(f),
        );
        if let Some(v) = valid {
            let a = v.account();
            let parts = a.devices_monitor + a.devices_partitions + a.devices_held;
            assert_eq!(a.devices_total, parts + a.devices_unassigned);
        }
        findings
    })
    .unwrap()
}
fn plain(holder: Holder, devices: &[PciAddress]) -> (Holder, Vec<PciAddress>, Wants) {
    (holder, devices.to_vec(), Wants::default())
}
use Holder::{Held, Monitor, Partition};

#[test]
fn separate_cards_have_separate_owners() {
    let found = check(
        &base(),
        &[
            plain(Monitor, &[]),
            plain(Partition(1), &[at(1, 0, 0)]),
            plain(Partition(2), &[at(2, 0, 0)]),
        ],
    );
    assert_eq!(found, []);
}
/// Systems often report the port above a card as part of its group. The port
/// belongs to the platform and is nobody's missing property.
#[test]
fn a_bridge_in_the_group_is_no_conflict() {
    let mut g = base();
    g.domains.push(dev(Dma, at(0, 1, 0), Domain::Label(40)));
    let owners = [plain(Monitor, &[]), plain(Partition(1), &[at(1, 0, 0)])];
    assert_eq!(check(&g, &owners), []);
}
#[test]
fn device_claims() {
    let claim = |devices: &[PciAddress]| {
        let found = check(
            &base(),
            &[plain(Monitor, &[]), plain(Partition(1), devices)],
        );
        found.iter().map(Finding::code).collect::<Vec<_>>()
    };
    assert_eq!(claim(&[at(9, 0, 0)]), ["E_DEVICE_UNKNOWN"]);
    assert_eq!(claim(&[at(0, 1, 0)]), ["E_DEVICE_NOT_ASSIGNABLE"]);
    assert_eq!(claim(&[at(1, 0, 0), at(1, 0, 0)]), ["E_DEVICE_REPEATED"]);
    let both = check(
        &base(),
        &[
            plain(Monitor, &[at(1, 0, 0)]),
            plain(Partition(1), &[at(1, 0, 0)]),
        ],
    );
    assert_eq!(both[0].code(), "E_DEVICE_CONFLICT");
}
/// A list with gaps could hide the device that a claimed one is reset with.
#[test]
fn an_incomplete_list_assigns_nothing_to_partitions() {
    let g = Given {
        pci: Completeness::Unknown,
        ..base()
    };
    let card = [at(1, 0, 0)];
    let found = check(&g, &[plain(Monitor, &[]), plain(Partition(1), &card)]);
    assert_eq!(
        found,
        [Finding::DeviceListUnknown {
            holder: Partition(1)
        }]
    );
    let held = [
        plain(Monitor, &card),
        plain(Partition(1), &[]),
        plain(Held(1), &[at(2, 0, 0)]),
    ];
    assert_eq!(check(&g, &held), []);
}
#[test]
fn each_boundary_is_needed_and_judged_alone() {
    let card = at(1, 0, 0);
    let owners = [plain(Monitor, &[]), plain(Partition(1), &[card])];
    for kind in DomainKind::ISOLATION {
        let resource = Resource::Device(card);
        let holder = Partition(1);
        // Not stated, or stated as unknown.
        let mut g = base();
        g.domains
            .retain(|m| (m.kind, m.resource) != (kind, resource));
        let unknown = [Finding::DomainUnknown {
            holder,
            resource,
            kind,
        }];
        assert_eq!(check(&g, &owners), unknown);
        g.domains.push(dev(kind, card, Domain::Unknown));
        assert_eq!(check(&g, &owners), unknown);
        // Known to have none.
        g.domains.push(dev(kind, card, Domain::Unisolated));
        assert_eq!(
            check(&g, &owners),
            [Finding::DomainUnisolated {
                holder,
                resource,
                kind
            }]
        );
        // Shared with a device that nobody owns, then with another owner.
        g.domains.pop();
        g.domains.push(dev(kind, card, Domain::Label(41)));
        let split = |owner| {
            [Finding::DomainSplit {
                holder,
                resource,
                kind,
                other: Resource::Device(at(2, 0, 0)),
                owner,
            }]
        };
        assert_eq!(check(&g, &owners), split(Owner::Nobody));
        let category = split(Owner::Nobody)[0].category();
        assert_eq!(category, Some(Category::UnsatisfiableConstraints));
        for other in [Monitor, Held(0)] {
            let mut owners = owners.to_vec();
            if other == Monitor {
                owners[0].1 = vec![at(2, 0, 0)];
            } else {
                owners.push(plain(other, &[at(2, 0, 0)]));
            }
            assert_eq!(check(&g, &owners), split(Owner::Holder(other)));
        }
        // One owner for both is fine.
        let whole = [
            plain(Monitor, &[]),
            plain(Partition(1), &[card, at(2, 0, 0)]),
        ];
        assert_eq!(check(&g, &whole), []);
    }
}
/// The case that the model exists for: the DMA hardware can tell two functions
/// apart, and still neither can be restarted without the other.
#[test]
fn dma_isolation_does_not_imply_reset_independence() {
    let mut g = base();
    for m in g.domains.iter_mut().filter(|m| m.kind == Reset) {
        m.domain = Domain::Label(7);
    }
    let owners = [
        plain(Monitor, &[]),
        plain(Partition(1), &[at(1, 0, 0)]),
        plain(Partition(2), &[at(2, 0, 0)]),
    ];
    assert_eq!(
        check(&g, &owners),
        [Finding::DomainSplit {
            holder: Partition(2),
            resource: Resource::Device(at(2, 0, 0)),
            kind: Reset,
            other: Resource::Device(at(1, 0, 0)),
            owner: Owner::Holder(Partition(1)),
        }]
    );
    on(&g, |i| {
        let of = |kind| {
            let m = i.membership(kind, Resource::Device(at(2, 0, 0)));
            m.unwrap().domain
        };
        assert_ne!(of(Dma), of(Reset));
    })
    .unwrap();
}
#[test]
fn firmware_traffic_blocks_partitions_only() {
    for (state, code) in [
        (Known::Yes, "E_DEVICE_FIRMWARE_DMA"),
        (Known::Unknown, "E_DEVICE_FIRMWARE_DMA_UNKNOWN"),
    ] {
        let mut g = base();
        for d in &mut g.devices {
            d.firmware_dma = state;
        }
        let card = at(1, 0, 0);
        let found = check(&g, &[plain(Monitor, &[]), plain(Partition(1), &[card])]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].code(), code);
        let held = [
            plain(Monitor, &[at(2, 0, 0)]),
            plain(Partition(1), &[]),
            plain(Held(1), &[card]),
        ];
        assert_eq!(check(&g, &held), []);
    }
}
#[test]
fn contradictory_topology() {
    let lone = |d| refused(|g| g.devices.push(d));
    assert_eq!(
        lone(end(at(1, 0, 0), Parent::Unknown)),
        ["E_DEVICE_DUPLICATE"]
    );
    assert_eq!(
        lone(end(at(1, 40, 0), Parent::Unknown)),
        ["E_DEVICE_INVALID"]
    );
    // Parent missing, not a bridge, or on another bus than the numbers say.
    for parent in [at(0, 9, 0), at(2, 0, 0), at(0, 2, 0)] {
        assert_eq!(
            lone(end(at(1, 1, 0), Parent::Bridge(parent))),
            ["E_PARENT_CONTRADICTORY"]
        );
    }
    assert_eq!(
        lone(end(at(1, 1, 0), Parent::Root)),
        ["E_PARENT_CONTRADICTORY"],
        "a bridge forwards this bus"
    );
    assert_eq!(
        lone(bridge(at(0, 3, 0), 2, 2, Parent::Root)),
        ["E_PARENT_CONTRADICTORY"],
        "two bridges with one bus"
    );
    let heavy = Device {
        class: 1 << 24,
        ..end(at(0, 9, 0), Parent::Root)
    };
    assert_eq!(lone(heavy), ["E_DEVICE_INVALID"]);
    // A wide bridge and what lies in its range.
    let wide = |more: Device| {
        refused(|g| {
            g.devices.push(bridge(at(0, 3, 0), 5, 9, Parent::Root));
            g.devices.push(more);
        })
    };
    for odd in [
        end(at(7, 0, 0), Parent::Root),
        bridge(at(0, 4, 0), 9, 12, Parent::Root),
        bridge(at(0, 4, 0), 6, 7, Parent::Root),
        bridge(at(5, 0, 0), 9, 12, Parent::Unknown),
        bridge(at(5, 0, 0), 5, 6, Parent::Unknown),
    ] {
        assert!(wide(odd).contains(&"E_PARENT_CONTRADICTORY"), "{odd:?}");
    }
    let mut g = base();
    g.devices.push(bridge(at(0, 3, 0), 5, 9, Parent::Root));
    let up = Parent::Bridge(at(0, 3, 0));
    g.devices.push(bridge(at(5, 0, 0), 6, 7, up));
    g.devices.push(bridge(at(5, 1, 0), 8, 9, up));
    assert!(on(&g, |_| ()).is_ok(), "one below the other");
    let mut more = g.clone();
    more.devices.push(bridge(at(5, 2, 0), 10, 10, up));
    assert_eq!(
        on(&more, |_| ()).unwrap_err()[0].code(),
        "E_PARENT_CONTRADICTORY",
        "reaches beyond its parent"
    );
    let abroad = PciAddress::new(1, 1, 0, 0);
    assert_eq!(
        lone(end(abroad, Parent::Bridge(at(0, 1, 0)))),
        ["E_PARENT_CONTRADICTORY"],
        "on another segment"
    );
    assert_eq!(
        lone(bridge(at(0, 3, 0), 5, 4, Parent::Root)),
        ["E_BRIDGE_INVALID"]
    );
    // Every bridge forwards buses above its own. Paths to the root end because
    // of that.
    for back in [
        bridge(at(0, 3, 0), 0, 0, Parent::Root),
        bridge(at(9, 0, 0), 7, 8, Parent::Unknown),
    ] {
        assert!(lone(back).contains(&"E_BRIDGE_INVALID"), "{back:?}");
    }
    // An unknown parent is a gap and not a contradiction.
    let mut g = base();
    g.devices.push(end(at(1, 1, 0), Parent::Unknown));
    assert!(on(&g, |_| ()).is_ok());
    // The same bus number on another segment is another bus.
    g.devices
        .push(end(PciAddress::new(1, 1, 0, 0), Parent::Root));
    assert_eq!(on(&g, |i| i.segments()), Ok(2));
}
/// A neighbor about which nothing is known could be reset together with the
/// card, or be in its group.
#[test]
fn what_is_unknown_about_a_neighbor_counts() {
    let owners = [plain(Monitor, &[]), plain(Partition(1), &[at(1, 0, 0)])];
    let with = |d: Device, known: &[DomainKind]| {
        let mut g = base();
        g.devices.push(d);
        for &kind in known {
            g.domains.push(dev(kind, d.address, Domain::Label(99)));
        }
        let found = check(&g, &owners);
        assert!(found.iter().all(|f| matches!(f,
            Finding::DomainUnknown { resource: Resource::Device(a), .. } if *a == d.address)));
        found.len()
    };
    let port = Parent::Bridge(at(0, 1, 0));
    assert_eq!(with(end(at(1, 0, 1), port), &[]), 2, "DMA and reset");
    assert_eq!(with(end(at(1, 0, 1), port), &[Dma]), 1);
    assert_eq!(with(end(at(1, 0, 1), port), &[Dma, Reset]), 0);
    // Known to have no boundary is no better.
    for kind in [Dma, Reset] {
        let mut g = base();
        g.devices.push(end(at(1, 0, 1), port));
        g.domains.push(dev(Dma, at(1, 0, 1), Domain::Label(99)));
        g.domains.push(dev(Reset, at(1, 0, 1), Domain::Label(99)));
        let own =
            |m: &&mut Membership| m.kind == kind && m.resource == Resource::Device(at(1, 0, 1));
        g.domains.iter_mut().find(own).unwrap().domain = Domain::Unisolated;
        let found = check(&g, &owners);
        assert!(
            matches!(found[..], [Finding::DomainUnisolated { .. }]),
            "{found:?}"
        );
    }
    // It could be anywhere.
    assert_eq!(with(end(at(1, 0, 1), Parent::Unknown), &[]), 2);
    // Behind another port, or on another segment.
    let other = Parent::Bridge(at(0, 2, 0));
    assert_eq!(with(end(at(2, 0, 1), other), &[]), 0);
    let abroad = PciAddress::new(1, 1, 0, 0);
    assert_eq!(with(end(abroad, Parent::Unknown), &[]), 0);

    // On the root bus, functions of one device belong together.
    let onboard = [plain(Monitor, &[]), plain(Partition(1), &[at(0, 8, 0)])];
    let mut g = base();
    g.devices.push(end(at(0, 8, 0), Parent::Root));
    for kind in DomainKind::ISOLATION {
        g.domains.push(dev(kind, at(0, 8, 0), Domain::Label(98)));
    }
    g.devices.push(end(at(0, 9, 0), Parent::Root));
    assert_eq!(check(&g, &onboard), []);
    g.devices.push(end(at(0, 8, 3), Parent::Root));
    assert_eq!(check(&g, &onboard).len(), 2);
}
// --- virtual functions ---

/// The first card has two virtual functions, one of them on a further bus.
fn with_virtuals() -> Given {
    let mut g = base();
    let physical = at(1, 0, 0);
    for d in &mut g.devices {
        if d.address == physical {
            d.virtuals = 2;
        }
        if d.address == at(0, 1, 0) {
            d.role = Role::Bridge {
                secondary: 1,
                subordinate: 1,
            };
        }
    }
    for (n, address) in [at(1, 0, 1), at(1, 2, 0)].into_iter().enumerate() {
        g.devices.push(Device {
            physical: Some(physical),
            ..end(address, Parent::Bridge(at(0, 1, 0)))
        });
        for kind in DomainKind::ISOLATION {
            g.domains
                .push(dev(kind, address, Domain::Label(70 + n as u64)));
        }
    }
    g
}
#[test]
fn virtual_functions_stay_with_their_physical_one() {
    let g = with_virtuals();
    let (physical, first, second) = (at(1, 0, 0), at(1, 0, 1), at(1, 2, 0));
    let codes = |owners: &[(Holder, Vec<PciAddress>, Wants)]| -> Vec<String> {
        let found = check(&g, owners);
        found.iter().map(|f| f.to_string()).collect()
    };
    let all = [
        plain(Monitor, &[]),
        plain(Partition(1), &[physical, first, second]),
        plain(Partition(2), &[at(2, 0, 0)]),
    ];
    assert!(codes(&all).is_empty());
    // Their domains are separate, and that is not enough.
    let split = codes(&[
        plain(Monitor, &[]),
        plain(Partition(1), &[physical, first]),
        plain(Partition(2), &[second]),
    ]);
    assert_eq!(
        split,
        [
            "E_VIRTUAL_SPLIT holder=partition:1 device=0000:01:00.0 other=0000:01:02.0 owner=partition:2",
            "E_VIRTUAL_SPLIT holder=partition:2 device=0000:01:02.0 other=0000:01:00.0 owner=partition:1",
        ]
    );
    // Nor is a monitor that keeps the physical function.
    let kept = codes(&[plain(Monitor, &[physical]), plain(Partition(1), &[first])]);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].ends_with("other=0000:01:00.0 owner=monitor"));
    let alone = codes(&[plain(Monitor, &[]), plain(Partition(1), &[first])]);
    assert!(alone[0].ends_with("owner=unassigned"));
}
#[test]
fn contradictory_virtual_functions() {
    let with = |change: &dyn Fn(&mut Given)| {
        let mut g = with_virtuals();
        change(&mut g);
        let found = on(&g, |_| ()).unwrap_err();
        found.iter().map(Finding::code).collect::<Vec<_>>()
    };
    let last = |g: &mut Given| g.devices.len() - 1;
    let odd = "E_VIRTUAL_CONTRADICTORY";
    let of = |to| {
        move |g: &mut Given| {
            let n = last(g);
            g.devices[n].physical = Some(to);
        }
    };
    // Absent, a bridge, itself virtual, or without virtual functions.
    for to in [at(1, 9, 0), at(0, 1, 0), at(1, 0, 1), at(2, 0, 0)] {
        assert!(with(&of(to)).contains(&odd), "{to}");
    }
    // A bridge, and one that is itself virtual, that claim to have some.
    let port = |g: &mut Given| {
        let n = last(g);
        let up = g.devices.iter_mut().find(|d| d.address == at(0, 1, 0));
        up.unwrap().virtuals = 1;
        g.devices[n].physical = Some(at(0, 1, 0));
        g.devices[n - 2].physical = None;
    };
    assert!(with(&port).contains(&odd));
    let chain = |g: &mut Given| {
        let n = last(g);
        g.devices[n].physical = Some(at(1, 0, 1));
        g.devices[n - 1].virtuals = 1;
    };
    let both = with(&chain);
    assert_eq!(both.iter().filter(|c| **c == odd).count(), 2, "{both:?}");
    let one_less = |g: &mut Given| {
        g.devices.pop();
    };
    assert_eq!(with(&one_less)[0], "E_VIRTUAL_COUNT");
    // An incomplete list may lack one, but cannot have one too many.
    let mut g = with_virtuals();
    g.pci = Completeness::Unknown;
    let own = |g: &mut Given, n: u16| {
        let first = g.devices.iter_mut().find(|d| d.virtuals > 0);
        first.unwrap().virtuals = n;
    };
    own(&mut g, 3);
    assert!(on(&g, |_| ()).is_ok());
    own(&mut g, 1);
    assert_eq!(on(&g, |_| ()).unwrap_err()[0].code(), "E_VIRTUAL_COUNT");
}
#[test]
fn contradictory_domains() {
    let card = at(1, 0, 0);
    let more = |m| refused(|g| g.domains.push(m));
    assert_eq!(
        more(dev(Reset, card, Domain::Label(99))),
        ["E_DOMAIN_CONTRADICTORY"]
    );
    assert_eq!(
        more(dev(Reset, card, Domain::Unisolated)),
        ["E_DOMAIN_CONTRADICTORY"]
    );
    assert_eq!(
        more(dev(Reset, at(9, 0, 0), Domain::Label(99))),
        ["E_DOMAIN_RESOURCE_UNKNOWN"]
    );
    let core = Membership {
        resource: Resource::Core(CoreId(0)),
        ..dev(Dma, card, Domain::Label(1))
    };
    assert_eq!(more(core), ["E_DOMAIN_MISPLACED"]);
    let led = Domain::Led(Resource::Device(card));
    assert_eq!(more(dev(Power, card, led)), ["E_DOMAIN_MISPLACED"]);
    // Two sources that agree are one fact, known as well as the better one.
    let mut g = base();
    g.domains.push(Membership {
        basis: Basis::Observed,
        ..dev(Reset, card, Domain::Label(40))
    });
    g.domains.push(dev(Reset, card, Domain::Unknown));
    on(&g, |i| {
        let m = i.membership(Reset, Resource::Device(card)).unwrap();
        assert_eq!(m.basis, Basis::Observed);
        assert_eq!(i.memberships().len(), 6);
    })
    .unwrap();
}
/// Group numbers change from boot to boot. Only who is together counts.
#[test]
fn group_names_do_not_matter() {
    let first = base();
    let mut second = base();
    for m in &mut second.domains {
        if let Domain::Label(n) = &mut m.domain {
            *n = 1_000 - *n;
        }
    }
    second.domains.reverse();
    second.devices.reverse();
    on(&first, |a| {
        on(&second, |b| {
            assert_eq!(a, b);
            let (mut x, mut y) = (String::new(), String::new());
            a.canonical(&mut x).unwrap();
            b.canonical(&mut y).unwrap();
            assert_eq!(x, y);
            assert!(x.contains("domain reset device:0000:01:00.0 device:0000:01:00.0"));
        })
        .unwrap();
    })
    .unwrap();
}
#[test]
fn power_and_failure_matter_only_if_asked_for() {
    let mut g = base();
    let node = |kind, n, label| Membership {
        resource: Resource::Node(NodeId(n)),
        ..dev(kind, at(1, 0, 0), Domain::Label(label))
    };
    let core = |kind, n, label| Membership {
        resource: Resource::Core(CoreId(n)),
        ..dev(kind, at(1, 0, 0), Domain::Label(label))
    };
    for kind in [Power, Failure] {
        g.domains.extend([0, 1].map(|n| node(kind, n, 1)));
        g.domains
            .extend((0..4).map(|n| core(kind, n, 2 + u64::from(n / 2))));
    }
    // Cores 1 and 2 are in different domains. Both nodes share one.
    let wants = |power, failure| Wants {
        separate_power: power,
        separate_failure: failure,
        ..Wants::default()
    };
    let owners = |first, second| {
        [
            plain(Monitor, &[]),
            (Partition(1), vec![], first),
            (Partition(2), vec![], second),
        ]
    };
    assert_eq!(check(&g, &owners(Wants::default(), Wants::default())), []);
    let split = |holder, kind, resource: u32, other: u32, owner| Finding::DomainSplit {
        holder,
        kind,
        resource: Resource::Node(NodeId(resource)),
        other: Resource::Node(NodeId(other)),
        owner: Owner::Holder(owner),
    };
    // Partition 1 has memory on node 0 and partition 2 on node 1. Whoever asks
    // gets the reason, and if both ask there is one.
    let (p1, p2) = (Partition(1), Partition(2));
    assert_eq!(
        check(&g, &owners(wants(false, true), Wants::default())),
        [split(p1, Failure, 0, 1, p2)]
    );
    assert_eq!(
        check(&g, &owners(Wants::default(), wants(true, false))),
        [split(p2, Power, 1, 0, p1)]
    );
    assert_eq!(
        check(&g, &owners(wants(true, false), wants(true, false))),
        [split(p2, Power, 1, 0, p1)]
    );
    g.domains.retain(|m| m.kind != Failure);
    let unknown = check(&g, &owners(wants(false, true), Wants::default()));
    assert!(unknown.iter().all(|f| f.code() == "E_DOMAIN_UNKNOWN"));
    // A core and a node on each side.
    assert_eq!(unknown.len(), 4);
}
#[test]
fn kinds_of_core() {
    let mut cpus: Vec<_> = (0..2)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            kind: [CoreKind::Performance, CoreKind::Efficiency][n as usize],
            ..Cpu::default()
        })
        .collect();
    let mut nodes = [NodeId(0)];
    let mut memory = [Memory {
        extent: Extent::new(0, 1 << 20),
        node: NodeId(0),
    }];
    let mut core_table = [Core::default(); 2];
    let inventory = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"))
    .unwrap();
    let check = |cores: &mut [CoreId], core_kind| {
        let wants = Wants {
            core_kind,
            ..Wants::default()
        };
        let claims = [Claim::new(Partition(1), cores, &mut [], &mut [], wants)];
        let mut found = vec![];
        check_ownership(
            &inventory,
            &claims,
            &mut Budget::default(),
            &mut vec![None; inventory.origins_needed()],
            &mut |f| found.push(f.to_string()),
        );
        found
    };
    let mut both = [CoreId(0), CoreId(1)];
    assert!(check(&mut both, None).is_empty());
    assert_eq!(
        check(&mut both, Some(CoreKind::Performance)),
        ["E_CORE_KIND_BROKEN holder=partition:1 core=1 wanted=performance found=efficiency"]
    );
    assert!(check(&mut [CoreId(1)], Some(CoreKind::Efficiency)).is_empty());
}
#[test]
fn an_unknown_kind_is_missing_knowledge() {
    let found = |found| Finding::CoreKindBroken {
        holder: Partition(1),
        core: CoreId(0),
        wanted: CoreKind::Performance,
        found,
    };
    let category = |kind| found(kind).category().unwrap();
    assert_eq!(category(CoreKind::Unknown), Category::InsufficientEvidence);
    assert_eq!(
        category(CoreKind::Efficiency),
        Category::UnsatisfiableConstraints
    );
}
#[test]
fn names_cannot_imitate_rows() {
    for (name, fine) in [
        ("board-A_1.2", true),
        ("", false),
        ("a b", false),
        ("a\nsmt off", false),
        ("é", false),
    ] {
        assert_eq!(is_label(name), fine, "{name:?}");
    }
    assert!(is_label(&"a".repeat(80)) && !is_label(&"a".repeat(81)));
    for platform in ["p\npci complete", ""] {
        let mut found = vec![];
        let raw = RawInventory {
            platform,
            granule: 4096,
            ..RawInventory::default()
        };
        assert!(raw.normalize(&mut |f| found.push(f)).is_none());
        assert_eq!(found, [Finding::LabelInvalid]);
    }
}

/// Random domains and owners, judged a second time by comparing every pair of
/// devices. Shares no code with the crate.
#[test]
fn domain_checks_agree_with_a_naive_model() {
    let mut state = 1u64;
    let mut roll = |sides: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % sides
    };
    let (mut clean, mut dirty) = (0, 0);
    for round in 0..20_000 {
        let n = 2 + roll(5);
        let cards: Vec<_> = (0..n).map(|d| at(1, d as u8, 0)).collect();
        let mut truth: BTreeMap<(DomainKind, PciAddress), Domain> = BTreeMap::new();
        let lenient = roll(2) == 0;
        for kind in DomainKind::ISOLATION {
            for (i, &c) in cards.iter().enumerate() {
                let domain = match roll(if lenient { 40 } else { 8 }) {
                    0 => Domain::Unknown,
                    1 => Domain::Unisolated,
                    _ if lenient => Domain::Label(i as u64 + roll(2) * roll(2) * roll(2)),
                    _ => Domain::Label(roll(4)),
                };
                truth.insert((kind, c), domain);
            }
        }
        let g = Given {
            devices: cards.iter().map(|&c| end(c, Parent::Root)).collect(),
            domains: truth.iter().map(|(&(k, c), &d)| dev(k, c, d)).collect(),
            pci: Completeness::Complete,
        };
        let holders = [Monitor, Partition(1), Partition(2), Held(0)];
        let owner: BTreeMap<_, _> = cards
            .iter()
            .map(|&c| (c, holders.get(roll(5) as usize).copied()))
            .collect();
        let claims: Vec<_> = holders
            .iter()
            .map(|&h| {
                let own = cards.iter().filter(|c| owner[c] == Some(h)).copied();
                (h, own.collect(), Wants::default())
            })
            .collect();
        let mut want = BTreeSet::new();
        for (&(kind, c), &domain) in &truth {
            let Some(h @ Partition(_)) = owner[&c] else {
                continue;
            };
            match domain {
                Domain::Unknown => drop(want.insert(format!("unknown {kind} {h} {c}"))),
                Domain::Unisolated => drop(want.insert(format!("none {kind} {h} {c}"))),
                _ => {
                    for (&(k, o), &d) in &truth {
                        if k != kind || d != domain || owner[&o] == Some(h) {
                            continue;
                        }
                        // Two partitions are reported once, at the later one.
                        if matches!(owner[&o], Some(Partition(_))) && owner[&o] > Some(h) {
                            continue;
                        }
                        want.insert(format!("split {kind} {h} {o}"));
                    }
                }
            }
        }
        let found = check(&g, &claims);
        let got: BTreeSet<_> = found
            .iter()
            .map(|f| match f {
                Finding::DomainUnknown {
                    holder,
                    resource: Resource::Device(c),
                    kind,
                } => format!("unknown {kind} {holder} {c}"),
                Finding::DomainUnisolated {
                    holder,
                    resource: Resource::Device(c),
                    kind,
                } => format!("none {kind} {holder} {c}"),
                Finding::DomainSplit {
                    holder,
                    kind,
                    other: Resource::Device(o),
                    owner: who,
                    ..
                } => {
                    let real = owner[o].map_or(Owner::Nobody, Owner::Holder);
                    assert_eq!(*who, real);
                    format!("split {kind} {holder} {o}")
                }
                other => panic!("{other}"),
            })
            .collect();
        assert_eq!(got, want, "round {round}");
        assert_eq!(found.len(), got.len(), "reported twice in round {round}");
        if want.is_empty() {
            clean += 1;
        } else {
            dirty += 1;
        }
    }
    assert!(clean > 2_000 && dirty > 2_000, "{clean} {dirty}");
}
