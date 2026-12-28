// SPDX-License-Identifier: Apache-2.0
//! Equal meaning gives equal identity, and every material change shows in the
//! identity that it belongs to and in no other.
use openpar_core::capability::*;
use openpar_core::*;
use openpar_digest::Digest;
use openpar_plan::*;

const CARD: PciAddress = PciAddress::new(0, 1, 0, 0);

#[derive(Clone)]
struct Machine {
    platform: &'static str,
    granule: u64,
    smt: Smt,
    cpus: Vec<Cpu>,
    memory: Vec<Memory>,
    reserved: Vec<Reserved>,
    pci: Completeness,
    devices: Vec<Device>,
    domains: Vec<Membership>,
    features: Vec<(&'static str, Known)>,
    caches: Vec<CacheUse>,
}

fn machine() -> Machine {
    let extent = |a: u64, b: u64| Extent::new(a << 20, b << 20);
    Machine {
        platform: "board",
        granule: 4096,
        smt: Smt::On,
        cpus: (0..8)
            .map(|n| Cpu {
                id: CpuId(n),
                core: CoreId(n / 2),
                kind: CoreKind::Uniform,
                ..Cpu::default()
            })
            .collect(),
        memory: vec![Memory {
            extent: extent(0, 64),
            node: NodeId(0),
        }],
        reserved: vec![Reserved {
            extent: extent(0, 1),
            kind: ReservedKind::Firmware,
        }],
        pci: Completeness::Complete,
        devices: vec![Device {
            address: CARD,
            class: 0x02_0000,
            parent: Parent::Root,
            firmware_dma: Known::No,
            remapped: Known::Yes,
            ..Device::default()
        }],
        domains: DomainKind::ISOLATION
            .map(|kind| Membership {
                kind,
                resource: Resource::Device(CARD),
                domain: Domain::Label(3),
                basis: Basis::Reported,
            })
            .to_vec(),
        features: vec![("vmx", Known::Yes)],
        caches: (0..4)
            .map(|n| CacheUse {
                level: 3,
                kind: CacheKind::Unified,
                core: CoreId(n),
                name: 5,
                bytes: 1 << 20,
            })
            .collect(),
    }
}
fn on<R>(m: &Machine, then: impl FnOnce(&Inventory) -> R) -> R {
    let mut m = m.clone();
    let mut nodes = [NodeId(0), NodeId(1)];
    let nodes = &mut nodes[..if m.memory.iter().any(|m| m.node.0 == 1) {
        2
    } else {
        1
    }];
    let mut core_table = vec![Core::default(); m.cpus.len()];
    let mut by_domain = m.domains.clone();
    let features = m.features.iter();
    let mut features: Vec<_> = features
        .map(|&(name, state)| Feature { name, state })
        .collect();
    let raw = RawInventory {
        platform: m.platform,
        granule: m.granule,
        smt: m.smt,
        nodes,
        cpus: &mut m.cpus,
        memory: &mut m.memory,
        reserved: &mut m.reserved,
        pci: m.pci,
        devices: &mut m.devices,
        memberships: &mut m.domains,
        by_domain: &mut by_domain,
        features: &mut features,
        caches: &mut m.caches,
        core_table: &mut core_table,
    };
    then(&raw.normalize(&mut |f| panic!("{f}")).unwrap())
}
fn name(m: &Machine) -> Digest {
    on(m, inventory_digest)
}

#[test]
fn the_same_machine_has_one_identity() {
    let first = machine();
    let mut m = machine();
    m.cpus.reverse();
    let cut = Extent::new(0, 5 << 20);
    m.memory = vec![
        Memory {
            extent: Extent::new(cut.end, 64 << 20),
            node: NodeId(0),
        },
        Memory {
            extent: cut,
            node: NodeId(0),
        },
    ];
    m.reserved.push(Reserved {
        extent: Extent::new(0, 4096),
        kind: ReservedKind::Firmware,
    });
    m.domains.reverse();
    for d in &mut m.domains {
        d.domain = Domain::Label(77);
    }
    assert_eq!(name(&m), name(&first));
}

/// One change for each field. A field that is added to the inventory and
/// forgotten in the canonical text has to be added here to be noticed, so the
/// list follows the definition of `RawInventory` and its parts.
#[test]
fn every_material_change_of_a_machine_shows() {
    type Change = (&'static str, fn(&mut Machine));
    let changes: &[Change] = &[
        ("platform", |m| m.platform = "other"),
        ("granule", |m| m.granule = 8192),
        ("cpu id", |m| m.cpus[7].id = CpuId(70)),
        ("core id", |m| {
            m.cpus[6].core = CoreId(9);
            m.cpus[7].core = CoreId(9);
            m.caches[3].core = CoreId(9);
        }),
        ("socket", |m| {
            m.cpus[6].socket = SocketId(1);
            m.cpus[7].socket = SocketId(1);
        }),
        ("core kind", |m| {
            m.cpus
                .iter_mut()
                .for_each(|c| c.kind = CoreKind::Efficiency);
        }),
        ("cpu gone", |m| m.cpus.truncate(7)),
        ("memory", |m| m.memory[0].extent.end -= 1 << 20),
        ("reserved", |m| m.reserved[0].extent.end += 1 << 20),
        ("reservation reason", |m| {
            m.reserved[0].kind = ReservedKind::DeviceDma;
        }),
        ("pci", |m| m.pci = Completeness::Unknown),
        ("class", |m| m.devices[0].class = 1),
        ("parent", |m| m.devices[0].parent = Parent::Unknown),
        ("firmware dma", |m| {
            m.devices[0].firmware_dma = Known::Unknown
        }),
        ("remapped", |m| m.devices[0].remapped = Known::No),
        ("device moved", |m| {
            let there = PciAddress::new(0, 2, 0, 0);
            m.devices[0].address = there;
            for d in &mut m.domains {
                d.resource = Resource::Device(there);
            }
        }),
        ("segment", |m| {
            let there = PciAddress::new(1, 1, 0, 0);
            m.devices[0].address = there;
            for d in &mut m.domains {
                d.resource = Resource::Device(there);
            }
        }),
        ("domain unknown", |m| m.domains.truncate(2)),
        ("unisolated", |m| m.domains[0].domain = Domain::Unisolated),
        ("basis", |m| m.domains[0].basis = Basis::Observed),
        ("cache gone", |m| m.caches.truncate(3)),
        ("cache level", |m| {
            m.caches.iter_mut().for_each(|c| c.level = 2)
        }),
        ("cache kind", |m| {
            m.caches.iter_mut().for_each(|c| c.kind = CacheKind::Data);
        }),
        ("cache size", |m| {
            m.caches.iter_mut().for_each(|c| c.bytes += 1)
        }),
        ("cache split", |m| m.caches[0].name = 6),
        ("virtual functions", |m| {
            m.devices[0].virtuals = 1;
            m.devices.push(Device {
                address: PciAddress::new(0, 1, 0, 1),
                physical: Some(CARD),
                virtuals: 0,
                ..m.devices[0]
            });
        }),
        ("feature", |m| m.features[0].1 = Known::No),
        ("feature name", |m| m.features[0].0 = "svm"),
    ];
    let mut seen = vec![name(&machine())];
    for (what, change) in changes {
        let mut m = machine();
        change(&mut m);
        let digest = name(&m);
        assert!(!seen.contains(&digest), "{what}");
        seen.push(digest);
    }
    let mut off = machine();
    off.smt = Smt::Off;
    off.cpus.retain(|c| c.id.0 % 2 == 0);
    let mut on = off.clone();
    on.smt = Smt::On;
    assert_ne!(name(&off), name(&on), "smt");
}

fn part(id: u32) -> Subject {
    Subject::Holder(Holder::Partition(id))
}
fn intent() -> Document {
    let request = |holder, cores, memory| Request {
        holder,
        cores,
        memory,
        devices: vec![],
        wants: Wants::default(),
    };
    let mut first = request(Holder::Partition(1), Cores::Count(1), Bytes::Size(1 << 20));
    first.devices = vec![CARD];
    Document {
        intent: Intent {
            monitor: MonitorCpu::Dedicated,
            requests: vec![
                request(
                    Holder::Monitor,
                    Cores::Exact(vec![CoreId(0)]),
                    Bytes::Exact(vec![Extent::new(1 << 20, 3 << 20)]),
                ),
                first,
                request(Holder::Partition(2), Cores::Count(1), Bytes::Size(1 << 20)),
            ],
        },
        target: Some(["r", "1", "c"].map(String::from)),
        requirements: [Capability::GuestReboot, Capability::OperatorRelaunch]
            .map(|capability| Requirement {
                capability,
                subject: part(1),
            })
            .to_vec(),
        assumed: vec![(part(1), "x".into()), (part(2), "y".into())],
        images: vec![Image {
            holder: Holder::Partition(1),
            role: "kernel".into(),
            digest: Digest::of(b"kernel"),
        }],
    }
}

#[test]
fn the_same_intent_has_one_identity() {
    let mut d = intent();
    d.intent.requests.reverse();
    d.requirements.reverse();
    d.requirements.push(d.requirements[0]);
    d.assumed.reverse();
    d.intent.requests[2].memory = Bytes::Exact(vec![
        Extent::new(2 << 20, 3 << 20),
        Extent::new(1 << 20, 2 << 20),
    ]);
    assert_eq!(d.digest(), intent().digest());
}
#[test]
fn every_material_change_of_an_intent_shows() {
    type Change = (&'static str, fn(&mut Document));
    let changes: &[Change] = &[
        ("monitor", |d| d.intent.monitor = MonitorCpu::Resident),
        ("holder", |d| {
            d.intent.requests[2].holder = Holder::Partition(3);
        }),
        ("count", |d| d.intent.requests[1].cores = Cores::Count(2)),
        ("exact", |d| {
            d.intent.requests[1].cores = Cores::Exact(vec![CoreId(1)]);
        }),
        ("repeated core", |d| {
            d.intent.requests[0].cores = Cores::Exact(vec![CoreId(0), CoreId(0)]);
        }),
        ("size", |d| {
            d.intent.requests[1].memory = Bytes::Size(2 << 20);
        }),
        ("extent", |d| {
            d.intent.requests[0].memory = Bytes::Exact(vec![Extent::new(1 << 20, 4 << 20)]);
        }),
        ("device", |d| d.intent.requests[1].devices.clear()),
        ("device owner", |d| {
            d.intent.requests[1].devices.clear();
            d.intent.requests[2].devices = vec![CARD];
        }),
        ("locality", |d| {
            d.intent.requests[1].wants.locality = Locality::SingleNode;
        }),
        ("node", |d| {
            d.intent.requests[1].wants.locality = Locality::Node(NodeId(0));
        }),
        ("core kind", |d| {
            d.intent.requests[1].wants.core_kind = Some(CoreKind::Uniform);
        }),
        ("power", |d| {
            d.intent.requests[1].wants.separate_power = true;
        }),
        ("failure", |d| {
            d.intent.requests[1].wants.separate_failure = true;
        }),
        ("no target", |d| d.target = None),
        ("runtime", |d| {
            d.target = Some(["q", "1", "c"].map(String::from))
        }),
        ("revision", |d| {
            d.target = Some(["r", "2", "c"].map(String::from))
        }),
        ("configuration", |d| {
            d.target = Some(["r", "1", "d"].map(String::from));
        }),
        ("requirement", |d| d.requirements.truncate(1)),
        ("requirement subject", |d| {
            d.requirements[0].subject = part(2)
        }),
        ("assumption", |d| d.assumed.truncate(1)),
        ("assumption subject", |d| d.assumed[0].0 = part(2)),
        ("image", |d| d.images[0].digest = Digest::of(b"kernel2")),
        ("image role", |d| d.images[0].role = "initrd".into()),
        ("image owner", |d| d.images[0].holder = Holder::Partition(2)),
    ];
    let mut seen = vec![intent().digest().unwrap()];
    for (what, change) in changes {
        let mut d = intent();
        change(&mut d);
        let digest = d.digest().unwrap();
        assert!(!seen.contains(&digest), "{what}");
        seen.push(digest);
    }
}
#[test]
fn names_cannot_forge_rows() {
    let mut d = intent();
    d.assumed[0].1 = "x\nassume partition:1 z".into();
    assert_eq!(d.digest(), None);
    let mut d = intent();
    d.images[0].role = "a b".into();
    assert_eq!(d.digest(), None);
    let mut d = intent();
    d.target = Some(["r", "", "c"].map(String::from));
    assert_eq!(d.digest(), None);
}

fn resolve(m: &Machine, d: &Document) -> Digest {
    let wanted = d.digest().unwrap();
    on(m, |i| {
        let inventory = inventory_digest(i);
        let plan = allocate(i, &d.intent).unwrap();
        plan.validate(i, |p| plan_digest(&p, &inventory, &wanted))
            .unwrap()
    })
}
/// A plan stands on its inventory and intent, so it changes with either. Its
/// own name is still different from theirs.
#[test]
fn a_plan_is_tied_to_what_it_was_made_from() {
    let first = resolve(&machine(), &intent());
    assert_eq!(resolve(&machine(), &intent()), first);
    let mut elsewhere = machine();
    elsewhere.features[0].1 = Known::Unknown;
    assert_ne!(resolve(&elsewhere, &intent()), first);
    let mut other = intent();
    other.images[0].digest = Digest::of(b"kernel2");
    assert_ne!(resolve(&machine(), &other), first);
    let mut placed = intent();
    placed.intent.requests[1].cores = Cores::Exact(vec![CoreId(3)]);
    assert_ne!(resolve(&machine(), &placed), first);
    assert_ne!(first, name(&machine()));
    assert_ne!(Some(first), intent().digest());
}

/// A failure domain of its own for everything, so that separation can be shown.
fn separable() -> Machine {
    let mut m = machine();
    let all = (0..4).map(|n| Resource::Core(CoreId(n)));
    let rest = [Resource::Node(NodeId(0)), Resource::Device(CARD)];
    for (n, resource) in (200..).zip(all.chain(rest)) {
        m.domains.push(Membership {
            kind: DomainKind::Failure,
            resource,
            domain: Domain::Label(n),
            basis: Basis::Reported,
        });
    }
    m
}
#[test]
fn a_plan_text_has_one_form_and_every_wish() {
    let m = separable();
    let digest = |change: &dyn Fn(&mut Allocation)| {
        on(&m, |i| {
            let mut d = intent();
            d.intent.requests.pop();
            let mut plan = allocate(i, &d.intent).unwrap();
            change(&mut plan);
            let (inventory, wanted) = (inventory_digest(i), d.digest().unwrap());
            plan.validate(i, |p| plan_digest(&p, &inventory, &wanted))
                .unwrap()
        })
    };
    let first = digest(&|_| {});
    let cut = digest(&|plan| {
        let memory = &mut plan.assignments[0].memory;
        let whole = memory[0];
        let middle = whole.start + 4096;
        *memory = vec![
            Extent::new(middle, whole.end),
            Extent::new(whole.start, middle),
        ];
    });
    assert_eq!(cut, first, "touching extents are one");
    let wish = digest(&|plan| plan.assignments[1].wants.separate_failure = true);
    assert_ne!(wish, first);
}
/// The device is named, but the core that it fails with was chosen.
#[test]
fn a_split_through_a_chosen_core_is_not_proven() {
    let mut m = separable();
    let with_device =
        |d: &&mut Membership| d.kind == DomainKind::Failure && d.resource == Resource::Device(CARD);
    m.domains.iter_mut().find(with_device).unwrap().domain = Domain::Label(200);
    m.memory[0].extent.end = 32 << 20;
    for c in m.cpus.iter_mut().filter(|c| c.core.0 > 1) {
        c.node = NodeId(1);
    }
    m.memory.push(Memory {
        extent: Extent::new(32 << 20, 64 << 20),
        node: NodeId(1),
    });
    let wants = |separate_failure| Wants {
        separate_failure,
        ..Wants::default()
    };
    let request = |id, devices, wants| Request {
        holder: Holder::Partition(id),
        cores: Cores::Count(1),
        memory: Bytes::Size(1 << 20),
        devices,
        wants,
    };
    let monitor = Request {
        holder: Holder::Monitor,
        cores: Cores::Exact(vec![]),
        ..request(0, vec![], wants(false))
    };
    let mut d = Intent {
        monitor: MonitorCpu::Resident,
        requests: vec![
            monitor,
            request(1, vec![], wants(false)),
            request(2, vec![CARD], wants(true)),
        ],
    };
    // Memory of the two is exact and on nodes of its own.
    d.requests[0].memory = Bytes::Exact(vec![Extent::new(1 << 20, 2 << 20)]);
    d.requests[1].memory = Bytes::Exact(vec![Extent::new(2 << 20, 3 << 20)]);
    d.requests[2].memory = Bytes::Exact(vec![Extent::new(40 << 20, 41 << 20)]);
    m.domains.push(Membership {
        kind: DomainKind::Failure,
        resource: Resource::Node(NodeId(1)),
        domain: Domain::Label(300),
        basis: Basis::Reported,
    });
    let run = |d: &Intent| on(&m, |i| allocate(i, d));
    let found = run(&d).unwrap_err();
    let category = |f: &Finding| f.category().unwrap();
    assert!(
        found
            .iter()
            .all(|f| category(f) == Category::NoPlacementFound),
        "{found:?}"
    );
    // Indeed there is one.
    d.requests[1].cores = Cores::Exact(vec![CoreId(1)]);
    d.requests[2].cores = Cores::Exact(vec![CoreId(2)]);
    assert!(run(&d).is_ok());
    // With the shared core named, the refusal is proven.
    d.requests[1].cores = Cores::Exact(vec![CoreId(0)]);
    let found = run(&d).unwrap_err();
    assert_eq!(category(&found[0]), Category::UnsatisfiableConstraints);
}

#[test]
fn evidence_has_its_own_identity() {
    const A: Observation = Observation {
        evidence: Evidence::Simulated,
        outcome: Outcome::Passed,
        provenance: Provenance::MODEL,
    };
    const fn from(provenance: Provenance) -> Observation {
        Observation { provenance, ..A }
    }
    const FROM_FILE: Observation = from(Provenance {
        origin: Origin::Laboratory,
        ..Provenance::MODEL
    });
    const OLD: Observation = from(Provenance {
        freshness: Freshness::Stale,
        ..Provenance::MODEL
    });
    const ELSEWHERE: Observation = from(Provenance {
        applies: Applicability::OtherPlatform,
        ..Provenance::MODEL
    });
    const GUARDED: Observation = from(Provenance {
        integrity: Integrity::Intact,
        ..Provenance::MODEL
    });
    const B: Observation = Observation {
        evidence: Evidence::SourceReviewed,
        outcome: Outcome::Failed,
        provenance: Provenance::DECLARED,
    };
    let scope = Scope {
        runtime: "r",
        revision: "1",
        configuration: "c",
        platform: "p",
    };
    let name = |scope, limits, support, seen: &[Observation], turned: bool| {
        let mut assertions = [
            Assertion {
                capability: Capability::PrivateMemory,
                support,
                observations: seen,
            },
            Assertion {
                capability: Capability::GuestReboot,
                support: Support::Unknown,
                observations: &[],
            },
        ];
        if turned {
            assertions.reverse();
        }
        evidence_digest(&Profile {
            scope,
            limits,
            assertions: &assertions,
        })
    };
    let none = Limits::default();
    let with = Support::Conditional(&["a", "b"]);
    let first = name(scope, none, with, &[A, B], false);
    let turned = Support::Conditional(&["b", "a", "b"]);
    assert_eq!(name(scope, none, turned, &[B, A, A], true), first);
    let mut seen = vec![first];
    let limit = |processors, segments| Limits {
        processors,
        segments,
        ..none
    };
    for other in [
        name(
            Scope {
                runtime: "q",
                ..scope
            },
            none,
            with,
            &[A, B],
            false,
        ),
        name(
            Scope {
                revision: "2",
                ..scope
            },
            none,
            with,
            &[A, B],
            false,
        ),
        name(
            Scope {
                configuration: "d",
                ..scope
            },
            none,
            with,
            &[A, B],
            false,
        ),
        name(
            Scope {
                platform: "q",
                ..scope
            },
            none,
            with,
            &[A, B],
            false,
        ),
        name(scope, limit(Some(1), None), with, &[A, B], false),
        name(scope, limit(None, Some(1)), with, &[A, B], false),
        name(
            scope,
            Limits {
                features: &["vmx"],
                ..none
            },
            with,
            &[A, B],
            false,
        ),
        name(scope, none, Support::Conditional(&["a"]), &[A, B], false),
        name(scope, none, Support::Supported, &[A, B], false),
        name(scope, none, Support::Unsupported, &[A, B], false),
        name(scope, none, with, &[A], false),
        name(scope, none, with, &[FROM_FILE, B], false),
        name(scope, none, with, &[OLD, B], false),
        name(scope, none, with, &[ELSEWHERE, B], false),
        name(scope, none, with, &[GUARDED, B], false),
        name(scope, none, with, &[], false),
    ] {
        assert!(other.is_some() && !seen.contains(&other));
        seen.push(other);
    }
    let forged = Support::Conditional(&["a\nsupport guest-reboot supported"]);
    assert_eq!(name(scope, none, forged, &[A], false), None);
}

/// Any change to a file that decides gives the policy another name, and so
/// does another stage.
#[test]
fn a_changed_rule_changes_the_policy() {
    let frontend = [("main.rs", "a"), ("format.rs", "b")];
    let rules = rules_digest(&frontend);
    assert_eq!(rules_digest(&frontend), rules);
    assert_ne!(rules_digest(&[("main.rs", "a"), ("format.rs", "B")]), rules);
    assert_ne!(rules_digest(&[("main.rs", "b"), ("format.rs", "a")]), rules);
    assert_ne!(rules_digest(&[]), rules);
    // Put together here once more, so that no source can be left out.
    let here = [
        ("plan/lib.rs", include_str!("../src/lib.rs")),
        ("plan/identity.rs", include_str!("../src/identity.rs")),
    ];
    let all = RULES.iter().chain(&here).chain(openpar_digest::RULES);
    let text: String = all
        .chain(&frontend)
        .map(|(name, text)| format!("{name} {}\n", Digest::of(text.as_bytes())))
        .collect();
    assert_eq!(Digest::of(text.as_bytes()), rules);
    let policy = policy_digest(Stage::Simulation, &rules);
    assert_ne!(policy, policy_digest(Stage::Hardware, &rules));
    assert_ne!(policy, policy_digest(Stage::Simulation, &rules_digest(&[])));
    assert!(RULES
        .iter()
        .any(|(name, text)| *name == "plan.rs" && text.len() > 1_000));
}
