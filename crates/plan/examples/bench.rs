// SPDX-License-Identifier: Apache-2.0
//! Repeatable timing of normalization, search and validation, each on its own.
//!
//!     cargo run --release --locked -p openpar-plan --example bench [RUNS [WORK [REASONS]]]
//!
//! Inputs are generated, not random, so every run does the same work. The
//! `outcome` column shows that it did. Times are wall-clock on a shared
//! machine. Compare them only with runs on the same machine, and prefer the
//! minimum. Nothing here says anything about a runtime.
use openpar_core::*;
use openpar_plan::*;
use std::hint::black_box;
use std::mem::size_of;
use std::time::{Duration, Instant};

const PAGE: u64 = 4096;

struct Load {
    name: &'static str,
    nodes: u32,
    cores: u32,
    threads: u32,
    /// Extents with a hole after each.
    extents: u64,
    pages: u64,
    devices: u32,
    /// Devices that share each DMA domain.
    group: u32,
    requests: Vec<Request>,
}

fn asks(n: u32, ask: impl Fn(u32) -> (Cores, Bytes, Wants, Vec<PciAddress>)) -> Vec<Request> {
    let monitor = Request {
        holder: Holder::Monitor,
        cores: Cores::Exact(vec![]),
        memory: Bytes::Size(PAGE),
        devices: vec![],
        wants: Wants::default(),
    };
    let parts = (0..n).map(|i| {
        let (cores, memory, wants, devices) = ask(i);
        Request {
            holder: Holder::Partition(i),
            cores,
            memory,
            devices,
            wants,
        }
    });
    std::iter::once(monitor).chain(parts).collect()
}
fn sized(cores: u64, pages: u64, locality: Locality) -> (Cores, Bytes, Wants, Vec<PciAddress>) {
    let wants = Wants {
        locality,
        ..Wants::default()
    };
    (
        Cores::Count(cores),
        Bytes::Size(pages * PAGE),
        wants,
        vec![],
    )
}
fn card(n: u32) -> PciAddress {
    PciAddress::new(
        (n >> 16) as u16,
        (n >> 8) as u8,
        (n >> 3) as u8 & 31,
        n as u8 & 7,
    )
}

fn loads() -> Vec<Load> {
    let base = |name, cores, requests| Load {
        name,
        nodes: 1,
        cores,
        threads: 1,
        extents: 1,
        pages: 1 << 20,
        devices: 0,
        group: 1,
        requests,
    };
    vec![
        base("small", 4, asks(2, |_| sized(1, 256, Locality::Any))),
        Load {
            threads: 2,
            extents: 4,
            devices: 12,
            ..base(
                "laptop",
                14,
                asks(2, |i| {
                    let ask = sized(4, 1 << 16, Locality::Any);
                    (ask.0, ask.1, ask.2, vec![card(i)])
                }),
            )
        },
        Load {
            nodes: 8,
            threads: 2,
            extents: 32,
            devices: 512,
            ..base(
                "large-enterprise",
                512,
                asks(32, |i| {
                    let ask = sized(14, 1 << 16, Locality::SingleNode);
                    (
                        ask.0,
                        ask.1,
                        ask.2,
                        (0..8).map(|d| card(i * 8 + d)).collect(),
                    )
                }),
            )
        },
        Load {
            nodes: 4,
            threads: 2,
            extents: 8,
            devices: 64,
            ..base(
                "enterprise",
                192,
                asks(8, |i| {
                    let ask = sized(20, 1 << 16, Locality::SingleNode);
                    (ask.0, ask.1, ask.2, vec![card(i)])
                }),
            )
        },
        Load {
            extents: 4_096,
            pages: 1,
            ..base("fragmented", 64, asks(16, |_| sized(2, 200, Locality::Any)))
        },
        Load {
            nodes: 8,
            extents: 8,
            ..base(
                "many-holders",
                4_096,
                asks(1_023, |i| sized(3, 16, Locality::Node(NodeId(i % 8)))),
            )
        },
        Load {
            nodes: 8,
            threads: 2,
            extents: 4_096,
            pages: 64,
            devices: 4_096,
            ..base(
                "at-limits",
                32_768,
                asks(1_023, |i| {
                    let ask = sized(30, 200, Locality::Any);
                    (
                        ask.0,
                        ask.1,
                        ask.2,
                        (0..4).map(|d| card(i * 4 + d)).collect(),
                    )
                }),
            )
        },
        // Everybody claims the same cores and memory.
        base(
            "all-conflict",
            64,
            asks(1_023, |_| {
                let cores = Cores::Exact((0..64).map(CoreId).collect());
                let extents = (0..4).map(|e| Extent::new(e * 2 * PAGE, (e * 2 + 1) * PAGE));
                (
                    cores,
                    Bytes::Exact(extents.collect()),
                    Wants::default(),
                    vec![],
                )
            }),
        ),
        // One domain that everybody has a part of.
        Load {
            devices: 4_096,
            group: 4_096,
            ..base(
                "one-domain",
                2_048,
                asks(1_023, |i| {
                    let ask = sized(1, 16, Locality::Any);
                    (
                        ask.0,
                        ask.1,
                        ask.2,
                        (0..4).map(|d| card(i * 4 + d)).collect(),
                    )
                }),
            )
        },
        // The same with every core and page named, so that the checks see all.
        Load {
            devices: 4_096,
            group: 4_096,
            ..base(
                "one-domain-exact",
                2_048,
                asks(1_023, |i| {
                    let start = u64::from(i + 1) * 16 * PAGE;
                    (
                        Cores::Exact(vec![CoreId(i)]),
                        Bytes::Exact(vec![Extent::new(start, start + 16 * PAGE)]),
                        Wants::default(),
                        (0..4).map(|d| card(i * 4 + d)).collect(),
                    )
                }),
            )
        },
        // Valid, and every partition owns a domain with many members.
        Load {
            devices: 4_096,
            group: 64,
            ..base(
                "wide-domains",
                2_048,
                asks(64, |i| {
                    let ask = sized(16, 16, Locality::Any);
                    (
                        ask.0,
                        ask.1,
                        ask.2,
                        (0..64).map(|d| card(i * 64 + d)).collect(),
                    )
                }),
            )
        },
        // Nobody fits on a node, but only adding up shows it.
        Load {
            nodes: 1_024,
            extents: 1_024,
            pages: 64,
            ..base(
                "no-node-fits",
                1_024,
                asks(1_023, |_| sized(2, 1, Locality::SingleNode)),
            )
        },
    ]
}

/// Builds a machine afresh, because normalization works in place.
fn inputs(l: &Load, then: &mut dyn FnMut(RawInventory)) {
    let (nodes, cores, threads, extents) = (l.nodes, l.cores, l.threads, l.extents);
    let mut cpus: Vec<_> = (0..cores * threads)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n % cores),
            socket: SocketId(n % cores % nodes),
            node: NodeId(n % cores % nodes),
            kind: CoreKind::Uniform,
        })
        .collect();
    let step = l.pages + 1;
    let mut memory: Vec<_> = (0..extents)
        .map(|e| Memory {
            extent: Extent::new(e * step * PAGE, (e * step + l.pages) * PAGE),
            node: NodeId((e % u64::from(nodes)) as u32),
        })
        .collect();
    let mut devices: Vec<_> = (0..l.devices)
        .map(|n| Device {
            address: card(n),
            class: 0x02_0000,
            parent: Parent::Root,
            firmware_dma: Known::No,
            ..Device::default()
        })
        .collect();
    let group = l.group;
    let mut domains: Vec<_> = DomainKind::ISOLATION
        .into_iter()
        .flat_map(|kind| {
            (0..devices.len() as u32).map(move |n| Membership {
                kind,
                resource: Resource::Device(card(n)),
                domain: Domain::Label(u64::from(if kind == DomainKind::Dma {
                    n / group
                } else {
                    n
                })),
                basis: Basis::Reported,
            })
        })
        .collect();
    let mut by_domain = domains.clone();
    then(RawInventory {
        platform: "bench",
        granule: PAGE,
        smt: if threads > 1 { Smt::On } else { Smt::Off },
        nodes: &mut (0..nodes).map(NodeId).collect::<Vec<_>>(),
        cpus: &mut cpus,
        memory: &mut memory,
        pci: Completeness::Complete,
        devices: &mut devices,
        memberships: &mut domains,
        by_domain: &mut by_domain,
        core_table: &mut vec![Core::default(); (cores * threads) as usize],
        ..RawInventory::default()
    });
}

fn report(name: &str, step: &str, mut times: Vec<Duration>, spent: u64, outcome: &str) {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let (least, middle, most) = (times[0], times[times.len() / 2], times[times.len() - 1]);
    // Fewer samples cannot say anything about one in twenty.
    let tail = match times.len() {
        n if n >= 40 => format!("{:.3}", ms(times[(n * 95).div_ceil(100) - 1])),
        _ => "-".into(),
    };
    println!(
        "{name}\t{step}\t{:.3}\t{:.3}\t{tail}\t{:.3}\t{spent}\t{outcome}",
        ms(least),
        ms(middle),
        ms(most)
    );
}
fn words<T>(r: &Result<T, Vec<Finding>>) -> String {
    match r {
        Ok(_) => "accepted".into(),
        Err(f) => format!("{} reasons, first {}", f.len(), f[0].code()),
    }
}

fn main() {
    let number = |n: usize, usual: u64| {
        let given = std::env::args().nth(n);
        let parsed = given.map_or(Some(usual), |a| a.parse().ok());
        parsed.expect("usage: bench [RUNS [WORK [REASONS]]]")
    };
    let runs = number(1, 5).max(1) as usize;
    let budget = Budget {
        work: number(2, Budget::DEFAULT.work),
        reasons: number(3, Budget::DEFAULT.reasons.into()) as u32,
    };
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    println!(
        "# openpar-plan {} {build} {os} {arch} runs={runs} work={} reasons={}",
        env!("CARGO_PKG_VERSION"),
        budget.work,
        budget.reasons
    );
    println!(
        "# bytes for each row that a caller lends: cpu {}+{} device {} membership {}x2 cache {} memory {} reserved {}",
        size_of::<Cpu>(),
        size_of::<Core>(),
        size_of::<Device>(),
        size_of::<Membership>(),
        size_of::<CacheUse>(),
        size_of::<Memory>(),
        size_of::<Reserved>()
    );
    println!("load\tstep\tmin_ms\tmedian_ms\tp95_ms\tmax_ms\twork\toutcome");
    for l in loads() {
        let intent = Intent {
            monitor: MonitorCpu::Resident,
            requests: l.requests.clone(),
        };
        // Exact claims that fail early never reach the validator otherwise.
        let exact = Allocation {
            monitor: intent.monitor,
            assignments: l
                .requests
                .iter()
                .map(|r| Assignment {
                    holder: r.holder,
                    cores: match &r.cores {
                        Cores::Exact(c) => c.clone(),
                        Cores::Count(_) => vec![],
                    },
                    memory: match &r.memory {
                        Bytes::Exact(m) => m.clone(),
                        Bytes::Size(_) => vec![],
                    },
                    devices: r.devices.clone(),
                    wants: r.wants,
                })
                .collect(),
        };
        let named = exact
            .assignments
            .iter()
            .any(|a| !a.cores.is_empty() || !a.devices.is_empty());
        let mut times = [vec![], vec![], vec![]];
        let mut outcomes = [const { String::new() }; 3];
        let mut spent = [0; 3];
        for _ in 0..runs {
            inputs(&l, &mut |raw| {
                let start = Instant::now();
                let inventory = raw.normalize(&mut |f| panic!("{}: {f}", l.name)).unwrap();
                times[0].push(start.elapsed());
                outcomes[0] = "accepted".into();

                let mut left = budget;
                let start = Instant::now();
                let draft = black_box(propose(&inventory, &intent, &mut left));
                times[1].push(start.elapsed());
                outcomes[1] = words(&draft);
                spent[1] = budget.work - left.work;

                // Without a placement, only what was named exactly can be checked.
                let Some(draft) = draft.ok().or_else(|| named.then(|| exact.clone())) else {
                    return;
                };
                let mut left = budget;
                let start = Instant::now();
                let checked =
                    black_box(draft.validate_within(&inventory, &mut left, |p, _| p.account()));
                times[2].push(start.elapsed());
                outcomes[2] = words(&checked);
                spent[2] = budget.work - left.work;
            });
        }
        let steps = ["normalize", "search", "validate"];
        for (at, ((step, t), o)) in steps.iter().zip(times).zip(&outcomes).enumerate() {
            if !t.is_empty() {
                report(l.name, step, t, spent[at], o);
            }
        }
    }
}
