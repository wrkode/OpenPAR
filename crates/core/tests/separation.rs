// SPDX-License-Identifier: Apache-2.0
//! Wishes for separate power or failure domains, on two nodes with two cores
//! each.
use openpar_core::*;
use DomainKind::Failure;
use Holder::{Held, Monitor, Partition};

const PAGE: u64 = 4096;

/// Failure domains by resource. What is missing is unknown.
fn check(
    domains: &[(Resource, Domain)],
    claims: &[(Holder, &[u32], &[u64], bool)],
) -> Vec<&'static str> {
    let mut cpus: Vec<_> = (0..4)
        .map(|n| Cpu {
            id: CpuId(n),
            core: CoreId(n),
            node: NodeId(n / 2),
            kind: CoreKind::Uniform,
            ..Cpu::default()
        })
        .collect();
    let mut memory = [0, 1].map(|n: u32| Memory {
        extent: Extent::new(u64::from(n) * 8 * PAGE, u64::from(n + 1) * 8 * PAGE),
        node: NodeId(n),
    });
    let mut rows: Vec<_> = domains
        .iter()
        .map(|&(resource, domain)| Membership {
            kind: Failure,
            resource,
            domain,
            basis: Basis::Reported,
        })
        .collect();
    let mut by_domain = rows.clone();
    let mut nodes = [NodeId(0), NodeId(1)];
    let mut core_table = [Core::default(); 4];
    let inventory = RawInventory {
        platform: "p",
        granule: PAGE,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        memberships: &mut rows,
        by_domain: &mut by_domain,
        pci: Completeness::Complete,
        ..RawInventory::default()
    }
    .normalize(&mut |f| panic!("{f}"));
    let inventory = inventory.unwrap();
    let mut parts: Vec<_> = claims
        .iter()
        .map(|(_, cores, pages, _)| {
            let cores: Vec<_> = cores.iter().map(|&c| CoreId(c)).collect();
            let page = |&p: &u64| Extent::new(p * PAGE, (p + 1) * PAGE);
            (cores, pages.iter().map(page).collect::<Vec<_>>())
        })
        .collect();
    let mut all: Vec<_> = claims
        .iter()
        .zip(&mut parts)
        .map(|(&(holder, _, _, separate_failure), (cores, memory))| {
            let wants = Wants {
                separate_failure,
                ..Wants::default()
            };
            Claim::new(holder, cores, memory, &mut [], wants)
        })
        .collect();
    let monitor = claims.iter().find(|c| c.0 == Monitor).unwrap();
    let monitor = if monitor.1.is_empty() {
        MonitorCpu::Resident
    } else {
        MonitorCpu::Dedicated
    };
    let mut found = vec![];
    Plan::new(monitor, &mut all).validate(
        &inventory,
        &mut vec![None; inventory.origins_needed()],
        &mut |f| found.push(f.code()),
    );
    found
}
fn core(n: u32, label: u64) -> (Resource, Domain) {
    (Resource::Core(CoreId(n)), Domain::Label(label))
}
fn node(n: u32, label: u64) -> (Resource, Domain) {
    (Resource::Node(NodeId(n)), Domain::Label(label))
}
const MONITOR: (Holder, &[u32], &[u64], bool) = (Monitor, &[], &[7], false);

#[test]
fn a_peer_about_which_nothing_is_known_is_not_separate() {
    let mut known = vec![core(0, 1), node(0, 2), core(2, 3), node(1, 4)];
    let plan: &[(Holder, &[u32], &[u64], bool)] = &[
        MONITOR,
        (Partition(1), &[0], &[0], true),
        (Partition(2), &[2], &[8], false),
    ];
    assert!(check(&known, plan).is_empty());
    for gone in [core(2, 3), node(1, 4)] {
        let mut some = known.clone();
        some.retain(|d| *d != gone);
        assert_eq!(check(&some, plan), ["E_DOMAIN_UNKNOWN"], "{gone:?}");
    }
    known[2].1 = Domain::Unisolated;
    assert_eq!(check(&known, plan), ["E_DOMAIN_UNISOLATED"]);
    // Nobody asks, so nobody has to know.
    let calm: &[(Holder, &[u32], &[u64], bool)] = &[
        MONITOR,
        (Partition(1), &[0], &[0], false),
        (Partition(2), &[2], &[8], false),
    ];
    assert!(check(&[], calm).is_empty());
}
#[test]
fn whoever_runs_on_a_node_depends_on_it() {
    let known = [core(0, 1), core(1, 2), core(2, 5), node(0, 3), node(1, 4)];
    let plan = |peer: &'static [u32]| -> Vec<(Holder, &'static [u32], &'static [u64], bool)> {
        vec![
            MONITOR,
            (Partition(1), &[0], &[0], true),
            (Partition(2), peer, &[8], false),
        ]
    };
    assert!(check(&known, &plan(&[2])).is_empty());
    assert_eq!(check(&known, &plan(&[1])), ["E_DOMAIN_SPLIT"]);
}
#[test]
fn only_partitions_can_ask_for_separation() {
    let known = [core(0, 1), core(1, 1), node(0, 2)];
    for holder in [Monitor, Held(1)] {
        let mut plan: Vec<(Holder, &[u32], &[u64], bool)> = vec![
            (Monitor, &[], &[7], false),
            (Partition(1), &[1], &[0], false),
        ];
        if holder == Monitor {
            plan[0].3 = true;
        } else {
            plan.push((holder, &[0], &[], true));
        }
        assert_eq!(check(&known, &plan), ["E_SEPARATION_NOT_APPLICABLE"]);
    }
}
