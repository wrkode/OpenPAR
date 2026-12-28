// SPDX-License-Identifier: Apache-2.0
//! Exhaustive checks of the normalization of domains, within small bounds.
//!
//! Every membership row is drawn from 120 values: four resources (two cores,
//! two devices), both a kind that applies and one that does not, unknown,
//! unisolated and three labels, and every basis. Every multiset of three rows
//! is tried, and for the comparison with the reference every sequence: about
//! 1.7 million inputs. Within these bounds this is complete, with the real
//! sort of the standard library. Outside them nothing is shown.
use crate::domain::normalize;
use crate::{Basis, CoreId, Domain, DomainKind, Finding, Membership, PciAddress, Resource};

const RESOURCES: [Resource; 4] = [
    Resource::Core(CoreId(0)),
    Resource::Core(CoreId(1)),
    Resource::Device(PciAddress::new(0, 0, 1, 0)),
    Resource::Device(PciAddress::new(0, 0, 2, 0)),
];

fn values() -> Vec<Membership> {
    let mut all = Vec::new();
    for resource in RESOURCES {
        for kind in [DomainKind::Dma, DomainKind::Power] {
            for domain in [
                Domain::Unknown,
                Domain::Unisolated,
                Domain::Label(2),
                Domain::Label(3),
                Domain::Label(4),
            ] {
                for basis in [Basis::Inferred, Basis::Reported, Basis::Observed] {
                    all.push(Membership {
                        kind,
                        resource,
                        domain,
                        basis,
                    });
                }
            }
        }
    }
    all
}

/// Every multiset of three rows, once, in sorted order.
fn multisets(all: &[Membership], mut each: impl FnMut([Membership; 3])) {
    for i in 0..all.len() {
        for j in i..all.len() {
            for k in j..all.len() {
                each([all[i], all[j], all[k]]);
            }
        }
    }
}

struct Outcome {
    rows: Vec<Membership>,
    reports: Vec<Finding>,
    /// Pairs reported as contradictory, without repetition.
    contradicted: Vec<(DomainKind, Resource)>,
}

fn run(mut rows: [Membership; 3]) -> Outcome {
    let mut scratch = [Membership::default(); 3];
    let mut reports = Vec::new();
    let kept = normalize(&mut rows, &mut scratch, &|_| true, &mut |f| reports.push(f));
    let mut contradicted: Vec<_> = reports
        .iter()
        .filter_map(|f| match *f {
            Finding::DomainContradictory { kind, resource } => Some((kind, resource)),
            _ => None,
        })
        .collect();
    contradicted.sort_unstable();
    contradicted.dedup();
    Outcome {
        rows: rows[..kept].to_vec(),
        reports,
        contradicted,
    }
}

/// The definition, written for clarity. For each (kind, resource): rows that
/// say unknown are ignored; the lowest remaining domain wins, with the
/// strongest basis given for it; any other domain is a contradiction. A label
/// becomes the lowest resource that kept the same label in the same kind.
fn reference(rows: &[Membership]) -> (Vec<Membership>, Vec<(DomainKind, Resource)>) {
    let same = |a: &Membership, b: &Membership| (a.kind, a.resource) == (b.kind, b.resource);
    let mut out = Vec::new();
    let mut contradicted = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        // Each pair once, at its first row, whatever that row says.
        if rows[..i].iter().any(|e| same(e, r)) {
            continue;
        }
        let known: Vec<_> = rows
            .iter()
            .filter(|o| same(o, r) && o.domain != Domain::Unknown)
            .collect();
        let Some(domain) = known.iter().map(|o| o.domain).min() else {
            continue;
        };
        let basis = known.iter().filter(|o| o.domain == domain).map(|o| o.basis);
        if known.iter().any(|o| o.domain != domain) {
            contradicted.push((r.kind, r.resource));
        }
        out.push(Membership {
            domain,
            basis: basis.max().unwrap(),
            ..*r
        });
    }
    let chosen = out.clone();
    for m in out.iter_mut() {
        if let Domain::Label(_) = m.domain {
            let peers = chosen
                .iter()
                .filter(|o| o.kind == m.kind && o.domain == m.domain);
            m.domain = Domain::Led(peers.map(|o| o.resource).min().unwrap());
        }
    }
    out.sort();
    contradicted.sort();
    (out, contradicted)
}

#[test]
fn domains_match_the_reference_for_every_sequence() {
    let all = values();
    let mut tried = 0;
    for a in &all {
        for b in &all {
            for c in &all {
                let rows = [*a, *b, *c];
                let got = run(rows);
                let (want, contradicted) = reference(&rows);
                assert_eq!(got.rows, want, "{rows:?}");
                assert_eq!(got.contradicted, contradicted, "{rows:?}");
                tried += 1;
            }
        }
    }
    assert_eq!(tried, 120 * 120 * 120);
}

#[test]
fn domain_order_does_not_matter() {
    const ORDERS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    multisets(&values(), |rows| {
        let first = run(rows);
        for order in &ORDERS[1..] {
            let other = run(order.map(|i| rows[i]));
            assert_eq!(first.rows, other.rows, "{rows:?}");
            assert_eq!(first.reports, other.reports, "{rows:?}");
        }
    });
}

/// Label numbers group rows and mean nothing else. Another numbering that
/// keeps the groups apart, also one that wraps around, contradicts the same
/// pairs, and without a contradiction gives the same result. With one, which
/// label is kept depends on their order, but such an input is refused.
#[test]
fn labels_mean_nothing() {
    multisets(&values(), |rows| {
        let first = run(rows);
        for offset in [1, 1 << 40, u64::MAX - 2, u64::MAX] {
            let renamed = rows.map(|r| match r.domain {
                Domain::Label(l) => Membership {
                    domain: Domain::Label(l.wrapping_add(offset)),
                    ..r
                },
                _ => r,
            });
            let other = run(renamed);
            assert_eq!(first.contradicted, other.contradicted, "{rows:?}");
            if first.reports.is_empty() {
                assert_eq!(first.rows, other.rows, "{rows:?}");
            }
        }
    });
}

/// An accepted result, written back with labels, normalizes to itself and
/// reports nothing.
#[test]
fn normalizing_twice_changes_nothing() {
    let code = |r: Resource| RESOURCES.iter().position(|x| *x == r).unwrap() as u64;
    let mut accepted = 0;
    multisets(&values(), |rows| {
        let once = run(rows);
        if !once.reports.is_empty() {
            return;
        }
        accepted += 1;
        // Rows past the result say unknown, which the normalization drops.
        let blank = Membership {
            kind: DomainKind::Power,
            ..Membership::default()
        };
        let mut again = [blank; 3];
        for (to, from) in again.iter_mut().zip(&once.rows) {
            let domain = match from.domain {
                Domain::Led(first) => Domain::Label(code(first)),
                other => other,
            };
            *to = Membership { domain, ..*from };
        }
        let twice = run(again);
        assert!(twice.reports.is_empty(), "{rows:?}");
        assert_eq!(twice.rows, once.rows, "{rows:?}");
    });
    assert!(accepted > 0);
}
