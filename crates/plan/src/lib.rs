// SPDX-License-Identifier: Apache-2.0
//! Deterministic allocation of cores and memory.
//!
//! The same inventory and requests give the same result whatever order they
//! arrive in. The allocator is not trusted: every result goes through the
//! checks in `openpar-core` before it is returned.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
mod identity;
pub use identity::{
    evidence_digest, inventory_digest, layered_identity, plan_digest, policy_digest, rules_digest,
    Document, Identity, Image, Layered,
};

use alloc::{collections::BTreeMap, vec::Vec};
use openpar_core::{
    self as model, check_ownership, Budget, Claim, Core, CoreId, CoreKind, Domain, Extent, Finding,
    Holder, Inventory, Locality, Memory, MonitorCpu, NodeId, PciAddress, Plan, Resource,
    ValidatedPlan, Wants,
};

/// Reasons to keep for one answer. Hostile input must not exhaust memory.
pub const MAX_REASONS: usize = 1_000;

/// Keeps the first reasons, which are the same ones on every run. One more than
/// the limit is kept, so that the caller can tell that some are missing.
pub fn keep<T>(reasons: &mut Vec<T>, reason: T) {
    if reasons.len() <= MAX_REASONS {
        reasons.push(reason);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cores {
    Exact(Vec<CoreId>),
    Count(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bytes {
    Exact(Vec<Extent>),
    Size(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub holder: Holder,
    pub cores: Cores,
    pub memory: Bytes,
    /// Devices are always named. Choosing one needs knowledge that the model
    /// does not have.
    pub devices: Vec<PciAddress>,
    pub wants: Wants,
}

impl Request {
    /// Cores and bytes that are left for the planner to choose.
    fn open(&self) -> (u64, u64) {
        let cores = match self.cores {
            Cores::Count(n) => n,
            Cores::Exact(_) => 0,
        };
        let bytes = match self.memory {
            Bytes::Size(n) => n,
            Bytes::Exact(_) => 0,
        };
        (cores, bytes)
    }
}

/// What an operator wants. Nothing here is a default: the monitor is a request
/// like any other, and where it runs has to be stated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub monitor: MonitorCpu,
    pub requests: Vec<Request>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub holder: Holder,
    pub cores: Vec<CoreId>,
    pub memory: Vec<Extent>,
    pub devices: Vec<PciAddress>,
    pub wants: Wants,
}

/// Exact placements, sorted by holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub monitor: MonitorCpu,
    pub assignments: Vec<Assignment>,
}

impl Allocation {
    /// Runs the core checks and hands the validated plan to `then`.
    pub fn validate<R>(
        &self,
        inventory: &Inventory,
        then: impl FnOnce(ValidatedPlan) -> R,
    ) -> Result<R, Vec<Finding>> {
        self.validate_within(inventory, &mut Budget::default(), |plan, _| then(plan))
    }
    /// Hands over what is left of the budget together with the plan.
    pub fn validate_within<R>(
        &self,
        inventory: &Inventory,
        budget: &mut Budget,
        then: impl FnOnce(ValidatedPlan, &mut Budget) -> R,
    ) -> Result<R, Vec<Finding>> {
        let mut copy = self.assignments.clone();
        let mut claims: Vec<Claim> = copy.iter_mut().map(claim).collect();
        let plan = Plan::new(self.monitor, &mut claims);
        let mut findings = Vec::new();
        let mut scratch = alloc::vec![None; inventory.origins_needed()];
        match plan.validate_within(inventory, budget, &mut scratch, &mut |f| findings.push(f)) {
            Some(valid) => Ok(then(valid, budget)),
            None => Err(findings),
        }
    }
}

fn claim(a: &mut Assignment) -> Claim<'_> {
    Claim::new(
        a.holder,
        &mut a.cores,
        &mut a.memory,
        &mut a.devices,
        a.wants,
    )
}

/// Places every request or explains why not.
///
/// Exact requests are taken first. The rest follow in the order fixed node,
/// single node, anywhere, and by holder within each group. Each takes the
/// lowest-numbered resources that fit, by node and then by identifier or
/// address, and prefers one contiguous extent.
///
/// A refusal says whether it is proven. Before the search, demand and supply are
/// added up, which can prove that no placement exists. The search itself is
/// greedy. If it fails, the category is `NoPlacementFound`, and a placement may
/// exist all the same. Wishes for separate power or failure domains are checked
/// but do not guide the search. Use exact requests to override it.
pub fn allocate(inventory: &Inventory, intent: &Intent) -> Result<Allocation, Vec<Finding>> {
    allocate_within(inventory, intent, &mut Budget::default())
}

/// Like [`allocate`], with a budget that the search and the checks share.
pub fn allocate_within(
    inventory: &Inventory,
    intent: &Intent,
    budget: &mut Budget,
) -> Result<Allocation, Vec<Finding>> {
    let draft = propose(inventory, intent, budget)?;
    // Return what the checks saw, so equivalent requests give equal results.
    draft
        .validate_within(inventory, budget, |plan, _| Allocation {
            monitor: plan.monitor(),
            assignments: plan
                .claims()
                .iter()
                .map(|c| Assignment {
                    holder: c.holder(),
                    cores: c.cores().to_vec(),
                    memory: join(c.memory()),
                    devices: c.devices().to_vec(),
                    wants: *c.wants(),
                })
                .collect(),
        })
        .map_err(|found| weigh(inventory, found))
}

/// The search alone, without the final checks. Only [`allocate`] gives an
/// answer. This is separate so that its cost can be measured.
pub fn propose(
    inventory: &Inventory,
    intent: &Intent,
    budget: &mut Budget,
) -> Result<Allocation, Vec<Finding>> {
    let mut requests: Vec<&Request> = intent.requests.iter().collect();
    requests.sort_by_key(|r| r.holder);
    let mut findings = Vec::new();
    for pair in requests.windows(2) {
        let holder = pair[1].holder;
        if pair[0].holder == holder {
            keep(&mut findings, Finding::HolderDuplicate { holder });
        }
    }
    for r in &requests {
        let holder = r.holder;
        match r.memory {
            Bytes::Size(bytes) if bytes == 0 || bytes % inventory.granule() != 0 => {
                keep(&mut findings, Finding::SizeInvalid { holder, bytes });
            }
            _ => {}
        }
        if r.cores == Cores::Count(0) {
            keep(&mut findings, Finding::CoresNotClaimed { holder });
        }
    }

    let mut assignments: Vec<Assignment> = requests
        .iter()
        .map(|r| Assignment {
            holder: r.holder,
            cores: match &r.cores {
                Cores::Exact(cores) => cores.clone(),
                Cores::Count(_) => Vec::new(),
            },
            memory: match &r.memory {
                Bytes::Exact(memory) => memory.clone(),
                Bytes::Size(_) => Vec::new(),
            },
            devices: r.devices.clone(),
            wants: r.wants,
        })
        .collect();
    {
        let mut copy = assignments.clone();
        let mut claims: Vec<Claim> = copy.iter_mut().map(claim).collect();
        claims.sort_unstable();
        let mut scratch = alloc::vec![None; inventory.origins_needed()];
        check_ownership(inventory, &claims, budget, &mut scratch, &mut |f| {
            findings.push(f)
        });
    }
    if !findings.is_empty() {
        return Err(findings);
    }

    // Each request may walk over everything that is free, and every exact extent
    // is cut out of it.
    let exact: usize = assignments.iter().map(|a| a.memory.len()).sum();
    let extents = inventory.memory().len() + inventory.reserved().len();
    let walk = inventory.cores().len() + inventory.nodes().len() + extents + exact;
    let cuts = (extents + exact).saturating_mul(exact + extents);
    let steps = walk.saturating_mul(requests.len()).saturating_add(cuts);
    if !budget.take(u64::try_from(steps).unwrap_or(u64::MAX)) {
        return Err(Vec::from([Finding::BudgetExhausted]));
    }
    let mut pool = Pool::new(inventory, &assignments);
    // An exact half of a single-node request already fixes its node, so it
    // goes with the requests that name one.
    let pinned: Vec<Option<NodeId>> = assignments.iter().map(|a| home(inventory, a)).collect();
    let proven = pool.shortages(&requests, &pinned);
    if !proven.is_empty() {
        return Err(proven);
    }
    let mut order: Vec<usize> = (0..requests.len()).collect();
    order.sort_by_key(|&i| match (requests[i].wants.locality, pinned[i]) {
        (Locality::Node(_), _) | (Locality::SingleNode, Some(_)) => 0,
        (Locality::SingleNode, None) => 1,
        (Locality::Any, _) => 2,
    });
    for i in order {
        match pool.place(requests[i], pinned[i]) {
            Ok((cores, memory)) => {
                assignments[i].cores.extend(cores);
                assignments[i].memory.extend(memory);
                assignments[i].cores.sort_unstable();
                assignments[i].memory.sort_unstable();
            }
            Err(finding) => return Err(Vec::from([finding])),
        }
    }
    Ok(Allocation {
        monitor: intent.monitor,
        assignments,
    })
}

/// The planner chose these resources without a look at their domains. That the
/// choice failed proves nothing, unless everything that could have been chosen
/// instead is in the same state.
fn weigh(inventory: &Inventory, found: Vec<Finding>) -> Vec<Finding> {
    // For each kind: whether all cores, and all nodes with memory, are alike.
    let alike = |kind| {
        let state = |r| -> Option<Domain> { inventory.membership(kind, r).map(|m| m.domain) };
        let cores = inventory.cores().windows(2);
        let nodes = inventory.memory().windows(2);
        let core = |c: &Core| state(Resource::Core(c.id));
        let node = |m: &Memory| state(Resource::Node(m.node));
        (
            cores.into_iter().all(|p| core(&p[0]) == core(&p[1])),
            nodes.into_iter().all(|p| node(&p[0]) == node(&p[1])),
        )
    };
    let mut known: BTreeMap<_, (bool, bool)> = BTreeMap::new();
    let mut one = |found| {
        let (holder, resource, kind, other) = match found {
            Finding::DomainSplit {
                holder,
                resource,
                kind,
                other,
                ..
            } => (holder, resource, kind, Some(other)),
            Finding::DomainUnknown {
                holder,
                resource,
                kind,
            }
            | Finding::DomainUnisolated {
                holder,
                resource,
                kind,
            } => (holder, resource, kind, None),
            _ => return found,
        };
        let (cores, nodes) = *known.entry(kind).or_insert_with(|| alike(kind));
        let stuck = |resource| match resource {
            // Always named by the request.
            Resource::Device(_) => true,
            Resource::Core(_) => cores,
            Resource::Node(_) => nodes,
        };
        if stuck(resource) && other.is_none_or(stuck) {
            found
        } else {
            Finding::SeparationNotFound {
                holder,
                resource,
                kind,
            }
        }
    };
    found.into_iter().map(&mut one).collect()
}

/// Joins touching extents. Empty and reversed ones are left alone, so that
/// checks still see them.
pub(crate) fn join(sorted: &[Extent]) -> Vec<Extent> {
    let mut joined: Vec<Extent> = Vec::new();
    for &e in sorted {
        match joined.last_mut() {
            Some(last) if last.end == e.start && last.start < last.end && e.start < e.end => {
                last.end = e.end;
            }
            _ => joined.push(e),
        }
    }
    joined
}

/// The node of the first resource that was named exactly.
fn home(inventory: &Inventory, a: &Assignment) -> Option<NodeId> {
    let cores = a.cores.iter().filter_map(|&c| inventory.core(c));
    let memory = a.memory.iter().flat_map(|e| {
        let touched = |m: &&Memory| m.extent.overlap(*e).is_some();
        inventory.memory().iter().filter(touched)
    });
    cores.map(|c| c.node).chain(memory.map(|m| m.node)).next()
}

#[derive(Clone, Copy)]
struct Free {
    node: NodeId,
    /// By kind of core, in the order of the enumeration.
    cores: [u64; 4],
    bytes: u64,
}

impl Free {
    /// Cores that are, or might be, of this kind.
    fn at_most(&self, kind: Option<CoreKind>) -> u64 {
        match kind {
            None | Some(CoreKind::Unknown) => self.cores(kind),
            Some(_) => self.cores(kind) + self.cores(Some(CoreKind::Unknown)),
        }
    }
    fn cores(&self, kind: Option<CoreKind>) -> u64 {
        kind.map_or(self.cores.iter().sum(), |k| self.cores[k as usize])
    }
}

/// Resources that no request has taken yet.
struct Pool {
    cores: Vec<Core>,
    memory: Vec<Memory>,
    /// What is free on each node, sorted by node.
    free: Vec<Free>,
}

impl Pool {
    fn new(inventory: &Inventory, taken: &[Assignment]) -> Self {
        let mut named: Vec<CoreId> = taken.iter().flat_map(|a| a.cores.iter().copied()).collect();
        named.sort_unstable();
        let mut cores: Vec<Core> = inventory
            .cores()
            .iter()
            .filter(|c| named.binary_search(&c.id).is_err())
            .copied()
            .collect();
        cores.sort_by_key(|c| (c.node, c.id));
        let mut memory = Vec::new();
        inventory.available(&mut |m| memory.push(m));
        for used in taken.iter().flat_map(|a| &a.memory) {
            memory = memory.iter().flat_map(|m| cut(*m, *used)).collect();
        }
        let mut pool = Self {
            cores,
            memory,
            free: inventory
                .nodes()
                .iter()
                .map(|&node| Free {
                    node,
                    cores: [0; 4],
                    bytes: 0,
                })
                .collect(),
        };
        for i in 0..pool.cores.len() {
            let c = pool.cores[i];
            pool.adjust(c.node, |f| f.cores[c.kind as usize] += 1);
        }
        for i in 0..pool.memory.len() {
            let m = pool.memory[i];
            pool.adjust(m.node, |f| f.bytes += m.extent.bytes());
        }
        pool
    }

    fn adjust(&mut self, node: NodeId, change: impl FnOnce(&mut Free)) {
        if let Ok(at) = self.free.binary_search_by_key(&node, |f| f.node) {
            change(&mut self.free[at]);
        }
    }

    fn free(&self, on: Option<NodeId>, kind: Option<CoreKind>) -> (u64, u64) {
        self.free
            .iter()
            .filter(|f| on.is_none_or(|n| n == f.node))
            .fold((0, 0), |sum, f| (sum.0 + f.cores(kind), sum.1 + f.bytes))
    }

    /// What can be shown to be impossible by adding up. Every request counts
    /// towards each part of the machine that it cannot leave. An empty answer
    /// does not mean that everything fits.
    fn shortages(&self, requests: &[&Request], pinned: &[Option<NodeId>]) -> Vec<Finding> {
        let mut demand: BTreeMap<model::Pool, (u64, u64)> = BTreeMap::new();
        let mut found = Vec::new();
        for (r, pinned) in requests.iter().zip(pinned) {
            let (cores, bytes) = r.open();
            let node = match r.wants.locality {
                Locality::Any => None,
                Locality::Node(n) => Some(n),
                Locality::SingleNode => *pinned,
            };
            let mut add = |node, kind, bytes| {
                let sum = demand.entry(model::Pool { node, kind }).or_default();
                sum.0 = sum.0.saturating_add(cores);
                sum.1 = sum.1.saturating_add(bytes);
            };
            add(None, None, bytes);
            if node.is_some() {
                add(node, None, bytes);
            }
            if let kind @ Some(_) = r.wants.core_kind {
                add(None, kind, 0);
                if node.is_some() {
                    add(node, kind, 0);
                }
            }
            let kind = r.wants.core_kind;
            let large = |f: &Free| cores <= f.at_most(kind) && bytes <= f.bytes;
            if r.wants.locality == Locality::SingleNode
                && pinned.is_none()
                && !self.free.iter().any(large)
            {
                let holder = r.holder;
                keep(
                    &mut found,
                    Finding::NoNodeLargeEnough {
                        holder,
                        cores,
                        bytes,
                    },
                );
            }
        }
        for (pool, (cores, bytes)) in demand {
            let nodes = self
                .free
                .iter()
                .filter(|f| pool.node.is_none_or(|n| n == f.node));
            let has = nodes.fold((0, 0), |sum, f| {
                (sum.0 + f.at_most(pool.kind), sum.1 + f.bytes)
            });
            if cores > has.0 {
                let (wanted, available) = (cores, has.0);
                keep(
                    &mut found,
                    Finding::CoresExhausted {
                        pool,
                        wanted,
                        available,
                    },
                );
            }
            if bytes > has.1 {
                let (wanted, available) = (bytes, has.1);
                keep(
                    &mut found,
                    Finding::MemoryExhausted {
                        pool,
                        wanted,
                        available,
                    },
                );
            }
        }
        found
    }

    fn place(
        &mut self,
        request: &Request,
        pinned: Option<NodeId>,
    ) -> Result<(Vec<CoreId>, Vec<Extent>), Finding> {
        let holder = request.holder;
        let (count, bytes) = request.open();
        let kind = request.wants.core_kind;
        let on = match request.wants.locality {
            Locality::Any => None,
            Locality::Node(node) => Some(node),
            Locality::SingleNode => {
                let fits = |f: &&Free| {
                    pinned.is_none_or(|p| p == f.node) && count <= f.cores(kind) && bytes <= f.bytes
                };
                let Some(found) = self.free.iter().find(fits) else {
                    return Err(Finding::NoNodeFits {
                        holder,
                        cores: count,
                        bytes,
                    });
                };
                Some(found.node)
            }
        };
        let free = self.free(on, kind);
        if count > free.0 || bytes > free.1 {
            return Err(Finding::PlacementNotFound {
                holder,
                cores: count,
                bytes,
            });
        }
        Ok((
            self.take_cores(on, kind, count),
            self.take_memory(on, bytes),
        ))
    }

    fn take_cores(
        &mut self,
        on: Option<NodeId>,
        kind: Option<CoreKind>,
        count: u64,
    ) -> Vec<CoreId> {
        let mut taken: Vec<Core> = Vec::new();
        self.cores.retain(|c| {
            let take = (taken.len() as u64) < count
                && on.is_none_or(|n| n == c.node)
                && kind.is_none_or(|k| k == c.kind);
            if take {
                taken.push(*c);
            }
            !take
        });
        for c in &taken {
            self.adjust(c.node, |f| f.cores[c.kind as usize] -= 1);
        }
        taken.iter().map(|c| c.id).collect()
    }

    fn take_memory(&mut self, on: Option<NodeId>, mut bytes: u64) -> Vec<Extent> {
        let here = |m: &Memory| on.is_none_or(|n| n == m.node);
        let whole = self
            .memory
            .iter()
            .position(|m| here(m) && m.extent.bytes() >= bytes);
        let mut taken: Vec<Memory> = Vec::new();
        for (i, m) in self.memory.iter_mut().enumerate() {
            if bytes == 0 || !here(m) || whole.is_some_and(|w| w != i) {
                continue;
            }
            let part = bytes.min(m.extent.bytes());
            let end = m.extent.start + part;
            taken.push(Memory {
                extent: Extent::new(m.extent.start, end),
                node: m.node,
            });
            m.extent.start = end;
            bytes -= part;
        }
        self.memory.retain(|m| m.extent.bytes() > 0);
        for m in &taken {
            self.adjust(m.node, |f| f.bytes -= m.extent.bytes());
        }
        taken.iter().map(|m| m.extent).collect()
    }
}

/// What is left of `m` after removing `used`.
fn cut(m: Memory, used: Extent) -> impl Iterator<Item = Memory> {
    let (from, to) = (m.extent.start, m.extent.end);
    let parts = if m.extent.overlap(used).is_some() {
        [Extent::new(from, used.start), Extent::new(used.end, to)]
    } else {
        [m.extent, Extent::default()]
    };
    parts
        .into_iter()
        .filter(|e| e.start < e.end)
        .map(move |extent| Memory {
            extent,
            node: m.node,
        })
}
