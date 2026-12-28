// SPDX-License-Identifier: Apache-2.0
//! The model's invariants, each as a function that tests and proofs call.
//!
//! Names follow docs/specifications/partition-models.md, which states each invariant, its
//! bounds and what it does not say about hardware. M are mapping invariants, E
//! exit invariants, L lifecycle invariants.
use crate::authorization::Part;
use crate::exit::{self, Exit, MsrPolicy, MsrScope, Outcome};
use crate::lifecycle::{runs_during, Engine, Input, Partition, Phase, ALL};
use crate::mapping::{Access, Table, GUEST_LIMIT, HOLE};
use openpar_core::{Extent, Holder, ValidatedPlan};

/// L1. A partition record is consistent with itself.
pub fn partition_well_formed(p: &Partition) -> bool {
    let op_fits = match p.op {
        None => true,
        Some(op) => {
            usize::from(op.step) < op.kind.steps().len()
                && p.phase == op.kind.from()
                && p.running == runs_during(op)
                && (p.uncertain == 0 || !observed_or_certain(op))
        }
    };
    let idle_fits = p.op.is_some()
        || match p.phase {
            Phase::Running => p.running,
            Phase::Stopped | Phase::Failed | Phase::Quarantined => !p.running,
        };
    let certain_fits = !matches!(p.phase, Phase::Stopped | Phase::Running) || p.uncertain == 0;
    let quarantine_fits = p.phase != Phase::Quarantined || p.op.is_none();
    op_fits && idle_fits && certain_fits && quarantine_fits && p.uncertain & !ALL == 0
}

/// Whether an operation's partition must have no uncertain resources by now:
/// every operation but recovery starts from a phase that has none, and
/// recovery clears them when it observes. Without this, L1 is true of every
/// reachable state but not inductive (docs/specifications/partition-models.md, section 7).
fn observed_or_certain(op: crate::lifecycle::InFlight) -> bool {
    use crate::lifecycle::{Kind, Step};
    match op.kind {
        Kind::Recover => op.kind.steps()[..usize::from(op.step)].contains(&Step::Observe),
        _ => true,
    }
}

/// L1. Every partition record is consistent, and their number fits.
pub fn well_formed<const N: usize>(e: &Engine<N>) -> bool {
    let n = usize::from(e.n);
    (1..=N.min(16)).contains(&n) && e.parts[..n].iter().all(partition_well_formed)
}

/// The partition an input concerns, if it concerns exactly one: requests,
/// exits, step failures, writes and observations. Ticks, faults and the
/// endpoint concern none in particular.
pub fn concerns(input: &Input) -> Option<Part> {
    match *input {
        Input::Request(r) => Some(r.authorization.part),
        Input::Exit { part, outcome } => (!matches!(outcome, Outcome::Platform(_))).then_some(part),
        Input::Fail(part) | Input::Write { part, .. } | Input::Live { part, .. } => Some(part),
        Input::Tick | Input::Fault { .. } | Input::Endpoint(_) => None,
    }
}

/// L2. Every record other than `part`'s is as it was.
pub fn others_unchanged<const N: usize>(before: &Engine<N>, after: &Engine<N>, part: Part) -> bool {
    let n = usize::from(before.n);
    (0..n).all(|i| i == usize::from(part.0) || before.parts[i] == after.parts[i])
        && before.n == after.n
}

/// L7. Quarantine is final within a plan.
pub fn quarantine_kept(before: &Partition, after: &Partition) -> bool {
    before.phase != Phase::Quarantined || after.phase == Phase::Quarantined
}

/// E2. An exit that guest instructions can cause never reaches the platform.
pub fn exit_stays_local(e: Exit, outcome: Outcome) -> bool {
    !matches!(outcome, Outcome::Platform(_)) || exit::beyond_the_guest(e)
}

/// E4. No register that affects other cores passes through to the hardware.
pub fn msr_table_is_local() -> bool {
    let sorted = exit::MSRS.windows(2).all(|w| w[0].0 < w[1].0);
    let local = exit::MSRS
        .iter()
        .all(|m| m.2 != MsrPolicy::PassThrough || m.1 == MsrScope::Core);
    sorted && local
}

/// Which mapping invariant failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapViolation {
    /// M1: a mapping covers a byte that the holder's claim does not.
    OutsideClaim,
    /// M2: a byte of the claim is not mapped.
    Incomplete,
    /// M3: two mappings of one table overlap, in guest or in host space.
    Overlap,
    /// M4: two partitions map the same host byte.
    Shared,
    /// M5: a mapping reaches the monitor, a reservation or unassigned memory.
    NotOwned,
    /// M6: a guest range enters the hole, passes the limit, is out of order
    /// or is not aligned.
    GuestLayout,
    /// M7: a permission other than the one the kind of resource allows, or a
    /// device grant for a device the partition does not own.
    Permission,
}

/// M1 to M7 for the tables of every partition of a plan, in plan order.
pub fn check_tables(plan: &ValidatedPlan, tables: &[Table]) -> Result<(), MapViolation> {
    use MapViolation::*;
    let granule = plan.inventory().granule();
    for t in tables {
        let claim = plan.claim(t.holder()).ok_or(OutsideClaim)?;
        let inside = |h: Extent| {
            claim
                .memory()
                .iter()
                .any(|e| e.start <= h.start && h.end <= e.end)
        };
        let mut mapped = 0u64;
        for (i, m) in t.maps().iter().enumerate() {
            if !inside(m.host) {
                return Err(OutsideClaim);
            }
            if m.access != Access::RAM {
                return Err(Permission);
            }
            let guest = Extent::new(m.guest, m.guest_end());
            if guest.overlap(HOLE).is_some()
                || m.guest_end() > GUEST_LIMIT
                || !guest.is_valid(granule)
                || !m.host.is_valid(granule)
            {
                return Err(GuestLayout);
            }
            if let Some(next) = t.maps().get(i + 1) {
                if next.guest < m.guest_end() {
                    return Err(GuestLayout);
                }
            }
            for o in &t.maps()[i + 1..] {
                if o.host.overlap(m.host).is_some() {
                    return Err(Overlap);
                }
            }
            mapped += m.host.bytes();
        }
        let claimed: u64 = claim.memory().iter().map(|e| e.bytes()).sum();
        if mapped != claimed {
            return Err(Incomplete);
        }
        for d in t.devices() {
            if claim.devices().binary_search(d).is_err() || t.grant(*d) != Access::DEVICE {
                return Err(Permission);
            }
        }
        for other in plan.claims().iter().filter(|c| c.holder() != t.holder()) {
            let theirs = |h: Extent| other.memory().iter().any(|e| e.overlap(h).is_some());
            if t.maps().iter().any(|m| theirs(m.host)) {
                return Err(if matches!(other.holder(), Holder::Partition(_)) {
                    Shared
                } else {
                    NotOwned
                });
            }
        }
        let reserved = |h: Extent| {
            let inventory = plan.inventory();
            let usable: u64 = inventory
                .memory()
                .iter()
                .filter_map(|m| m.extent.overlap(h))
                .map(|o| o.bytes())
                .sum();
            inventory
                .reserved()
                .iter()
                .any(|r| r.extent.overlap(h).is_some())
                || usable != h.bytes()
        };
        if t.maps().iter().any(|m| reserved(m.host)) {
            return Err(NotOwned);
        }
    }
    for (i, a) in tables.iter().enumerate() {
        for b in &tables[i + 1..] {
            for m in a.maps() {
                if b.maps().iter().any(|o| o.host.overlap(m.host).is_some()) {
                    return Err(Shared);
                }
            }
        }
    }
    Ok(())
}
