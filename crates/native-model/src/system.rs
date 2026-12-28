// SPDX-License-Identifier: Apache-2.0
//! The models composed over one validated plan: mappings built at bootstrap,
//! exits decoded and handled against the exiting partition's own table,
//! faults scoped from the plan's domains, lifecycle in the engine, and reports
//! kept per partition.
//!
//! Bootstrap is atomic (docs/specifications/partition-operations.md, rule 6): either every partition's table is
//! built and the engine exists, or the caller gets an error and nothing.
use crate::authorization::{BootId, Part, PlanId};
use crate::exit::{self, Outcome, RawExit};
use crate::lifecycle::{Engine, Event, Input, Response};
use crate::mapping::{self, MapError, Mapping, Table};
use crate::scope::{self, Affected, Scope};
use openpar_core::ValidatedPlan;

/// Reports kept for each partition, and for the platform, `L` of each. A full
/// log drops its oldest report and counts it. One partition's reports can
/// never push out another's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logs<const N: usize, const L: usize> {
    parts: [Ring<L>; N],
    platform: Ring<L>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring<const L: usize> {
    items: [Option<Event>; L],
    next: usize,
    /// Reports dropped because the log was full.
    pub lost: u64,
    /// Reports ever made.
    pub made: u64,
}

impl<const L: usize> Default for Ring<L> {
    fn default() -> Self {
        Self {
            items: [None; L],
            next: 0,
            lost: 0,
            made: 0,
        }
    }
}

impl<const L: usize> Ring<L> {
    fn push(&mut self, e: Event) {
        if L == 0 {
            self.lost += 1;
            self.made += 1;
            return;
        }
        if self.items[self.next].is_some() {
            self.lost += 1;
        }
        self.items[self.next] = Some(e);
        self.next = (self.next + 1) % L;
        self.made += 1;
    }
    /// Oldest first.
    pub fn events(&self) -> impl Iterator<Item = Event> + '_ {
        let (a, b) = self.items.split_at(self.next);
        b.iter().chain(a).flatten().copied()
    }
}

impl<const N: usize, const L: usize> Default for Logs<N, L> {
    fn default() -> Self {
        Self {
            parts: [Ring::default(); N],
            platform: Ring::default(),
        }
    }
}

impl<const N: usize, const L: usize> Logs<N, L> {
    pub fn part(&self, p: Part) -> Option<&Ring<L>> {
        self.parts.get(usize::from(p.0))
    }
    pub fn platform(&self) -> &Ring<L> {
        &self.platform
    }
    fn record(&mut self, e: Event) {
        let part = match e {
            Event::Completed { part, .. }
            | Event::Refused { part, .. }
            | Event::StepFailed { part, .. }
            | Event::Interrupted { part, .. }
            | Event::Failed { part }
            | Event::Quarantined { part }
            | Event::Defect { part } => Some(part),
            Event::Escalated => None,
        };
        match part.and_then(|p| self.parts.get_mut(usize::from(p.0))) {
            Some(ring) => ring.push(e),
            None => self.platform.push(e),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    /// More partitions than the model holds.
    TooMany,
    Map(MapError),
}

/// A machine divided by one plan, as the model sees it.
pub struct System<'t, 'i, const N: usize, const L: usize> {
    plan: ValidatedPlan<'i>,
    tables: [Option<Table<'t, 'i>>; N],
    engine: Engine<N>,
    logs: Logs<N, L>,
}

impl<'t, 'i, const N: usize, const L: usize> System<'t, 'i, N, L> {
    /// Builds every table from `buffer`, then the engine. All or nothing.
    pub fn bootstrap(
        plan: ValidatedPlan<'i>,
        id: PlanId,
        boot: BootId,
        buffer: &'t mut [Mapping],
    ) -> Result<Self, BootstrapError> {
        let n = plan.partitions().count();
        let engine = Engine::new(n, id, boot).ok_or(BootstrapError::TooMany)?;
        let mut tables = [None; N];
        let mut rest = buffer;
        for (i, claim) in plan.partitions().enumerate() {
            let needed = mapping::entries(&plan, claim.holder())
                .ok_or(BootstrapError::Map(MapError::GuestSpace))?;
            if needed > rest.len() {
                return Err(BootstrapError::Map(MapError::Capacity { needed }));
            }
            let (mine, after) = rest.split_at_mut(needed);
            rest = after;
            tables[i] =
                Some(mapping::map(&plan, claim.holder(), mine).map_err(BootstrapError::Map)?);
        }
        Ok(Self {
            plan,
            tables,
            engine,
            logs: Logs::default(),
        })
    }
    pub fn plan(&self) -> ValidatedPlan<'i> {
        self.plan
    }
    pub fn engine(&self) -> &Engine<N> {
        &self.engine
    }
    pub fn logs(&self) -> &Logs<N, L> {
        &self.logs
    }
    pub fn table(&self, p: Part) -> Option<&Table<'t, 'i>> {
        self.tables.get(usize::from(p.0))?.as_ref()
    }
    pub fn apply(&mut self, input: Input) -> Response {
        let logs = &mut self.logs;
        self.engine.apply(input, &mut |e| logs.record(e)).0
    }
    /// Decodes and handles an exit against the partition's own table, then lets
    /// the engine act on the outcome.
    pub fn exit(&mut self, part: Part, raw: RawExit) -> (Outcome, Response) {
        let Some(table) = self.table(part) else {
            return (Outcome::Resume, Response::Ignored);
        };
        let outcome = exit::handle(exit::decode(raw), table);
        (outcome, self.apply(Input::Exit { part, outcome }))
    }
    /// Scopes a hardware failure from the plan's domains, then acts on it.
    pub fn fault(&mut self, affected: Affected, uncertain: u8) -> Scope {
        let scope = scope::of(&self.plan, affected);
        self.apply(Input::Fault { scope, uncertain });
        scope
    }
}
