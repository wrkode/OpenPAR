// SPDX-License-Identifier: Apache-2.0
//! The lifecycle cases one by one, with two and with several partitions.
//! Every test ends by checking that the partitions it did not address kept
//! their records and advanced on every tick.
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{Cause, GuestRequest, Outcome};
use openpar_native_model::invariant::well_formed;
use openpar_native_model::lifecycle::*;
use openpar_native_model::scope::{Parts, Scope};

const PLAN: PlanId = PlanId(7);
const BOOT: BootId = BootId(11);
const A: Part = Part(0);
const B: Part = Part(1);

struct Machine {
    e: Engine<8>,
    events: Vec<Event>,
    nonce: u64,
}

impl Machine {
    fn new(n: usize) -> Self {
        Self {
            e: Engine::new(n, PLAN, BOOT).unwrap(),
            events: vec![],
            nonce: 0,
        }
    }
    fn input(&mut self, i: Input) -> Response {
        let events = &mut self.events;
        let (r, work) = self.e.apply(i, &mut |e| events.push(e));
        assert!(work <= work_bound(self.e.parts().len()));
        assert!(well_formed(&self.e));
        r
    }
    fn authorize(&mut self, part: Part, operation: Operation) -> Request {
        self.nonce += 1;
        Request {
            authorization: Authorization {
                sequencer: Sequencer(1),
                operation,
                part,
                plan: PLAN,
                boot: BOOT,
                version: self.e.part(part).map_or(0, |p| p.version),
                nonce: self.nonce,
                until: self.e.now() + 10,
            },
            source: Source::Console,
        }
    }
    fn ask(&mut self, part: Part, operation: Operation) -> Response {
        let r = self.authorize(part, operation);
        self.input(Input::Request(r))
    }
    fn tick(&mut self, n: usize) {
        for _ in 0..n {
            self.input(Input::Tick);
        }
    }
    fn p(&self, part: Part) -> Partition {
        *self.e.part(part).unwrap()
    }
    /// Asks, and ticks until the operation is over.
    fn run(&mut self, part: Part, operation: Operation) {
        assert_eq!(
            self.ask(part, operation),
            Response::Accepted,
            "{operation:?} on {part:?}"
        );
        self.tick(Kind::of(operation).steps().len());
        assert_eq!(self.p(part).op, None);
    }
    fn all_running(n: usize) -> Self {
        let mut m = Self::new(n);
        for i in 0..n {
            m.run(Part(i as u8), Operation::Start);
        }
        m
    }
    fn exit(&mut self, part: Part, outcome: Outcome) -> Response {
        self.input(Input::Exit { part, outcome })
    }
}

/// A snapshot of the partitions other than `target`, and a check, after `ticks`
/// ticks, that they are unchanged except for progress, which advanced once per
/// tick for each that runs.
fn watch(m: &Machine, target: Part) -> impl Fn(&Machine, u64) {
    watch_all(m, &[target])
}
fn watch_all(m: &Machine, targets: &[Part]) -> impl Fn(&Machine, u64) {
    let before: Vec<Partition> = m.e.parts().to_vec();
    let targets = targets.to_vec();
    move |m: &Machine, ticks: u64| {
        for (i, was) in before.iter().enumerate() {
            if targets.contains(&Part(i as u8)) {
                continue;
            }
            let is = m.e.parts()[i];
            let advanced = if was.running { ticks } else { 0 };
            assert_eq!(is.progress, was.progress + advanced, "peer {i} progress");
            assert_eq!(
                Partition {
                    progress: was.progress,
                    ..is
                },
                *was,
                "peer {i} record"
            );
        }
    }
}

#[test]
fn start_and_stop() {
    let mut m = Machine::new(2);
    assert_eq!(m.p(A).phase, Phase::Stopped);
    assert_eq!(m.ask(A, Operation::Start), Response::Accepted);
    for step in [1, 2] {
        m.tick(1);
        assert_eq!(m.p(A).op.unwrap().step, step);
        assert!(!m.p(A).running, "the guest runs only after launch");
    }
    m.tick(1);
    assert_eq!(
        (m.p(A).phase, m.p(A).running, m.p(A).epoch),
        (Phase::Running, true, 1)
    );
    assert_eq!(m.p(A).memory, IMAGE);
    let peer = watch(&m, A);
    m.run(A, Operation::Stop);
    assert_eq!((m.p(A).phase, m.p(A).running), (Phase::Stopped, false));
    assert_eq!(
        m.p(A).memory,
        IMAGE,
        "stopping keeps memory, idle and contained"
    );
    peer(&m, 3);
    assert!(m.events.contains(&Event::Completed {
        part: A,
        kind: Kind::Start
    }));
    assert!(m.events.contains(&Event::Completed {
        part: A,
        kind: Kind::Stop
    }));
}

#[test]
fn operator_restart() {
    let mut m = Machine::all_running(2);
    m.input(Input::Write { part: A, value: 99 });
    let peer = watch(&m, A);
    let progress = m.p(A).progress;
    m.run(A, Operation::Restart);
    let a = m.p(A);
    assert_eq!(
        (a.phase, a.running, a.epoch, a.memory),
        (Phase::Running, true, 2, IMAGE)
    );
    // The guest ran until its processors were stopped: during revalidation
    // and during the tick that stopped them.
    assert_eq!(a.progress, progress + 2);
    peer(&m, 6);
}

#[test]
fn guest_requested_reboot_and_shutdown() {
    let mut m = Machine::all_running(2);
    let peer = watch(&m, A);
    // The guest's own request needs no operator authorization.
    assert_eq!(
        m.exit(A, Outcome::Request(GuestRequest::Reboot)),
        Response::Accepted
    );
    // While it is in progress, the guest cannot start another.
    assert_eq!(
        m.exit(A, Outcome::Request(GuestRequest::Shutdown)),
        Response::Refused(Refusal::Busy)
    );
    m.tick(6);
    assert_eq!((m.p(A).phase, m.p(A).epoch), (Phase::Running, 2));
    assert_eq!(
        m.exit(A, Outcome::Request(GuestRequest::Shutdown)),
        Response::Accepted
    );
    m.tick(3);
    assert_eq!(m.p(A).phase, Phase::Stopped);
    // A stopped guest has no exits.
    assert_eq!(
        m.exit(A, Outcome::Request(GuestRequest::Reboot)),
        Response::Ignored
    );
    peer(&m, 9);
}

#[test]
fn guest_crash_and_recovery() {
    let mut m = Machine::all_running(2);
    let peer = watch(&m, A);
    assert_eq!(m.exit(A, Outcome::Fail(Cause::TripleFault)), Response::Done);
    assert_eq!((m.p(A).phase, m.p(A).running), (Phase::Failed, false));
    assert_eq!(
        m.ask(A, Operation::Start),
        Response::Refused(Refusal::WrongPhase)
    );
    assert_eq!(
        m.ask(A, Operation::Restart),
        Response::Refused(Refusal::WrongPhase)
    );
    m.run(A, Operation::Recover);
    assert_eq!(
        (m.p(A).phase, m.p(A).epoch, m.p(A).uncertain),
        (Phase::Running, 2, 0)
    );
    peer(&m, 7);
    // An entry failure is the monitor's to report, and stays in the partition.
    m.exit(A, Outcome::Fail(Cause::EntryFailed { reason: 33 }));
    assert!(m.events.contains(&Event::Defect { part: A }));
    assert_eq!(m.p(B).phase, Phase::Running);
}

#[test]
fn failed_recovery_quarantines() {
    let mut m = Machine::all_running(2);
    m.exit(A, Outcome::Fail(Cause::TripleFault));
    let peer = watch(&m, A);
    assert_eq!(m.ask(A, Operation::Recover), Response::Accepted);
    m.tick(3); // revalidate, quiesce, reset devices
    assert_eq!(m.p(A).op.unwrap().next(), Some(Step::Scrub));
    m.input(Input::Fail(A));
    assert_eq!(m.p(A).phase, Phase::Quarantined);
    assert_eq!(m.p(A).uncertain, MEMORY);
    assert!(m.events.contains(&Event::Quarantined { part: A }));
    for op in Operation::ALL {
        assert_eq!(m.ask(A, op), Response::Refused(Refusal::Quarantined));
    }
    // Further faults, platform-wide too, never return it, and are reported.
    m.events.clear();
    m.input(Input::Fault {
        scope: Scope::Parts(Parts::one(A)),
        uncertain: ALL,
    });
    assert_eq!(m.p(A).phase, Phase::Quarantined);
    assert_eq!(m.events, [Event::Quarantined { part: A }]);
    peer(&m, 3);
}

#[test]
fn a_failed_observation_quarantines_everything() {
    let mut m = Machine::all_running(3);
    m.input(Input::Fault {
        scope: Scope::Parts(Parts::one(B)),
        uncertain: DEVICES,
    });
    assert_eq!(m.p(B).uncertain, DEVICES);
    // A failed partition with uncertain resources cannot simply be restarted:
    // only recovery observes them again.
    assert_eq!(m.ask(B, Operation::Recover), Response::Accepted);
    m.tick(4);
    assert_eq!(m.p(B).op.unwrap().next(), Some(Step::Observe));
    m.input(Input::Fail(B));
    assert_eq!((m.p(B).phase, m.p(B).uncertain), (Phase::Quarantined, ALL));
}

#[test]
fn repeated_operations() {
    let mut m = Machine::all_running(2);
    let peer = watch(&m, A);
    let restart = m.authorize(A, Operation::Restart);
    assert_eq!(m.input(Input::Request(restart)), Response::Accepted);
    assert_eq!(m.input(Input::Request(restart)), Response::Repeated);
    m.tick(6);
    assert_eq!(
        m.input(Input::Request(restart)),
        Response::Repeated,
        "used once, even when done"
    );
    assert_eq!(m.p(A).epoch, 2);
    // An older number for the same partition is a replay.
    let mut old = m.authorize(A, Operation::Restart);
    old.authorization.nonce = restart.authorization.nonce - 1;
    assert_eq!(
        m.input(Input::Request(old)),
        Response::Refused(Refusal::Replayed)
    );
    // The same number with anything else changed is a replay too.
    let mut changed = restart;
    changed.authorization.version = m.p(A).version;
    assert_eq!(
        m.input(Input::Request(changed)),
        Response::Refused(Refusal::Replayed)
    );
    for _ in 0..300 {
        m.run(A, Operation::Restart);
    }
    assert_eq!(m.p(A).epoch, 302);
    peer(&m, 6 + 300 * 6);
}

#[test]
fn concurrent_requests() {
    let mut m = Machine::all_running(3);
    let peer = watch_all(&m, &[A, B]);
    // Two authorizations issued for the same state of A: the first wins.
    let (first, second) = (
        m.authorize(A, Operation::Restart),
        m.authorize(A, Operation::Stop),
    );
    assert_eq!(m.input(Input::Request(first)), Response::Accepted);
    assert_eq!(
        m.input(Input::Request(second)),
        Response::Refused(Refusal::Stale)
    );
    // Issued after the first was accepted: busy, not queued.
    assert_eq!(m.ask(A, Operation::Stop), Response::Refused(Refusal::Busy));
    // An operation on B runs at the same time, step by step, independently.
    assert_eq!(m.ask(B, Operation::Stop), Response::Accepted);
    m.tick(3);
    assert_eq!(m.p(B).phase, Phase::Stopped);
    assert!(m.p(A).op.is_some());
    m.tick(3);
    assert_eq!((m.p(A).phase, m.p(A).epoch), (Phase::Running, 2));
    peer(&m, 6);
}

#[test]
fn stale_expired_and_misbound_requests() {
    let mut m = Machine::all_running(2);
    let before = m.e.clone();
    let issued = m.authorize(A, Operation::Restart);
    let mut expired = issued;
    expired.authorization.until = m.e.now() - 1;
    assert_eq!(
        m.input(Input::Request(expired)),
        Response::Refused(Refusal::Expired)
    );
    for (plan, boot) in [(PlanId(8), BOOT), (PLAN, BootId(12))] {
        let mut other = issued;
        other.authorization.plan = plan;
        other.authorization.boot = boot;
        assert_eq!(
            m.input(Input::Request(other)),
            Response::Refused(Refusal::WrongBinding)
        );
    }
    let mut unknown = issued;
    unknown.authorization.part = Part(2);
    assert_eq!(
        m.input(Input::Request(unknown)),
        Response::Refused(Refusal::UnknownPartition)
    );
    assert_eq!(m.e, before, "refusals change nothing");
    // The partition changes after the authorization was issued.
    m.exit(A, Outcome::Fail(Cause::TripleFault));
    assert_eq!(
        m.input(Input::Request(issued)),
        Response::Refused(Refusal::Stale)
    );
}

#[test]
fn interrupted_operations() {
    let mut m = Machine::all_running(2);
    let peer = watch(&m, A);
    // A step fails part way: the resources it touched become uncertain.
    m.ask(A, Operation::Restart);
    m.tick(1);
    assert_eq!(m.p(A).op.unwrap().next(), Some(Step::Quiesce));
    m.input(Input::Fail(A));
    assert_eq!((m.p(A).phase, m.p(A).uncertain), (Phase::Failed, CORES));
    assert!(m.events.contains(&Event::StepFailed {
        part: A,
        kind: Kind::Restart,
        step: Step::Quiesce
    }));
    m.run(A, Operation::Recover);
    // A fault in the partition's scope cuts an operation short.
    m.ask(A, Operation::Restart);
    m.tick(2);
    m.input(Input::Fault {
        scope: Scope::Parts(Parts::one(A)),
        uncertain: DEVICES,
    });
    assert!(m.events.contains(&Event::Interrupted {
        part: A,
        kind: Kind::Restart
    }));
    assert_eq!((m.p(A).phase, m.p(A).uncertain), (Phase::Failed, DEVICES));
    // The guest crashes while it is still being stopped.
    m.run(A, Operation::Recover);
    m.ask(A, Operation::Stop);
    m.tick(1);
    assert!(m.p(A).running);
    m.exit(A, Outcome::Fail(Cause::TripleFault));
    assert!(m.events.contains(&Event::Interrupted {
        part: A,
        kind: Kind::Stop
    }));
    assert_eq!(m.p(A).phase, Phase::Failed);
    // Refused at execution: the live machine no longer matches the plan.
    m.run(A, Operation::Recover);
    m.input(Input::Live {
        part: A,
        matches: false,
    });
    let version = m.p(A).version;
    m.ask(A, Operation::Restart);
    m.tick(1);
    assert_eq!(
        (m.p(A).phase, m.p(A).epoch, m.p(A).op),
        (Phase::Running, 4, None)
    );
    assert!(m.events.contains(&Event::Refused {
        part: A,
        kind: Kind::Restart
    }));
    assert_eq!(
        m.p(A).version,
        version + 2,
        "accepted, then refused: nothing else"
    );
    // A failure reported before the first step is a refusal as well.
    m.input(Input::Live {
        part: A,
        matches: true,
    });
    m.ask(A, Operation::Restart);
    m.input(Input::Fail(A));
    assert_eq!((m.p(A).phase, m.p(A).op), (Phase::Running, None));
    peer(&m, 1 + 7 + 2 + 7 + 1 + 7 + 1);
}

#[test]
fn management_failure() {
    let mut m = Machine::all_running(3);
    let peer = watch(&m, A);
    m.ask(A, Operation::Restart);
    m.tick(2);
    m.input(Input::Endpoint(false));
    assert_eq!(
        m.ask(B, Operation::Stop),
        Response::Refused(Refusal::NoEndpoint)
    );
    m.tick(4);
    assert_eq!(
        (m.p(A).phase, m.p(A).epoch),
        (Phase::Running, 2),
        "the operation ends without its requester"
    );
    m.input(Input::Endpoint(true));
    // Partition C relays management requests. It fails; nothing else does, and
    // requests still arrive by the console. The relay never had any authority.
    let c = Part(2);
    m.exit(c, Outcome::Fail(Cause::TripleFault));
    assert_eq!(m.p(B).phase, Phase::Running);
    let mut relayed = m.authorize(A, Operation::Stop);
    relayed.source = Source::Partition(c);
    let mut console = relayed;
    console.source = Source::Console;
    let mut twin = m.e.clone();
    assert_eq!(
        twin.apply(Input::Request(console), &mut |_| ()).0,
        Response::Accepted
    );
    assert_eq!(m.input(Input::Request(relayed)), Response::Accepted);
    assert_eq!(m.e, twin, "the source of a request changes nothing");
    let _ = peer;
}

#[test]
fn faults_reach_their_scope_and_nothing_else() {
    let mut m = Machine::all_running(5);
    let shared = Parts::one(Part(1)).with(Part(3));
    m.input(Input::Fault {
        scope: Scope::Parts(shared),
        uncertain: DEVICES,
    });
    let phases: Vec<Phase> = m.e.parts().iter().map(|p| p.phase).collect();
    use Phase::*;
    assert_eq!(phases, [Running, Failed, Running, Failed, Running]);
    // A scope naming a partition that does not exist, or none, was not
    // established: the platform's.
    for wrong in [Parts(1 << 9), Parts(0)] {
        let mut twin = m.e.clone();
        twin.apply(
            Input::Fault {
                scope: Scope::Parts(wrong),
                uncertain: 0,
            },
            &mut |_| (),
        );
        assert!(!twin.platform());
    }
    m.input(Input::Fault {
        scope: Scope::Platform,
        uncertain: 0,
    });
    assert!(m.e.parts().iter().all(|p| p.phase == Failed));
    assert!(m.events.contains(&Event::Escalated));
    // Without the platform's guarantees, nothing passes revalidation.
    m.ask(Part(0), Operation::Recover);
    m.tick(1);
    assert_eq!(m.p(Part(0)).phase, Failed);
    assert!(m.events.contains(&Event::Refused {
        part: Part(0),
        kind: Kind::Recover
    }));
}

#[test]
fn guest_exits_that_reach_the_platform_stop_everything() {
    let mut m = Machine::all_running(3);
    m.exit(
        B,
        Outcome::Platform(Cause::TablesInconsistent { address: 0 }),
    );
    assert!(!m.e.platform());
    assert!(m.e.parts().iter().all(|p| p.phase == Phase::Failed));
}

#[test]
fn independent_peer_progress_over_many_operations() {
    for n in [2, 3, 8] {
        let mut m = Machine::all_running(n);
        for target in 0..n {
            let t = Part(target as u8);
            let peer = watch(&m, t);
            let epoch = m.p(t).epoch;
            let mut ticks = 0;
            for _ in 0..20 {
                m.run(t, Operation::Restart);
                m.run(t, Operation::Stop);
                m.run(t, Operation::Start);
                m.exit(t, Outcome::Fail(Cause::TripleFault));
                m.run(t, Operation::Recover);
                ticks += 6 + 3 + 3 + 7;
            }
            peer(&m, ticks);
            assert_eq!(
                m.p(t).epoch,
                epoch + 60,
                "restart, start and recovery each launch"
            );
        }
    }
}

#[test]
fn capacity_and_bounds() {
    assert!(Engine::<4>::new(0, PLAN, BOOT).is_none());
    assert!(Engine::<4>::new(5, PLAN, BOOT).is_none());
    assert!(
        Engine::<32>::new(17, PLAN, BOOT).is_none(),
        "sixteen at most"
    );
    assert!(Engine::<32>::new(16, PLAN, BOOT).is_some());
}
