// SPDX-License-Identifier: Apache-2.0
//! Deterministic replay of the progress model. Each file in tests/progress-scenarios is a
//! script; its transcript must equal the file of the same name ending in .out
//! (OPENPAR_BLESS=1 records them). Every input also runs through the reference
//! model, which must agree, and the invariant checks.
//!
//! Partitions are A, B, C... Script lines:
//!
//!   partitions N
//!   start|stop|restart|recover P [version=V] [nonce=K] [until=+T]
//!   again                         the last request, unchanged
//!   clock [K]                     logical time advances K ticks
//!   run P [K]                     the environment runs P's guest K units
//!   done P [fail|dup|early|stale] the report for P's awaited step; or a
//!                                 failure; or the previous report again; or one
//!                                 for the step after; or one for the previous
//!                                 operation instance
//!   answer P                      every remaining report of P's operation,
//!                                 promptly
//!   crash|reboot|shutdown|entry-own|entry-monitor|entry-unknown P
//!   fault P[,Q...]|monitor|platform|unknown cores|memory|devices|all|none
//!   contain P [epoch=E] [nonce=K]   containment of P's current instance, or
//!                                 of the instance with epoch E
//!   contain-partition P [nonce=K] containment of whatever instance occupies P
//!   contain all [nonce=K]         platform-wide containment
//!   recover-platform [failure=F] [evidence=X] [nonce=K]
//!                                 by default for the current failure epoch
//!                                 and the current observation
//!   observe-platform X yes|no     a post-failure observation with identity X
//!   revoke P [nonce=K]            raise P's operation floor
//!   prepare NAME <request or order line>
//!                                 build it now, from the present state, and
//!                                 keep it; nothing is sent
//!   deliver NAME                  send what was prepared
//!   clock-fault                   the clock found stalled, back or broken
//!   exhaust P ids|epochs          (test setup) P's instance numbers or
//!                                 execution epochs at their last value
//!   exhaust clock|failures        (test setup) the clock or the failure epoch
//!                                 at its last value
//!
//! Requests and orders also take seq=S: the sequencing authority (1 is the
//! configured one).
//!   policy emergency yes|no      (configuration) an emergency authorization
//!                                 policy: broad containment without freshness
//!   live P yes|no
//!   endpoint up|down
//!   show
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{Cause, GuestRequest, Outcome};
use openpar_native_model::lifecycle::{Phase, ALL, CORES, DEVICES, IMAGE, MEMORY};
use openpar_native_model::progress::*;
use openpar_native_model::progress_reference::{self as reference, State};
use openpar_native_model::scope::{Containment, Parts};
use std::fmt::Write as _;
use std::path::Path;

const PLAN: PlanId = PlanId(1);
const BOOT: BootId = BootId(1);

fn part(name: &str) -> Part {
    let c = name.as_bytes();
    assert!(
        c.len() == 1 && c[0].is_ascii_uppercase(),
        "partition {name}"
    );
    Part(c[0] - b'A')
}
fn name(p: Part) -> char {
    (b'A' + p.0) as char
}
fn bits(b: u8) -> String {
    let names: Vec<&str> = [(CORES, "cores"), (MEMORY, "memory"), (DEVICES, "devices")]
        .iter()
        .filter(|(bit, _)| b & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if names.is_empty() {
        "-".into()
    } else {
        names.join("+")
    }
}

fn event(e: &Event) -> String {
    match *e {
        Event::Completed { part, kind } => format!("completed {} {}", kind.name(), name(part)),
        Event::StepFailed { part, kind, step } => {
            format!(
                "step-failed {} {} at {}",
                kind.name(),
                name(part),
                step.name()
            )
        }
        Event::TimedOut { part, kind, step } => {
            format!(
                "timed-out {} {} at {}",
                kind.name(),
                name(part),
                step.name()
            )
        }
        Event::Interrupted { part, kind } => format!("interrupted {} {}", kind.name(), name(part)),
        Event::Failed { part } => format!("failed {}", name(part)),
        Event::Quarantined { part } => format!("quarantined {}", name(part)),
        Event::Defect { part } => format!("monitor-defect-contained-in {}", name(part)),
        Event::Stale { part } => format!("stale-report {}", name(part)),
        Event::Duplicate { part } => format!("duplicate-report {}", name(part)),
        Event::Early { part } => format!("early-report {}", name(part)),
        Event::Contained { part } => format!("contained {}", name(part)),
        Event::Escalated { class } => format!("escalated to platform ({})", class.name()),
        Event::PlatformRecovered => "platform guarantees restored".into(),
        Event::Revoked { part, floor } => format!("revoked {} up to {floor}", name(part)),
        Event::ClockLost => "clock no longer trusted".into(),
    }
}

fn response(r: Response) -> String {
    match r {
        Response::Accepted => "accepted".into(),
        Response::Refused(why) => format!("refused {}", why.name()),
        Response::Repeated => "repeated, nothing done".into(),
        Response::Ignored => "ignored".into(),
        Response::Done => "done".into(),
    }
}

struct Replay {
    m: Machine<16>,
    r: State,
    nonce: u64,
    orders: u64,
    last: Option<Request>,
    /// Requests and orders built earlier and not yet sent.
    prepared: std::collections::BTreeMap<String, Input>,
    /// The last report sent per partition, and the operation before.
    sent: Vec<Option<(u32, u8)>>,
    out: String,
}

impl Replay {
    fn feed(&mut self, i: Input, line: &str, quiet: bool) {
        let before = self.m.clone();
        let mut ev = vec![];
        let (resp, work) = self.m.apply(i, &mut |e| ev.push(e));
        let (next, want, want_ev) = reference::next(&self.r, &i);
        self.r = next;
        assert_eq!((resp, &ev), (want, &want_ev), "reference, at {line}");
        let n = self.m.parts().len();
        for k in 0..n {
            assert_eq!(self.m.parts()[k], self.r.record(k), "reference, at {line}");
        }
        assert!(well_formed(&self.m), "S1 at {line}");
        assert!(work <= work_bound(n), "S11 at {line}");
        if let Some(p) = concerns(&i) {
            for k in (0..n).filter(|&k| k != usize::from(p.0)) {
                assert_eq!(before.parts()[k], self.m.parts()[k], "S2 at {line}");
            }
        }
        if matches!(
            resp,
            Response::Refused(_) | Response::Repeated | Response::Ignored
        ) {
            assert_eq!(self.m, before, "S5 at {line}");
        }
        if !quiet || !ev.is_empty() || resp != Response::Done {
            let _ = write!(self.out, "  -> {}", response(resp));
            for e in &ev {
                let _ = write!(self.out, "; {}", event(e));
            }
            self.out.push('\n');
        }
    }

    fn show(&mut self) {
        for (k, p) in self.m.parts().iter().enumerate() {
            let op = match p.op {
                Some(op) => format!(
                    "{}#{} awaits {} until {}",
                    op.kind.name(),
                    op.id,
                    op.awaited().map_or("-", |s| s.name()),
                    op.deadline
                ),
                None => "-".into(),
            };
            let _ = writeln!(
                self.out,
                "  {} {} guest={} op={} version={} epoch={} progress={} uncertain={} memory={}",
                name(Part(k as u8)),
                p.phase.name(),
                if p.running { "may-run" } else { "stopped" },
                op,
                p.version,
                p.epoch,
                p.progress,
                bits(p.uncertain),
                match p.memory {
                    0 => "clear".to_string(),
                    IMAGE => "image".to_string(),
                    _ => "written".to_string(),
                }
            );
        }
        let _ = writeln!(
            self.out,
            "  platform={} failure-epoch={} evidence={} fresh={} endpoint={} clock={}",
            if self.m.platform() { "ok" } else { "lost" },
            self.m.failure_epoch(),
            self.m.evidence().map_or("-".to_string(), |e| e.to_string()),
            if self.m.fresh() { "yes" } else { "no" },
            if self.m.endpoint() { "up" } else { "down" },
            self.m.now()
        );
    }

    fn report(&mut self, p: Part, how: &str, line: &str) {
        let k = usize::from(p.0);
        let op = self.m.part(p).and_then(|r| r.op);
        let (id, step, ok) = match (how, op) {
            ("dup", _) => {
                let (id, step) = self.sent[k].expect("no earlier report");
                (id, step, true)
            }
            ("stale", Some(op)) => (op.id.wrapping_sub(1), op.step, true),
            ("stale", None) => {
                let (id, step) = self.sent[k].expect("no earlier report");
                (id, step, true)
            }
            ("early", Some(op)) => (op.id, op.step + 1, true),
            ("fail", Some(op)) => (op.id, op.step, false),
            ("", Some(op)) => (op.id, op.step, true),
            _ => panic!("nothing awaited for {line}"),
        };
        if ok && how.is_empty() {
            self.sent[k] = Some((id, step));
        }
        self.feed(
            Input::Done {
                part: p,
                id,
                step,
                ok,
            },
            line,
            false,
        );
    }

    fn order(&mut self, words: &[&str], kind: OrderKind) -> Order {
        self.orders += 1;
        let mut o = Order {
            kind,
            plan: PLAN,
            boot: BOOT,
            sequencer: Sequencer(1),
            nonce: self.orders,
            until: self.m.now() + 10,
        };
        for w in words {
            if let Some(v) = w.strip_prefix("nonce=") {
                o.nonce = v.parse().unwrap();
            }
            if let Some(v) = w.strip_prefix("seq=") {
                o.sequencer = Sequencer(v.parse().unwrap());
            }
        }
        o
    }

    /// A request or an order, built from the present state.
    fn message(&mut self, words: &[&str], line: &str) -> Input {
        let verb = words[0];
        let arg = |k: usize| {
            *words
                .get(k)
                .unwrap_or_else(|| panic!("argument {k} of {line}"))
        };
        let opt = |key: &str| {
            words
                .iter()
                .find_map(|w| w.strip_prefix(key))
                .map(|v| v.to_string())
        };
        match verb {
            "start" | "stop" | "restart" | "recover" => {
                let operation = Operation::ALL
                    .into_iter()
                    .find(|o| o.name() == verb)
                    .unwrap();
                let p = part(arg(1));
                self.nonce += 1;
                let mut a = Authorization {
                    sequencer: Sequencer(1),
                    operation,
                    part: p,
                    plan: PLAN,
                    boot: BOOT,
                    version: self.m.part(p).map_or(0, |r| r.version),
                    nonce: self.nonce,
                    until: self.m.now() + 10,
                };
                for w in &words[2..] {
                    let (k, v) = w.split_once('=').unwrap();
                    match k {
                        "version" => a.version = v.parse().unwrap(),
                        "nonce" => a.nonce = v.parse().unwrap(),
                        "seq" => a.sequencer = Sequencer(v.parse().unwrap()),
                        "until" => {
                            a.until =
                                self.m.now() + v.trim_start_matches('+').parse::<u64>().unwrap()
                        }
                        _ => panic!("{w} in {line}"),
                    }
                }
                let r = Request {
                    authorization: a,
                    source: Source::Console,
                };
                self.last = Some(r);
                Input::Request(r)
            }
            "contain" if arg(1) == "all" => {
                Input::Order(self.order(&words[2..], OrderKind::ContainPlatform))
            }
            "contain" => {
                let p = part(arg(1));
                let epoch = opt("epoch=")
                    .map(|v| v.parse().unwrap())
                    .unwrap_or_else(|| self.m.part(p).map_or(0, |r| r.epoch));
                Input::Order(self.order(&words[2..], OrderKind::ContainInstance { part: p, epoch }))
            }
            "contain-partition" => {
                let p = part(arg(1));
                Input::Order(self.order(&words[2..], OrderKind::ContainPartition { part: p }))
            }
            "revoke" => {
                let p = part(arg(1));
                self.nonce += 1;
                let mut o = self.order(&words[2..], OrderKind::Revoke { part: p });
                if opt("nonce=").is_none() {
                    o.nonce = self.nonce;
                }
                Input::Order(o)
            }
            "recover-platform" => {
                let failure_epoch =
                    opt("failure=").map_or(self.m.failure_epoch(), |v| v.parse().unwrap());
                let evidence =
                    opt("evidence=").map_or(self.m.evidence().unwrap_or(0), |v| v.parse().unwrap());
                Input::Order(self.order(
                    &words[1..],
                    OrderKind::RecoverPlatform {
                        failure_epoch,
                        evidence,
                    },
                ))
            }
            _ => panic!("not a request or order: {line}"),
        }
    }

    fn line(&mut self, line: &str) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(&verb) = words.first() else { return };
        if verb.starts_with('#') {
            return;
        }
        let _ = writeln!(self.out, "{line}");
        let arg = |k: usize| {
            *words
                .get(k)
                .unwrap_or_else(|| panic!("argument {k} of {line}"))
        };
        let count = || words.get(2).map_or(1, |w| w.parse::<usize>().unwrap());
        let input = match verb {
            "show" => return self.show(),
            "policy" => {
                assert_eq!(arg(1), "emergency", "{line}");
                let permit = arg(2) == "yes";
                self.m = self.m.clone().with_emergency_policy(permit);
                self.r.emergency = permit;
                let _ = writeln!(self.out, "  -> configured");
                return;
            }
            "clock" => {
                let k: usize = words.get(1).map_or(1, |w| w.parse().unwrap());
                for _ in 0..k {
                    self.feed(Input::Clock, line, true);
                }
                return;
            }
            "run" => {
                for _ in 0..count() {
                    self.feed(Input::Run(part(arg(1))), line, true);
                }
                return;
            }
            "done" => return self.report(part(arg(1)), words.get(2).copied().unwrap_or(""), line),
            "answer" => {
                let p = part(arg(1));
                while self.m.part(p).and_then(|r| r.op).is_some() {
                    self.report(p, "", line);
                }
                return;
            }
            "start" | "stop" | "restart" | "recover" | "contain" | "contain-partition"
            | "revoke" | "recover-platform" => self.message(&words, line),
            "prepare" => {
                let msg = self.message(&words[2..], line);
                self.prepared.insert(arg(1).to_string(), msg);
                let _ = writeln!(self.out, "  (prepared, not sent)");
                return;
            }
            "deliver" => *self
                .prepared
                .get(arg(1))
                .expect("nothing prepared under that name"),
            "clock-fault" => Input::ClockFault,
            "observe-platform" => Input::PlatformObserved {
                evidence: arg(1).parse().unwrap(),
                holds: arg(2) == "yes",
            },
            "exhaust" => {
                match (arg(1), words.get(2).copied()) {
                    ("clock", _) => {
                        let f = self.m.failure_epoch();
                        self.m.set_for_tests(CLOCK_LIMIT, f);
                        self.r.now = CLOCK_LIMIT;
                    }
                    ("failures", _) => {
                        let now = self.m.now();
                        self.m.set_for_tests(now, u32::MAX - 1);
                        self.r.failure_epoch = u32::MAX - 1;
                    }
                    (p, Some(what)) => {
                        let p = part(p);
                        let mut rec = *self.m.part(p).unwrap();
                        match what {
                            "ids" => rec.next_id = u32::MAX,
                            "epochs" => rec.epoch = u32::MAX,
                            other => panic!("{other} in {line}"),
                        }
                        self.m.replace_for_tests(p, rec);
                        let k = usize::from(p.0);
                        self.r.parts[k].next_id = rec.next_id;
                        self.r.parts[k].epoch = rec.epoch;
                    }
                    _ => panic!("{line}"),
                }
                let _ = writeln!(self.out, "  (set up)");
                return;
            }
            "again" => Input::Request(self.last.expect("no request yet")),
            "crash" | "reboot" | "shutdown" | "entry-own" | "entry-monitor" | "entry-unknown" => {
                Input::Exit {
                    part: part(arg(1)),
                    outcome: match verb {
                        "crash" => Outcome::Fail(Cause::TripleFault),
                        "reboot" => Outcome::Request(GuestRequest::Reboot),
                        "shutdown" => Outcome::Request(GuestRequest::Shutdown),
                        "entry-own" => Outcome::Fail(Cause::EntryFailed { reason: 33 }),
                        "entry-monitor" => {
                            Outcome::Platform(Cause::MonitorIntegrity { reason: 34 })
                        }
                        _ => Outcome::Platform(Cause::EntryUnknown { reason: 40 }),
                    },
                }
            }
            "fault" => Input::Fault {
                containment: match arg(1) {
                    "monitor" => Containment::MonitorIntegrity,
                    "platform" => Containment::Platform,
                    "unknown" => Containment::Unknown,
                    list => Containment::Partitions(
                        list.split(',').fold(Parts(0), |s, p| s.with(part(p))),
                    ),
                },
                uncertain: match arg(2) {
                    "cores" => CORES,
                    "memory" => MEMORY,
                    "devices" => DEVICES,
                    "all" => ALL,
                    "none" => 0,
                    other => panic!("{other} in {line}"),
                },
            },
            "live" => Input::Live {
                part: part(arg(1)),
                matches: arg(2) == "yes",
            },
            "endpoint" => Input::Endpoint(arg(1) == "up"),
            _ => panic!("unknown line {line}"),
        };
        self.feed(input, line, false);
    }
}

fn replay(script: &str) -> String {
    let mut lines = script.lines();
    let first = lines
        .find(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .unwrap();
    let n: usize = first
        .strip_prefix("partitions ")
        .expect("partitions first")
        .parse()
        .unwrap();
    let mut r = Replay {
        m: Machine::new(n, PLAN, BOOT).unwrap(),
        r: State::new(n, PLAN, BOOT),
        nonce: 0,
        orders: 0,
        last: None,
        prepared: Default::default(),
        sent: vec![None; n],
        out: format!("{first}\n"),
    };
    for line in lines {
        r.line(line.trim_end());
    }
    let _ = Phase::Running;
    r.out
}

#[test]
fn progress_scenarios_replay_as_recorded() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/progress-scenarios");
    let bless = std::env::var_os("OPENPAR_BLESS").is_some();
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    names.sort();
    assert!(names.len() >= 12, "{names:?}");
    let mut wrong = vec![];
    for script in names {
        let text = std::fs::read_to_string(&script).unwrap();
        let got = replay(&text);
        assert_eq!(got, replay(&text), "deterministic");
        let golden = script.with_extension("out");
        if bless {
            std::fs::write(&golden, &got).unwrap();
        } else if std::fs::read_to_string(&golden).ok().as_deref() != Some(got.as_str()) {
            wrong.push(golden.display().to_string());
        }
    }
    assert!(
        wrong.is_empty(),
        "transcripts differ (OPENPAR_BLESS=1 to record): {wrong:?}"
    );
}
