// SPDX-License-Identifier: Apache-2.0
//! Deterministic scenario replay. Each file in tests/scenarios is a script of
//! inputs; its transcript (responses, reports, states) must equal the file of
//! the same name ending in .out. OPENPAR_BLESS=1 writes the transcripts anew.
//! Every input also runs through the reference model, which must agree, and
//! through the invariant checks.
//!
//! Partitions are named A, B, C... by their position. Script lines:
//!
//!   partitions N               every partition stopped, after bootstrap
//!   start|stop|restart|recover P [version=V] [nonce=K] [until=+T] [plan=other]
//!                              [boot=other] [via=Q]
//!                              an authorized request; by default for the
//!                              present version, the next number, ten ticks
//!   again                      the last request, unchanged
//!   tick [K]
//!   crash|reboot|shutdown|entry-failed|platform-exit|resume P
//!                              an exit of P's guest, with that outcome
//!   fail P                     the step in progress of P's operation fails
//!   write P V                  P's guest writes its memory
//!   live P yes|no              the live machine matches the plan for P, or not
//!   fault P[,Q...]|platform cores|memory|devices|all|none
//!   endpoint up|down
//!   show                       every partition's record
use openpar_native_model::authorization::*;
use openpar_native_model::exit::{Cause, GuestRequest, Outcome};
use openpar_native_model::invariant::*;
use openpar_native_model::lifecycle::*;
use openpar_native_model::reference::{self, Reference};
use openpar_native_model::scope::{Parts, Scope};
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

fn uncertain(bits: u8) -> String {
    let mut out = vec![];
    for (bit, n) in [(CORES, "cores"), (MEMORY, "memory"), (DEVICES, "devices")] {
        if bits & bit != 0 {
            out.push(n);
        }
    }
    if out.is_empty() {
        "-".into()
    } else {
        out.join("+")
    }
}

fn event(e: &Event) -> String {
    match *e {
        Event::Completed { part, kind } => format!("completed {} {}", kind.name(), name(part)),
        Event::Refused { part, kind } => {
            format!("refused-at-execution {} {}", kind.name(), name(part))
        }
        Event::StepFailed { part, kind, step } => {
            format!(
                "step-failed {} {} at {}",
                kind.name(),
                name(part),
                step.name()
            )
        }
        Event::Interrupted { part, kind } => format!("interrupted {} {}", kind.name(), name(part)),
        Event::Failed { part } => format!("failed {}", name(part)),
        Event::Quarantined { part } => format!("quarantined {}", name(part)),
        Event::Defect { part } => format!("monitor-defect-contained-in {}", name(part)),
        Event::Escalated => "escalated to platform".into(),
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
    e: Engine<16>,
    r: Reference,
    nonce: u64,
    last: Option<Request>,
    out: String,
}

impl Replay {
    fn feed(&mut self, i: Input, line: &str) {
        let before = self.e.clone();
        let mut events = vec![];
        let (resp, work) = self.e.apply(i, &mut |e| events.push(e));
        let (next, want, want_events) = reference::next(&self.r, &i);
        self.r = next;
        assert_eq!(
            (resp, &events),
            (want, &want_events),
            "reference, at {line}"
        );
        let n = self.e.parts().len();
        for k in 0..n {
            assert_eq!(self.e.parts()[k], self.r.record(k), "reference, at {line}");
            assert!(
                quarantine_kept(&before.parts()[k], &self.e.parts()[k]),
                "L7 at {line}"
            );
        }
        assert!(well_formed(&self.e), "L1 at {line}");
        assert!(work <= work_bound(n), "L10 at {line}");
        if let Some(p) = concerns(&i) {
            assert!(others_unchanged(&before, &self.e, p), "L2 at {line}");
        }
        if !matches!(i, Input::Tick) || !events.is_empty() {
            let _ = write!(self.out, "  -> {}", response(resp));
            for e in &events {
                let _ = write!(self.out, "; {}", event(e));
            }
            self.out.push('\n');
        }
    }

    fn show(&mut self) {
        for (k, p) in self.e.parts().iter().enumerate() {
            let op = match p.op {
                Some(op) => format!(
                    "{} next {}",
                    op.kind.name(),
                    op.next().map_or("-", |s| s.name())
                ),
                None => "-".into(),
            };
            let _ = writeln!(
                self.out,
                "  {} {} guest={} op={} version={} epoch={} progress={} uncertain={} memory={}",
                name(Part(k as u8)),
                p.phase.name(),
                if p.running { "runs" } else { "stopped" },
                op,
                p.version,
                p.epoch,
                p.progress,
                uncertain(p.uncertain),
                match p.memory {
                    0 => "clear".to_string(),
                    IMAGE => "image".to_string(),
                    _ => "written".to_string(),
                }
            );
        }
        let _ = writeln!(
            self.out,
            "  platform={} endpoint={} tick={}",
            if self.e.platform() { "ok" } else { "lost" },
            if self.e.endpoint() { "up" } else { "down" },
            self.e.now()
        );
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
        let input = match verb {
            "show" => return self.show(),
            "tick" => {
                let k: usize = words.get(1).map_or(1, |w| w.parse().unwrap());
                for _ in 0..k {
                    self.feed(Input::Tick, line);
                }
                return;
            }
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
                    version: self.e.part(p).map_or(0, |r| r.version),
                    nonce: self.nonce,
                    until: self.e.now() + 10,
                };
                let mut source = Source::Console;
                for w in &words[2..] {
                    let (k, v) = w.split_once('=').unwrap();
                    match k {
                        "version" => a.version = v.parse().unwrap(),
                        "nonce" => a.nonce = v.parse().unwrap(),
                        "until" => {
                            a.until =
                                self.e.now() + v.trim_start_matches('+').parse::<u64>().unwrap()
                        }
                        "plan" => a.plan = PlanId(99),
                        "boot" => a.boot = BootId(99),
                        "via" => source = Source::Partition(part(v)),
                        _ => panic!("{w} in {line}"),
                    }
                }
                let r = Request {
                    authorization: a,
                    source,
                };
                self.last = Some(r);
                Input::Request(r)
            }
            "again" => Input::Request(self.last.expect("no request yet")),
            "crash" | "reboot" | "shutdown" | "entry-failed" | "platform-exit" | "resume" => {
                Input::Exit {
                    part: part(arg(1)),
                    outcome: match verb {
                        "crash" => Outcome::Fail(Cause::TripleFault),
                        "reboot" => Outcome::Request(GuestRequest::Reboot),
                        "shutdown" => Outcome::Request(GuestRequest::Shutdown),
                        "entry-failed" => Outcome::Fail(Cause::EntryFailed { reason: 33 }),
                        "platform-exit" => {
                            Outcome::Platform(Cause::TablesInconsistent { address: 0 })
                        }
                        _ => Outcome::Resume,
                    },
                }
            }
            "fail" => Input::Fail(part(arg(1))),
            "write" => Input::Write {
                part: part(arg(1)),
                value: arg(2).parse().unwrap(),
            },
            "live" => Input::Live {
                part: part(arg(1)),
                matches: arg(2) == "yes",
            },
            "fault" => Input::Fault {
                scope: if arg(1) == "platform" {
                    Scope::Platform
                } else {
                    Scope::Parts(arg(1).split(',').fold(Parts(0), |s, p| s.with(part(p))))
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
            "endpoint" => Input::Endpoint(arg(1) == "up"),
            _ => panic!("unknown line {line}"),
        };
        self.feed(input, line);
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
        e: Engine::new(n, PLAN, BOOT).unwrap(),
        r: Reference::new(n, PLAN, BOOT),
        nonce: 0,
        last: None,
        out: format!("{first}\n"),
    };
    for line in lines {
        r.line(line.trim_end());
    }
    r.out
}

#[test]
fn scenarios_replay_as_recorded() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scenarios");
    let bless = std::env::var_os("OPENPAR_BLESS").is_some();
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    names.sort();
    assert!(names.len() >= 11, "{names:?}");
    let mut wrong = vec![];
    for script in names {
        let got = replay(&std::fs::read_to_string(&script).unwrap());
        // Deterministic: a second replay is the same, byte for byte.
        assert_eq!(got, replay(&std::fs::read_to_string(&script).unwrap()));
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
