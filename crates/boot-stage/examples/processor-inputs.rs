// SPDX-License-Identifier: Apache-2.0
//! Writes the inputs of the processor initialization experiments, one directory
//! each: the monitor entry files, perhaps INJECT.TXT, EXPECTED.TXT and BUILDS.TXT. EXPECTED.TXT
//! holds the outcome, the QEMU machine, and for a bring-up the accounting
//! line, every processor's expected state and its APIC ID, all computed here
//! from the topology and the plan, independently of the monitor. Host only.
//!
//!   cargo run -p openpar-boot-stage --example processor-inputs -- OUTDIR MONITOR MONITOR-EXPERIMENTS
#[path = "../tests/common/mod.rs"]
mod common;
use common::*;
use std::fs;
use std::path::Path;

struct Case {
    name: &'static str,
    topology: Topology,
    partitions: &'static [&'static [u32]],
    /// "default" or "experiments" for the boot stage; the monitor's build
    /// is the same.
    build: &'static str,
    inject: &'static str,
    /// A refusal at F0 or by the monitor, written out; None for a bring-up,
    /// whose expectation is computed.
    refused: Option<&'static str>,
}

const fn topo(sockets: u32, cores: u32, threads: u32, present: u32) -> Topology {
    Topology {
        sockets,
        cores,
        threads,
        present,
    }
}

fn expectation(c: &Case) -> String {
    let t = &c.topology;
    let held = |core: u32| -> Option<bool> {
        if core == 0 {
            Some(true)
        } else if c.partitions.iter().any(|p| p.contains(&core)) {
            Some(false)
        } else {
            None
        }
    };
    let cpus: Vec<(u32, u32, u32)> = (0..t.present).map(|i| t.cpu(i)).collect();
    let (mut monitor, mut partition, mut unassigned) = (0, 0, 0);
    for &(_, _, core) in &cpus {
        match held(core) {
            Some(true) => monitor += 1,
            Some(false) => partition += 1,
            None => unassigned += 1,
        }
    }
    let unavailable = t.total() - t.present;
    let started = monitor + partition - 1;
    // The monitor starts processors in APIC ID order; injections concern the
    // last one.
    let last = cpus
        .iter()
        .filter(|(apic, _, core)| *apic != 0 && held(*core).is_some())
        .map(|c| c.0)
        .max();
    let (mut missing, mut duplicate, mut delayed, mut late, mut contradictory) = (0, 0, 0, 0, 0);
    let mut incomplete = 0;
    let mut want = "monitor initialized".to_string();
    let mut last_state = "parked";
    match c.inject {
        "ap-missing\n" => {
            missing = 1;
            last_state = "reset";
            want = format!("monitor bringup-failed missing {}", last.unwrap());
        }
        "ap-delayed\n" => delayed = 1,
        "ap-late\n" => {
            late = 1;
            missing = 1;
            want = format!("monitor bringup-failed missing {}", last.unwrap());
        }
        "ap-duplicate\n" => {
            duplicate = 1;
            want = format!("monitor bringup-failed duplicate {}", last.unwrap());
        }
        "ap-identity\n" => {
            contradictory = 1;
            missing = 1;
            want = format!(
                "monitor bringup-failed contradictory {}",
                last.unwrap() ^ 0x40
            );
        }
        // An exception before the confirmation; the processor halts
        // in the monitor's exception handler.
        "ap-fault\n" => {
            missing = 1;
            last_state = "exception";
            want = format!("monitor bringup-failed missing {}", last.unwrap());
        }
        // The last processor writes 71 records; with two before it,
        // 64 are kept: 61 of its records are duplicates and 9 are lost.
        "flood-log\n" => {
            duplicate = 61;
            incomplete = 9;
            want = format!("monitor bringup-failed duplicate {}", last.unwrap());
        }
        _ => {}
    }
    let observed = 1 + started - missing;
    let states: Vec<&str> = cpus
        .iter()
        .map(|&(apic, _, core)| {
            if apic == 0 {
                "bsp"
            } else if held(core).is_none() {
                "reset"
            } else if Some(apic) == last {
                last_state
            } else {
                "parked"
            }
        })
        .collect();
    let apics: Vec<String> = cpus.iter().map(|c| c.0.to_string()).collect();
    format!(
        "{want}\nqemu {} memory=1G\naccount expected={} observed={observed} monitor={monitor} partition={partition} unassigned={unassigned} unavailable={unavailable} started={started} missing={missing} duplicate={duplicate} delayed={delayed} late={late} contradictory={contradictory} incomplete={incomplete} interference=0\ncpus {}\napics {}\n",
        t.qemu(),
        t.present,
        states.join(" "),
        apics.join(" ")
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let monitor = fs::read(&args[2]).expect("monitor image");
    let monitor_x = fs::read(&args[3]).expect("experimental monitor image");
    let four = topo(1, 4, 1, 4);
    let rest3: &[&[u32]] = &[&[1], &[2], &[3]];
    let cases = [
        // Topologies, default builds.
        Case {
            name: "t1-one-processor",
            topology: topo(1, 1, 1, 1),
            partitions: &[],
            build: "default",
            inject: "",
            refused: Some("refused ownership"),
        },
        Case {
            name: "t2-two-processors",
            topology: topo(1, 2, 1, 2),
            partitions: &[&[1]],
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "t4-four-processors",
            topology: four,
            partitions: rest3,
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "t8-eight-processors",
            topology: topo(1, 8, 1, 8),
            partitions: &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]],
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "ts-sparse-identifiers",
            topology: topo(2, 3, 1, 6),
            partitions: &[&[1], &[2], &[3], &[4], &[5]],
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "tt-smt",
            topology: topo(1, 2, 2, 4),
            partitions: &[&[1]],
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "tm-two-sockets",
            topology: topo(2, 2, 1, 4),
            partitions: rest3,
            build: "default",
            inject: "",
            refused: None,
        },
        Case {
            name: "tp-partial-and-unavailable",
            topology: topo(6, 1, 1, 4),
            partitions: &[&[1]],
            build: "default",
            inject: "",
            refused: None,
        },
        // Failures, experimental builds.
        Case {
            name: "f1-missing",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-missing\n",
            refused: None,
        },
        Case {
            name: "f2-delayed",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-delayed\n",
            refused: None,
        },
        Case {
            name: "f3-late",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-late\n",
            refused: None,
        },
        Case {
            name: "f4-duplicate",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-duplicate\n",
            refused: None,
        },
        Case {
            name: "f5-identity",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-identity\n",
            refused: None,
        },
        // The late-initialization question: every processor signalled back
        // to back, each consuming its state while the others start.
        Case {
            name: "f7-late-initialization",
            topology: topo(1, 8, 1, 8),
            partitions: &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]],
            build: "experiments",
            inject: "ap-concurrent\n",
            refused: None,
        },
        // The control of f7, the same machine and plan
        // without the injection, and the default build given f7's file.
        Case {
            name: "f7-control",
            topology: topo(1, 8, 1, 8),
            partitions: &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]],
            build: "experiments",
            inject: "",
            refused: None,
        },
        Case {
            name: "f7-control-default",
            topology: topo(1, 8, 1, 8),
            partitions: &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]],
            build: "default",
            inject: "ap-concurrent\n",
            refused: None,
        },
        Case {
            name: "f6-contradictory-ownership",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "contradictory-ownership\n",
            refused: Some("monitor refused 0x112"),
        },
        // Interrupted initialization, exhaustion, a full log.
        Case {
            name: "r1-interrupted-initialization",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "ap-fault\n",
            refused: None,
        },
        Case {
            name: "r2-resource-exhaustion",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "exhaust-heap\n",
            refused: Some("monitor refused 0x7"),
        },
        Case {
            name: "r3-log-overflow",
            topology: four,
            partitions: rest3,
            build: "experiments",
            inject: "flood-log\n",
            refused: None,
        },
        // Default-build control: an injection file present, ignored.
        Case {
            name: "fc-control-default",
            topology: four,
            partitions: rest3,
            build: "default",
            inject: "ap-missing\n",
            refused: None,
        },
    ];
    for c in cases {
        let image = if c.build == "experiments" {
            &monitor_x
        } else {
            &monitor
        };
        let i = inputs_n1c(&c.topology, &plan_with(c.partitions), image);
        let d = dir.join(c.name);
        fs::create_dir_all(&d).unwrap();
        for (f, b) in [
            ("MANIFEST.TXT", &i.manifest),
            ("INVENT.BIN", &i.inventory),
            ("PLAN.BIN", &i.plan),
            ("MONITOR.BIN", &i.monitor),
        ] {
            fs::write(d.join(f), b).unwrap();
        }
        if !c.inject.is_empty() {
            fs::write(d.join("INJECT.TXT"), c.inject).unwrap();
        }
        let expected = match c.refused {
            Some(r) => format!("{r}\nqemu {} memory=1G\n", c.topology.qemu()),
            None if c.build == "default" && !c.inject.is_empty() => {
                // The control: the default boot stage ignores the file.
                let clean = Case { inject: "", ..c };
                expectation(&clean)
            }
            None => expectation(&c),
        };
        // What the run must show about the injection itself.
        let injection = match c.name {
            "f7-late-initialization" => "injection concurrent\n",
            "f7-control" | "f7-control-default" => "injection sequential\n",
            _ => "",
        };
        fs::write(d.join("EXPECTED.TXT"), format!("{expected}{injection}")).unwrap();
        fs::write(
            d.join("BUILDS.TXT"),
            format!("boot-stage {}\nmonitor {}\n", c.build, c.build),
        )
        .unwrap();
    }
    // Observer faults, on the four-processor case, default builds.
    // The system behaves as in t4; what changes is the observation, and the
    // class the run must end in.
    for (name, fault, class) in [
        ("o1-delayed-observation", "delayed", "SUCCESS"),
        ("o2-stale-observation", "stale", "INCONCLUSIVE"),
        (
            "o3-contradictory-observation",
            "contradictory",
            "INCONCLUSIVE",
        ),
        ("o4-missing-observation", "missing", "INCONCLUSIVE"),
        ("o5-observer-failure", "failure", "INCONCLUSIVE"),
        ("o6-interrupted-run", "interrupt", "INCONCLUSIVE"),
    ] {
        let from = dir.join("t4-four-processors");
        let d = dir.join(name);
        fs::create_dir_all(&d).unwrap();
        for f in [
            "MANIFEST.TXT",
            "INVENT.BIN",
            "PLAN.BIN",
            "MONITOR.BIN",
            "BUILDS.TXT",
        ] {
            fs::copy(from.join(f), d.join(f)).unwrap();
        }
        let expected = fs::read_to_string(from.join("EXPECTED.TXT")).unwrap();
        fs::write(d.join("EXPECTED.TXT"), format!("{expected}class {class}\n")).unwrap();
        fs::write(d.join("OBSERVER.TXT"), format!("{fault}\n")).unwrap();
    }
}
