// SPDX-License-Identifier: Apache-2.0
//! Writes the synthetic inputs of the monitor entry experiments C1 to C5, one
//! directory each: MANIFEST.TXT, INVENT.BIN, PLAN.BIN, MONITOR.BIN, perhaps
//! INJECT.TXT, EXPECTED.TXT (the outcome the harness requires and the QEMU
//! machine) and BUILDS.TXT (which boot-stage and monitor builds the
//! experiment is defined for). Host only.
//!
//!   cargo run -p openpar-boot-stage --example entry-inputs -- OUTDIR MONITOR MONITOR-EXPERIMENTS
#[path = "../tests/common/mod.rs"]
mod common;
use common::*;
use openpar_native_model::bootstrap::{self, Digest, Manifest, MonitorKind};
use std::fs;
use std::path::Path;

const N: u32 = 3;
const BASE: &str = "smp=3 memory=1G";
/// A verified block goes on to bring-up; three processors, all
/// started and parked. (qemu is part of the text.)
const INIT3: &str = "monitor initialized\nqemu smp=3 memory=1G\naccount expected=3 observed=3 monitor=1 partition=2 unassigned=0 unavailable=0 started=2 missing=0 duplicate=0 delayed=0 late=0 contradictory=0 incomplete=0 interference=0\ncpus bsp parked parked\napics 0 1 2";

struct Case {
    name: &'static str,
    /// "default" or "experiments", for the boot stage and the monitor.
    stage: &'static str,
    monitor: &'static str,
    inject: &'static str,
    expected: &'static str,
    qemu: &'static str,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let monitor = fs::read(&args[2]).expect("monitor image");
    let monitor_x = fs::read(&args[3]).expect("experimental monitor image");
    let cases = [
        // C1: entry and verified handover; repeated for identity evidence.
        Case {
            name: "c1-verified",
            stage: "default",
            monitor: "default",
            inject: "",
            expected: INIT3,
            qemu: "",
        },
        // A bootstrap version 2 manifest naming the inert placeholder is refused.
        Case {
            name: "c1b-n1c-inert",
            stage: "default",
            monitor: "inert",
            inject: "",
            expected: "refused manifest MonitorNotAllowed",
            qemu: BASE,
        },
        // C2: the block altered on its way, experimental boot stage.
        Case {
            name: "c2a-block-corrupt",
            stage: "experiments",
            monitor: "default",
            inject: "block-corrupt\n",
            expected: "monitor refused 0x105",
            qemu: BASE,
        },
        Case {
            name: "c2b-block-truncate",
            stage: "experiments",
            monitor: "default",
            inject: "block-truncate\n",
            expected: "monitor refused 0x105",
            qemu: BASE,
        },
        Case {
            name: "c2c-block-version-1",
            stage: "experiments",
            monitor: "default",
            inject: "block-version-1\n",
            expected: "monitor refused 0x102",
            qemu: BASE,
        },
        Case {
            name: "c2d-boot-mismatch",
            stage: "experiments",
            monitor: "default",
            inject: "boot-mismatch\n",
            expected: "monitor refused 0x108",
            qemu: BASE,
        },
        Case {
            name: "c2e-block-elsewhere",
            stage: "experiments",
            monitor: "default",
            inject: "block-elsewhere\n",
            expected: "monitor refused 0x3",
            qemu: BASE,
        },
        // C2 control: the same injection file, default boot stage: no effect.
        Case {
            name: "c2c-control-default",
            stage: "default",
            monitor: "default",
            inject: "block-corrupt\n",
            expected: INIT3,
            qemu: "",
        },
        // C3: what the transfer needs is unavailable: refusal at F0.
        Case {
            name: "c3a-monitor-memory",
            stage: "experiments",
            monitor: "default",
            inject: "occupy-monitor\n",
            expected: "refused unavailable monitor-memory",
            qemu: BASE,
        },
        Case {
            name: "c3b-startup-page",
            stage: "experiments",
            monitor: "default",
            inject: "occupy-startup\n",
            expected: "refused unavailable startup-page",
            qemu: BASE,
        },
        Case {
            name: "c3c-no-rdseed",
            stage: "default",
            monitor: "default",
            inject: "",
            expected: "refused identity unavailable",
            qemu: "smp=3 memory=1G cpu=max,-rdseed",
        },
        // C4: the bootstrap heap overwritten before the transfer.
        Case {
            name: "c4-heap-scrubbed",
            stage: "experiments",
            monitor: "default",
            inject: "scrub-heap\n",
            expected: INIT3,
            qemu: "",
        },
        // C4's controls, without the scrub and with the
        // default boot stage given C4's file.
        Case {
            name: "c4-control",
            stage: "experiments",
            monitor: "default",
            inject: "",
            expected: INIT3,
            qemu: "",
        },
        Case {
            name: "c4-control-default",
            stage: "default",
            monitor: "default",
            inject: "scrub-heap\n",
            expected: INIT3,
            qemu: "",
        },
        // C5: a processor exception in the monitor after verification,
        // selected through R8 by the experimental boot stage.
        Case {
            name: "c5-exception",
            stage: "experiments",
            monitor: "experiments",
            inject: "monitor-exception\n",
            expected: "monitor exception 6",
            qemu: BASE,
        },
    ];
    for c in cases {
        let image = match c.monitor {
            "default" => monitor.clone(),
            "experiments" => monitor_x.clone(),
            _ => bootstrap::inert_monitor(),
        };
        let mut i = good_n1c(N, &image);
        if c.monitor == "inert" {
            i.manifest = bootstrap::encode_n1c(&Manifest {
                plan: Digest::of(&i.plan),
                inventory: Digest::of(&i.inventory),
                sequencer: 1,
                monitor: Digest::of(&image),
                monitor_kind: MonitorKind::Inert,
            })
            .into_bytes();
        }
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
        // What the run must show about the injection itself.
        let injection = match c.name {
            "c4-heap-scrubbed" => "injection heap-scrubbed\n",
            "c4-control" | "c4-control-default" => "injection heap-intact\n",
            _ => "",
        };
        fs::write(
            d.join("EXPECTED.TXT"),
            format!("{}\nqemu {}\n{injection}", c.expected, c.qemu),
        )
        .unwrap();
        fs::write(
            d.join("BUILDS.TXT"),
            format!("boot-stage {}\nmonitor {}\n", c.stage, c.monitor),
        )
        .unwrap();
    }
}
