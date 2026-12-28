// SPDX-License-Identifier: Apache-2.0
//! Writes the synthetic inputs of the boot-stage experiments, one directory each:
//! MANIFEST.TXT, INVENT.BIN, PLAN.BIN, MONITOR.BIN, and EXPECTED.TXT, the
//! outcome the harness requires. Host only; nothing here runs in the guest.
//!
//!   cargo run -p openpar-boot-stage --example boot-inputs -- OUTDIR
#[path = "../tests/common/mod.rs"]
mod common;
use common::*;
use openpar_core::Extent;
use openpar_native_model::bootstrap::{self, MonitorKind};
use openpar_native_model::bundle::*;
use std::fs;
use std::path::Path;

/// The machine every experiment boots unless it says otherwise: three
/// processors, 1 GiB.
const N: u32 = 3;

fn write(dir: &Path, name: &str, i: &Inputs, expected: &str, qemu: &str) {
    let d = dir.join(name);
    fs::create_dir_all(&d).unwrap();
    for (f, b) in [
        ("MANIFEST.TXT", &i.manifest),
        ("INVENT.BIN", &i.inventory),
        ("PLAN.BIN", &i.plan),
        ("MONITOR.BIN", &i.monitor),
    ] {
        // An empty input is an absent file.
        if !b.is_empty() {
            fs::write(d.join(f), b).unwrap();
        }
    }
    fs::write(d.join("EXPECTED.TXT"), format!("{expected}\nqemu {qemu}\n")).unwrap();
}

fn main() {
    let out = std::env::args().nth(1).expect("OUTDIR");
    let dir = Path::new(&out);
    let base = "smp=3 memory=1G";
    let g = good(N);
    let edit = |f: &dyn Fn(&mut Inputs)| {
        let mut i = good(N);
        f(&mut i);
        i
    };
    let manifest_line = |from: &str, to: &str| {
        let text = String::from_utf8(g.manifest.clone())
            .unwrap()
            .replacen(from, to, 1);
        edit(&move |i: &mut Inputs| i.manifest = text.clone().into_bytes())
    };
    write(
        dir,
        "06-inert-exit",
        &g,
        "halt exited attempts=1 first=0 second=0",
        base,
    );
    // The handover block the host prepares from the same inputs: the boot
    // stage must print exactly this (injection 9).
    fs::write(dir.join("06-inert-exit").join("BLOCK.HEX"), block_hex(&g)).unwrap();
    // Experiments 7 and 8, for the emulation-experiments build only: the
    // memory map changes after it is read, once, then twice.
    for (name, inject, want) in [
        (
            "07-stale-map-once",
            "change-map-once\n",
            "halt exited attempts=2 first=0x8000000000000002 second=0",
        ),
        (
            "08-stale-map-twice",
            "change-map-twice\n",
            "halt exit-failed attempts=2 first=0x8000000000000002 second=0x8000000000000002",
        ),
        // Control, for the default build only: the injection of experiment 8
        // is on the volume and must have no effect, one attempt, success.
        (
            "08c-default-ignores-injection",
            "change-map-twice\n",
            "halt exited attempts=1 first=0 second=0",
        ),
    ] {
        write(dir, name, &g, want, base);
        fs::write(dir.join(name).join("INJECT.TXT"), inject).unwrap();
        fs::write(dir.join(name).join("BLOCK.HEX"), block_hex(&g)).unwrap();
    }
    write(
        dir,
        "01a-no-manifest",
        &edit(&|i| i.manifest.clear()),
        "refused missing MANIFEST.TXT",
        base,
    );
    write(
        dir,
        "01b-admission-record",
        &edit(&|i| i.manifest = b"openpar-admission 2\n".to_vec()),
        "refused manifest AdmissionRecord",
        base,
    );
    write(
        dir,
        "01c-purpose",
        &manifest_line("purpose emulation-only", "purpose physical"),
        "refused manifest Purpose",
        base,
    );
    write(
        dir,
        "01d-admission",
        &manifest_line("admission none", "admission hardware"),
        "refused manifest Admission",
        base,
    );
    write(
        dir,
        "01e-environment-line",
        &manifest_line("environment qemu-ovmf", "environment physical"),
        "refused manifest Environment",
        base,
    );
    write(
        dir,
        "01f-executable-monitor",
        &manifest_line(" inert", " executable"),
        "refused manifest MonitorNotAllowed",
        base,
    );
    write(
        dir,
        "02-no-hypervisor",
        &g,
        "refused environment",
        "smp=3 memory=1G cpu=max,-hypervisor",
    );
    write(
        dir,
        "03a-plan-digest",
        &edit(&|i| i.plan.push(0)),
        "refused digest PLAN.BIN",
        base,
    );
    write(
        dir,
        "03b-inventory-digest",
        &edit(&|i| i.inventory[9] ^= 1),
        "refused digest INVENT.BIN",
        base,
    );
    write(
        dir,
        "03c-monitor-digest",
        &edit(&|i| i.monitor[100] = 0x90),
        "refused entry DigestMismatch",
        base,
    );
    let overlap = {
        let mut p = plan(N);
        p.claims[2].memory = p.claims[1].memory.clone();
        let inventory = encode_inventory(&inventory(N, Extent::new(32 * MIB, 512 * MIB)));
        let plan = encode_plan(&p);
        let monitor = bootstrap::inert_monitor();
        let manifest = manifest_for(&inventory, &plan, &monitor, MonitorKind::Inert);
        Inputs {
            manifest,
            inventory,
            plan,
            monitor,
        }
    };
    write(dir, "04-ownership", &overlap, "refused ownership", base);
    write(
        dir,
        "05a-processors",
        &g,
        "refused discovery Processors",
        "smp=4 memory=1G",
    );
    let beyond = {
        let inventory = encode_inventory(&inventory(N, Extent::new(32 * MIB, 2048 * MIB)));
        let plan = encode_plan(&plan(N));
        let monitor = bootstrap::inert_monitor();
        let manifest = manifest_for(&inventory, &plan, &monitor, MonitorKind::Inert);
        Inputs {
            manifest,
            inventory,
            plan,
            monitor,
        }
    };
    write(dir, "05b-memory", &beyond, "refused discovery Memory", base);
}

/// The handover block for these inputs, as the boot stage derives it.
fn block_hex(i: &Inputs) -> String {
    use openpar_native_model::authorization::{BootId, PlanId};
    use openpar_native_model::handover;
    let first = |d: bootstrap::Digest| u64::from_be_bytes(d.0[..8].try_into().unwrap());
    let id = PlanId(first(bootstrap::Digest::of(&i.plan)));
    let boot = BootId(first(bootstrap::Digest::of(&i.manifest)));
    let inventory = decode_inventory(&i.inventory).unwrap();
    let plan = decode_plan(&i.plan).unwrap();
    let block = validate(&inventory, &plan, |v| {
        handover::encode(&handover::prepare(&v, id, boot))
    })
    .unwrap();
    assert!(handover::decode(&block, id, boot).is_ok());
    block.iter().map(|b| format!("{b:02x}")).collect()
}
