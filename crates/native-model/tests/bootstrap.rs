// SPDX-License-Identifier: Apache-2.0
//! The experimental bootstrap contract and the inert artifacts.
//! The artifacts in tests/artifacts/bootstrap are data: a manifest, the inert
//! monitor placeholder and a handover block for a synthetic plan. Nothing reads
//! them as code and nothing executes them. OPENPAR_BLESS=1 records them.
mod common;
use common::*;
use openpar_core::*;
use openpar_native_model::authorization::{BootId, PlanId};
use openpar_native_model::bootstrap::*;
use openpar_native_model::handover;
use std::path::Path;

fn manifest(kind: MonitorKind) -> Manifest {
    Manifest {
        plan: Digest::of(b"synthetic plan text for the inert N1-B artifact\n"),
        inventory: Digest::of(b"synthetic inventory text for the inert N1-B artifact\n"),
        sequencer: 1,
        monitor: Digest::of(&inert_monitor()),
        monitor_kind: kind,
    }
}

#[test]
fn the_canonical_manifest_round_trips() {
    let m = manifest(MonitorKind::Inert);
    let text = encode(&m);
    assert_eq!(parse(&text, Phase::N1B), Ok(m.clone()));
    // A bootstrap version 1 manifest is not a version 2 manifest, and version 2 refuses the inert placeholder.
    assert_eq!(parse(&text, Phase::N1C), Err(ManifestError::Header));
    assert_eq!(
        parse(&encode_n1c(&m), Phase::N1C),
        Err(ManifestError::MonitorNotAllowed)
    );
    let exec = manifest(MonitorKind::Executable);
    assert_eq!(
        parse(&encode(&exec), Phase::N1B),
        Err(ManifestError::MonitorNotAllowed)
    );
    assert_eq!(parse(&encode_n1c(&exec), Phase::N1C), Ok(exec.clone()));
    assert_eq!(
        parse(&encode_n1c(&exec), Phase::N1B),
        Err(ManifestError::Header)
    );
}

#[test]
fn the_phase_is_named_by_the_header_and_n1c_has_its_own() {
    let exec = manifest(MonitorKind::Executable);
    let inert = manifest(MonitorKind::Inert);
    assert_eq!(phase_of(&encode(&inert)), Some(Phase::N1B));
    assert_eq!(phase_of(&encode_n1c(&exec)), Some(Phase::N1C));
    assert_eq!(phase_of("openpar-admission 2\n"), None);
    assert_eq!(phase_of(""), None);
    let text = encode_n1c(&exec);
    assert!(
        text.starts_with("openpar-experimental-bootstrap 2\nphase n1c\npurpose emulation-only\n")
    );
    // The phase line is required, verbatim, once.
    for bad in [
        text.replacen("phase n1c\n", "", 1),
        text.replacen("phase n1c", "phase n1b", 1),
        text.replacen("phase n1c\n", "phase n1c\nphase n1c\n", 1),
    ] {
        assert!(parse(&bad, Phase::N1C).is_err(), "{bad}");
    }
    // Neither phase accepts an admission record.
    for phase in [Phase::N1B, Phase::N1C] {
        assert_eq!(
            parse("openpar-admission 2\nplan x\n", phase),
            Err(ManifestError::AdmissionRecord)
        );
    }
}

#[test]
fn an_admission_can_never_be_read_as_a_bootstrap() {
    for text in [
        "openpar-admission 2\nplan x\n",
        "openpar-admission 1\n",
        "  openpar-admission 2\n",
    ] {
        assert_eq!(parse(text, Phase::N1B), Err(ManifestError::AdmissionRecord));
    }
    let good = encode(&manifest(MonitorKind::Inert));
    let swap = |from: &str, to: &str| parse(&good.replacen(from, to, 1), Phase::N1B);
    use ManifestError::*;
    assert_eq!(swap("admission none", "admission hardware"), Err(Admission));
    assert_eq!(
        swap("admission none", "admission authenticated"),
        Err(Admission)
    );
    assert_eq!(
        swap("purpose emulation-only", "purpose physical"),
        Err(Purpose)
    );
    assert_eq!(
        swap("environment qemu-ovmf", "environment physical"),
        Err(Environment)
    );
    assert_eq!(
        swap(
            "openpar-experimental-bootstrap 1",
            "openpar-experimental-bootstrap 2"
        ),
        Err(Header)
    );
}

#[test]
fn only_the_exact_canonical_form_is_read() {
    use ManifestError::*;
    let good = encode(&manifest(MonitorKind::Inert));
    let lines: Vec<&str> = good.lines().collect();
    // Every line missing, every pair swapped, an extra line, no final newline.
    for skip in 1..lines.len() {
        let text: String = lines
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        assert!(parse(&text, Phase::N1B).is_err(), "without line {skip}");
    }
    for a in 1..lines.len() - 1 {
        let mut l = lines.clone();
        l.swap(a, a + 1);
        let text: String = l.iter().map(|l| format!("{l}\n")).collect();
        assert!(
            parse(&text, Phase::N1B).is_err(),
            "lines {a} and {} swapped",
            a + 1
        );
    }
    assert!(parse(&format!("{good}x-extra 1\n"), Phase::N1B).is_err());
    assert!(parse(good.trim_end(), Phase::N1B).is_err());
    let upper = good.replacen(
        &good.lines().nth(4).unwrap()[5..],
        &good.lines().nth(4).unwrap()[5..].to_uppercase(),
        1,
    );
    assert_eq!(parse(&upper, Phase::N1B), Err(DigestText(4)));
    assert_eq!(
        parse(&good.replacen("sequencer 1", "sequencer 01", 1), Phase::N1B),
        Err(Sequencer)
    );
    assert_eq!(
        parse(&good.replacen(" inert", " sleeping", 1), Phase::N1B),
        Err(Line(7))
    );
}

#[test]
fn an_inert_monitor_is_never_entered() {
    let image = inert_monitor();
    assert_eq!(image.len(), INERT_SIZE);
    assert!(image[INERT_MAGIC.len() + INERT_TEXT.len()..]
        .iter()
        .all(|&b| b == 0));
    assert!(is_inert(&image));
    let inert = manifest(MonitorKind::Inert);
    assert_eq!(entry(&inert, &image), Ok(Entry::NeverEnter));
    let mut changed = image.clone();
    changed[INERT_SIZE - 1] = 0x90;
    assert!(!is_inert(&changed));
    assert_eq!(entry(&inert, &changed), Err(EntryError::DigestMismatch));
    // The placeholder called executable, and something else called inert.
    assert_eq!(
        entry(&manifest(MonitorKind::Executable), &image),
        Err(EntryError::KindMismatch)
    );
    let other = Manifest {
        monitor: Digest::of(&changed),
        ..manifest(MonitorKind::Inert)
    };
    assert_eq!(entry(&other, &changed), Err(EntryError::KindMismatch));
}

#[test]
fn the_inert_n1b_artifacts_are_as_recorded() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/artifacts/bootstrap");
    let m = manifest(MonitorKind::Inert);
    let block = {
        let (machine, a) = plain(2);
        with_plan(&machine, a, |plan| {
            let b = handover::prepare(&plan, PlanId(0x0a11), BootId(0xb007));
            handover::encode(&b)
        })
    };
    // The handover block decodes and checks, as the monitor would.
    assert!(handover::decode(&block, PlanId(0x0a11), BootId(0xb007)).is_ok());
    let files: [(&str, Vec<u8>); 3] = [
        ("manifest.txt", encode(&m).into_bytes()),
        ("monitor.inert", inert_monitor()),
        ("handover.bin", block),
    ];
    let bless = std::env::var_os("OPENPAR_BLESS").is_some();
    for (name, bytes) in files {
        let path = dir.join(name);
        if bless {
            std::fs::write(&path, &bytes).unwrap();
        } else {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                bytes,
                "{name} differs (OPENPAR_BLESS=1 to record)"
            );
        }
    }
    let _ = Holder::Monitor;
}
