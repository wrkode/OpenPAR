// SPDX-License-Identifier: Apache-2.0
//! Facts become an inventory. Nothing is lost, guessed or kept that should not
//! be.
use openpar_capture::{import, import_construction3, import_legacy};

const BASE: &str = "openpar-capture 1
granule bytes=4096
smt state=off
node id=0
cpu id=0 package=0 die=0 core=0 node=0 kind=uniform
memory start=0x100000 end=0x8000000 node=0
pci list=complete
bridge at=0000:00:01.0 secondary=1 subordinate=3 class=060400 parent=root
bridge at=0000:01:00.0 secondary=2 subordinate=2 class=060400 parent=0000:00:01.0
bridge at=0000:01:01.0 secondary=3 subordinate=3 class=060400 parent=0000:00:01.0
device at=0000:02:00.0 class=020000 parent=0000:01:00.0 dma-group=1 remap=yes line=none reset=function firmware-dma=no
device at=0000:02:00.1 class=020000 parent=0000:01:00.0 dma-group=2 remap=yes line=none reset=function firmware-dma=no
device at=0000:03:00.0 class=010802 parent=0000:01:01.0 dma-group=3 remap=yes line=none reset=function firmware-dma=no
";

fn rows(facts: &str, start: &str) -> Vec<String> {
    let out = import(facts, "x").unwrap();
    let found = out.lines().filter(|l| l.starts_with(start));
    found.map(String::from).collect()
}
fn refused(facts: &str) -> String {
    import(facts, "x").unwrap_err().join("\n")
}
fn reset_names(facts: &str) -> Vec<String> {
    let name = |l: String| l.split(' ').nth(2).unwrap().to_string();
    rows(facts, "domain reset").into_iter().map(name).collect()
}

#[test]
fn advertised_resets_are_only_inferred() {
    let resets = rows(BASE, "domain reset");
    assert_eq!(resets.len(), 3);
    assert!(resets.iter().all(|r| r.ends_with(" inferred")));
    assert!(rows(BASE, "domain dma")
        .iter()
        .all(|r| r.ends_with(" reported")));
}
#[test]
fn a_bus_reset_reaches_everything_below_the_bridge() {
    // One function on bus 2 can only be reset with its bus. Its neighbor has a
    // reset of its own, and is hit all the same. Bus 3 is not.
    let facts = BASE.replacen("reset=function", "reset=bus", 1);
    let names = reset_names(&facts);
    assert_eq!(names[0], names[1]);
    assert_ne!(names[0], names[2]);
    // The groups say nothing about that.
    assert_eq!(rows(&facts, "domain dma"), rows(BASE, "domain dma"));
    // A device right below the upper bridge pulls everything in.
    let facts =
        format!("{BASE}device at=0000:01:02.0 class=020000 parent=0000:00:01.0 reset=bus\n");
    let names = reset_names(&facts);
    assert!(names.iter().all(|n| *n == names[0]) && names.len() == 4);
    // The highest reset counts, also for a device with a nearer one.
    let names = reset_names(&facts.replacen("reset=function", "reset=bus", 1));
    assert!(names.iter().all(|n| *n == names[0]) && names.len() == 4);
}
#[test]
fn gaps_stay_gaps() {
    let facts = "openpar-capture 1
granule bytes=4096
smt state=unknown
device at=0000:02:00.0 class=020000 parent=unknown
";
    let out = import(facts, "x").unwrap();
    assert!(out.contains("smt unknown") && out.contains("pci unknown"));
    assert!(out.contains("firmware-dma unknown"));
    assert!(!out.contains("domain"));
    // Remapping without a known line, or a bus reset without a bridge.
    let facts = BASE.replace("line=none", "line=unknown");
    assert!(rows(&facts, "domain interrupt").is_empty());
    let facts = BASE.replace("parent=0000:01:01.0", "parent=root").replace(
        "dma-group=3 remap=yes line=none reset=function",
        "reset=bus",
    );
    assert_eq!(rows(&facts, "domain reset").len(), 2);
    // Without the path to the root, an unlisted bridge could reset a device.
    let facts = BASE.replacen("class=060400 parent=root", "class=060400 parent=unknown", 1);
    assert!(rows(&facts, "domain reset").is_empty());
    let facts = BASE.replace("parent=0000:01:01.0", "parent=unknown");
    assert_eq!(rows(&facts, "domain reset").len(), 2);
    // Power and failure are never concluded.
    assert!(!import(BASE, "x").unwrap().contains("power"));
}
#[test]
fn known_lack_of_a_boundary() {
    let facts = BASE
        .replace("remap=yes", "remap=no")
        .replace("dma-group=1", "dma-group=none")
        .replacen("reset=function", "reset=none", 1);
    let of = |kind: &str| {
        let all = rows(&facts, &format!("domain {kind}"));
        all.iter().filter(|r| r.contains(" unisolated ")).count()
    };
    assert_eq!((of("interrupt"), of("dma"), of("reset")), (3, 1, 1));
}
#[test]
fn shared_lines() {
    let facts = BASE.replacen("line=none", "line=17", 2);
    let lines = rows(&facts, "domain interrupt");
    assert!(lines[0].contains(" line-17 ") && lines[1].contains(" line-17 "));
    assert!(!lines[2].contains("line-"));
}
#[test]
fn one_unknown_line_could_be_any_line() {
    let facts = BASE
        .replacen("line=none", "line=17", 1)
        .replacen("line=none", "line=unknown", 1);
    // Only the device without a line keeps its boundary.
    assert_eq!(rows(&facts, "domain interrupt").len(), 1);
}
#[test]
fn a_number_is_one_number_however_it_is_written() {
    let facts = BASE
        .replace("dma-group=1 ", "dma-group=10 ")
        .replace("dma-group=2 ", "dma-group=0xa ");
    let groups = rows(&facts, "domain dma");
    let name = |n: usize| groups[n].split(' ').nth(2).unwrap().to_string();
    assert_eq!(name(0), name(1));
    let facts = BASE
        .replacen("line=none", "line=10", 1)
        .replacen("line=none", "line=0xa", 1);
    let lines = rows(&facts, "domain interrupt");
    assert_eq!(lines[0].split(' ').nth(2), lines[1].split(' ').nth(2));
}
#[test]
fn what_is_stated_replaces_what_is_concluded() {
    let facts =
        format!("{BASE}domain kind=reset name=own-x member=device:0000:02:00.0 basis=observed\n");
    let resets = rows(&facts, "domain reset");
    assert_eq!(resets.len(), 3);
    assert_eq!(
        resets[0],
        "domain reset stated-own-x device:0000:02:00.0 observed"
    );
}
#[test]
fn cores_of_different_packages_and_dies_never_collide() {
    let mut facts = BASE.to_string();
    let mut want = std::collections::BTreeSet::new();
    for (p, d, c) in [
        (0, 0, 1),
        (0, 1, 0),
        (0, 1, 1),
        (1, 0, 0),
        (1, 63, 262_143),
        (255, 63, 262_143),
    ] {
        facts += &format!("cpu id=9 package={p} die={d} core={c} node=0 kind=uniform\n");
        want.insert((p << 24) | (d << 18) | c);
    }
    // Construction 3 packs the numbers into one.
    let old = import_construction3(&facts, "x").unwrap();
    let cpus: Vec<_> = old.lines().filter(|l| l.starts_with("cpu ")).collect();
    let core = |l: &&str| l.split(' ').nth(3).unwrap().parse::<u64>().unwrap();
    let got: std::collections::BTreeSet<_> = cpus.iter().skip(1).map(core).collect();
    assert_eq!(got, want);
    for (p, d, c) in [(256, 0, 0), (0, 64, 0), (0, 0, 262_144), (u64::MAX, 0, 0)] {
        let facts = format!("{BASE}cpu id=9 package={p} die={d} core={c} node=0 kind=uniform\n");
        let found = import_construction3(&facts, "x").unwrap_err().join("\n");
        assert!(found.contains("bad id, package, die or core"), "{found}");
    }
}
#[test]
fn rounding_never_gives_away_a_reserved_byte() {
    let facts = format!(
        "{BASE}memory start=0x9000001 end=0x9003fff node=0
memory start=0xa000001 end=0xa000fff node=0
reserved start=0x200fff end=0x201001 reason=firmware
"
    );
    assert_eq!(
        rows(&facts, "memory"),
        [
            "memory 0x100000 0x8000000 node 0",
            "memory 0x9001000 0x9003000 node 0"
        ]
    );
    assert_eq!(
        rows(&facts, "reserved"),
        ["reserved 0x200000 0x202000 firmware"]
    );
    let top = "reserved start=0xfffffffffffff001 end=0xffffffffffffffff reason=firmware\n";
    assert!(refused(&format!("{BASE}{top}")).contains("too close to the end"));
    assert!(refused(&format!("{BASE}memory start=2 end=1 node=0\n")).contains("bad range"));
}
#[test]
fn unknown_names_are_errors_unless_marked() {
    let same =
        format!("{BASE}x-note whatever this is\n").replace("core=0 node", "core=0 x-os=4 node");
    assert_eq!(import(&same, "x"), import(BASE, "x"));
    for (extra, want) in [
        ("thermal zone=1\n", "unknown row"),
        ("node id=1 color=red\n", "field \"color=red\""),
        ("node id=1 id=2\n", "field \"id=2\""),
        ("node id=\n", "field \"id=\""),
        ("node 1\n", "field \"1\""),
        ("node\n", "missing id"),
    ] {
        assert!(refused(&format!("{BASE}{extra}")).contains(want), "{extra}");
    }
    assert!(refused("openpar-capture 3\n").starts_with("E_SCHEMA_VERSION"));
    assert!(refused("").starts_with("E_SCHEMA_VERSION"));
}
#[test]
fn incomplete_or_contradictory_captures() {
    let with = |extra: &str| refused(&format!("{BASE}{extra}\n"));
    // Format 2 cannot say that a processor is switched off, so it refuses.
    let legacy = import_legacy(&format!("{BASE}offline cpu=3\n"), "x").unwrap_err();
    assert!(legacy[0].contains("E_CAPTURE_INCOMPLETE processor 3"));
    // Format 3 records it, and the list of processors as incomplete.
    let offline = rows(&format!("{BASE}offline cpu=3\n"), "");
    assert!(offline.contains(&"offline 3".to_string()));
    assert!(offline.contains(&"processors unknown".to_string()));
    assert!(rows(BASE, "processors") == ["processors complete"]);
    assert!(with("smt state=on").contains("second smt row"));
    for label in ["", "a b", "lab#1", "lab\nfeature vt-d yes"] {
        assert!(import(BASE, label).unwrap_err()[0].contains("platform label"));
    }
    assert!(refused(&BASE.replace("smt state=off\n", "")).contains("no smt row"));
    assert!(with("device at=0000:04:00.0 class=0 parent=root reset=maybe").contains("bad reset"));
}
#[test]
fn every_list_of_reasons_is_bounded() {
    let facts = format!("{BASE}{}", "nonsense\n".repeat(50_000));
    assert!(import(&facts, "x").unwrap_err().len() < 1_010);
    let facts = format!("{BASE}{}", "offline cpu=1\n".repeat(50_000));
    assert!(import_legacy(&facts, "x").unwrap_err().len() < 1_010);
    let facts = format!(
        "{BASE}{}",
        "feature name=mystery state=yes\n".repeat(50_000)
    );
    assert!(import(&facts, "x").unwrap_err().len() < 1_010);
}
/// Nothing that names the machine or the moment gets through.
#[test]
fn only_the_shape_is_kept() {
    let facts = format!("{BASE}x-collected 2026-01-02\nx-host secret-host\n")
        .replace("core=0 node", "core=0 x-serial=SECRET node");
    let out = import(&facts, "label").unwrap();
    assert!(!out.to_lowercase().contains("secret") && !out.contains("2026"));
    assert!(out.contains("platform label"));
}
/// Parents that point at each other are refused by the model later. Here they
/// must not hang the import.
#[test]
fn circular_parents_end() {
    let facts = BASE
        .replace(
            "class=060400 parent=root",
            "class=060400 parent=0000:01:00.0",
        )
        .replacen("reset=function", "reset=bus", 1);
    assert!(import(&facts, "x").is_ok());
}
#[test]
fn a_comparison_has_one_of_the_known_results() {
    let with = |result: &str| format!("{BASE}check name=memory result={result}\n");
    assert_eq!(
        rows(&with("agrees"), "feature checked"),
        ["feature checked-memory yes derived"]
    );
    assert!(rows(&with("missing"), "feature checked").is_empty());
    assert!(refused(&with("differs")).contains("bad result"));
}

/// Format 3 keeps where each feature comes from: by the fixed table, or as
/// the row states it. A feature with no known source is refused, not guessed.
#[test]
fn every_feature_keeps_its_source() {
    let with = |extra: &str| format!("{BASE}{extra}\n");
    assert_eq!(
        rows(&with("feature name=vt-d state=yes"), "feature"),
        ["feature vt-d yes observed firmware-description"]
    );
    assert_eq!(
        rows(
            &with("feature name=interrupt-remapping state=yes"),
            "feature"
        ),
        ["feature interrupt-remapping yes derived"]
    );
    let declared = "feature name=smt-setting state=yes source=declared \
                    about=firmware-description by=operator on=2026-12-01 via=setup-screen";
    assert_eq!(
        rows(&with(declared), "feature"),
        ["feature smt-setting yes declared firmware-description by operator on 2026-12-01 via setup-screen"]
    );
    assert!(refused(&with("feature name=mystery state=yes")).contains("no known source"));
    let half = "feature name=x state=yes source=declared about=firmware-description";
    assert!(refused(&with(half)).contains("no known source"));
    // Format 2 keeps no source at all.
    let legacy = import_legacy(&with("feature name=vt-d state=yes"), "x").unwrap();
    assert!(legacy.contains("feature vt-d yes\n"));
}
/// The discovery environment as it was recorded, and nothing that is unknown.
#[test]
fn discovery_settings_are_kept() {
    let facts = format!(
        "{BASE}discovery setting=kernel value=6.1.0-synthetic\n\
         discovery setting=revision value=unknown\nproblem class=device-isolation\n"
    );
    let found = rows(&facts, "");
    assert!(found.contains(&"discovery kernel 6.1.0-synthetic".to_string()));
    assert!(!found.iter().any(|r| r.starts_with("discovery revision")));
    assert!(found.contains(&"problem device-isolation".to_string()));
    let legacy = import_legacy(&facts, "x").unwrap();
    assert!(!legacy.contains("discovery") && !legacy.contains("problem"));
}

/// A stated length has to end a row: what follows it may only be the
/// harness's rows, and the facts themselves may not stop inside one.
#[test]
fn a_stated_length_ends_a_row() {
    let with = |extra: &str, offset: usize| -> String {
        let mut n = BASE.len() + offset;
        loop {
            let row = format!("length bytes={n}\n");
            let want = BASE.len() + row.len() + offset;
            if want == n {
                return format!("{BASE}{row}{extra}");
            }
            n = want;
        }
    };
    // Exactly the facts, then a note: accepted.
    assert!(import(&with("x-note\n", 0), "x").is_ok());
    // The length ends inside a note, after "x-": what follows looks like a
    // note, but the facts would end in the middle of a row.
    let inside = with("x-x-note\n", 2);
    let found = import(&inside, "x").unwrap_err().join("\n");
    assert!(
        found.contains("E_CAPTURE_INCOMPLETE the facts are"),
        "{found}"
    );
}

/// Format 2 cannot say that placement rests on something not observed in
/// full, so it refuses such facts, as it refuses an offline processor
/// (`docs/specifications/resource-model.md`, "A UEFI inventory ... is never placed").
#[test]
fn legacy_refuses_what_placement_could_not_rest_on() {
    let aspects = [
        "processor-enumeration",
        "core-topology",
        "smt-topology",
        "memory",
    ];
    for aspect in aspects {
        for state in ["incomplete", "not-observed", "derived", "declared"] {
            let facts = format!("{BASE}completeness aspect={aspect} state={state}\n");
            let legacy = import_legacy(&facts, "x").unwrap_err();
            assert!(
                legacy[0].starts_with("E_CAPTURE_INCOMPLETE") && legacy[0].contains(aspect),
                "{aspect} {state}: {legacy:?}"
            );
            // Format 3 and 4 record it and still convert.
            assert!(import(&facts, "x").is_ok());
        }
        // Stated observed alone, it leaves the other three unknown.
        let observed = format!("{BASE}completeness aspect={aspect} state=observed\n");
        let legacy = import_legacy(&observed, "x").unwrap_err();
        assert_eq!(legacy.len(), 3, "{legacy:?}");
        assert!(legacy
            .iter()
            .all(|l| l.contains("is not stated, so unknown")));
        assert!(!legacy.iter().any(|l| l.contains(aspect)));
    }
    let all: String = aspects
        .iter()
        .map(|a| format!("completeness aspect={a} state=observed\n"))
        .collect();
    let all = format!("{BASE}{all}");
    assert!(import_legacy(&all, "x").is_ok());
    // Other aspects do not decide placement, and the output is as before:
    // facts that state no completeness at all predate it, and convert.
    let other = format!("{all}completeness aspect=pci state=incomplete\n");
    assert_eq!(import_legacy(&other, "x"), import_legacy(BASE, "x"));
    let alone = format!("{BASE}completeness aspect=pci state=incomplete\n");
    assert_eq!(import_legacy(&alone, "x").unwrap_err().len(), 4);
}
