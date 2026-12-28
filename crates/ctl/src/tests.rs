// SPDX-License-Identifier: Apache-2.0
use super::*;
use openpar_core::capability::Evidence;
use openpar_core::{Applicability, Freshness, Origin};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../fixtures/", $name))
    };
}
pub(crate) use fixture;
pub const INV: &str = fixture!("server.inv");
pub const GOOD: &str = fixture!("two.plan");

/// Exact bytes, so any change in placement, order or wording shows up. Run
/// with OPENPAR_BLESS=1 to rewrite the files, then review the difference.
pub fn golden(name: &str, got: Result<String>) {
    let path = format!(
        "{}/../../fixtures/golden/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let got = match got {
        Ok(report) => report,
        Err(reasons) => reasons.iter().map(|r| r.text() + "\n").collect(),
    };
    // These two change with every source that decides. policy.txt pins that.
    let pinned = |l: &str| match l.rsplit_once(' ') {
        Some((what @ ("identity policy" | "identity admission"), _)) => format!("{what} ...\n"),
        _ => format!("{l}\n"),
    };
    let got: String = got.lines().map(pinned).collect();
    if env::var_os("OPENPAR_BLESS").is_some() {
        fs::write(&path, &got).unwrap();
    }
    assert_eq!(got, fs::read_to_string(&path).unwrap(), "{name}");
}

#[test]
fn golden_placements() {
    let auto = fixture!("plan/automatic.plan");
    golden("two.txt", simulate(INV, GOOD));
    golden("conflict.txt", simulate(INV, fixture!("conflict.plan")));
    golden(
        "dual-socket.txt",
        simulate(fixture!("inventory/dual-socket.inv"), auto),
    );
    golden("smt.txt", simulate(fixture!("inventory/smt.inv"), auto));
    golden(
        "asymmetric.txt",
        simulate(fixture!("inventory/asymmetric.inv"), auto),
    );
    golden(
        "sparse-ids.txt",
        simulate(
            fixture!("inventory/sparse-ids.inv"),
            fixture!("plan/small.plan"),
        ),
    );
    golden(
        "many-cores.txt",
        simulate(
            fixture!("inventory/many-cores.inv"),
            fixture!("plan/large.plan"),
        ),
    );
    golden(
        "fragmented.txt",
        simulate(
            fixture!("inventory/fragmented.inv"),
            fixture!("plan/fragmented.plan"),
        ),
    );
}

#[test]
fn golden_admissions() {
    let plan = fixture!("plan/restartable.plan");
    let model = fixture!("profile/model.profile");
    golden("admit-model.txt", admission(INV, plan, model));
    golden(
        "admit-built-only.txt",
        admission(
            INV,
            fixture!("plan/restartable-compiled.plan"),
            fixture!("profile/built-only.profile"),
        ),
    );
    let reviewed = fixture!("plan/restartable-reviewed.plan");
    let profile = fixture!("profile/source-review.profile");
    golden("admit-reviewed.txt", admission(INV, reviewed, profile));
    let other = fixture!("inventory/smt.inv");
    let refused = admission(other, plan, model).unwrap_err();
    assert!(refused[0].line.starts_with("E_SCOPE_MISMATCH"));
}

#[test]
fn invalid_inventories_give_the_documented_code() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/invalid");
    let mut seen = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        let want = text
            .lines()
            .next()
            .unwrap()
            .strip_prefix("# expect ")
            .unwrap();
        let got = simulate(&text, GOOD).unwrap_err();
        assert!(
            got.iter().any(|r| r.line.split(' ').next() == Some(want)),
            "{path:?} {got:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 16);
}

/// The last of a list that was cut short.
fn cut(r: &Reason) -> bool {
    r.line.starts_with("E_LIMIT") || r.line == "E_REASONS_TRUNCATED"
}

/// Any order of rows is the same file.
#[test]
fn row_order_does_not_matter() {
    let turn = |text: &str| {
        let mut rows: Vec<_> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .collect();
        rows[1..].reverse();
        rows.join("\n")
    };
    for (inv, plan) in [
        (
            fixture!("inventory/many-cores.inv"),
            fixture!("plan/large.plan"),
        ),
        (
            fixture!("inventory/fragmented.inv"),
            fixture!("plan/fragmented.plan"),
        ),
        (
            fixture!("inventory/sparse-ids.inv"),
            fixture!("plan/small.plan"),
        ),
    ] {
        assert_eq!(simulate(&turn(inv), &turn(plan)), simulate(inv, plan));
    }
}

#[test]
fn rehearsal_reports_the_defect() {
    assert!(rehearse(INV, GOOD, None).is_ok());
    for c in Capability::ALL {
        assert_eq!(
            rehearse(INV, GOOD, Some(c.name())).unwrap_err(),
            [format!("E_REHEARSAL_FAILED capability={c}").into()]
        );
    }
    assert!(rehearse(INV, GOOD, Some("nonsense")).is_err());
}

/// The model earns its evidence on the plan at hand. Without a peer there is
/// nothing to observe, so the same profile is not enough.
#[test]
fn model_evidence_belongs_to_the_plan() {
    let model = fixture!("profile/model.profile");
    let plan = fixture!("plan/restartable.plan");
    let alone: String = plan
        .lines()
        .filter(|l| !l.contains("partition:2"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(admission(INV, plan, model).is_ok());
    let refused = admission(INV, &alone, model).unwrap_err();
    assert!(refused
        .iter()
        .all(|r| r.line.starts_with("E_EVIDENCE_INSUFFICIENT")));
    assert_eq!(refused.len(), 2);
}

#[test]
fn assumptions_about_nobody_are_refused() {
    let plan = fixture!("plan/restartable.plan");
    for who in ["partition:9", "monitor", "held:1"] {
        let odd = format!("{plan}assume {who} anything\n");
        let refused = admission(INV, &odd, fixture!("profile/model.profile")).unwrap_err();
        assert!(refused[0].line.starts_with("E_PARSE"), "{refused:?}");
    }
}

#[test]
fn every_list_of_reasons_is_bounded() {
    let bounded = |refused: Vec<Reason>| {
        assert_eq!(refused.len(), MAX_REASONS + 1);
        assert!(cut(&refused[MAX_REASONS]));
    };
    let mut inv = String::from(INV);
    for _ in 0..3_000 {
        inv.push_str("cpu 1 core 1 socket 0 node 0 kind uniform\n");
    }
    bounded(simulate(&inv, GOOD).unwrap_err());
    let mut plan = String::from("openpar-intent 2\nmonitor resident\n");
    for n in 0..1_001 {
        let _ = writeln!(plan, "claim partition:{n} memory-size 1");
        let _ = writeln!(plan, "claim partition:{n} locality any");
    }
    bounded(simulate(INV, &plan).unwrap_err());
    // Refusals multiply partitions by conditions.
    let mut inv = INV.replace("0x80000000", "0x800000000");
    let mut plan = String::from(
        "openpar-intent 2\ntarget runtime r revision 1 configuration c\nmonitor resident\n\
         claim monitor memory-size 4096\nclaim monitor locality any\n",
    );
    for n in 0..200 {
        let _ = writeln!(inv, "cpu {0} core {0} socket 0 node 0 kind uniform", n + 4);
        let _ = writeln!(plan, "claim partition:{n} core-count 1");
        let _ = writeln!(plan, "claim partition:{n} memory-size 4096");
        let _ = writeln!(plan, "claim partition:{n} locality any");
    }
    let profile = |conditions: usize| {
        let list = " c".repeat(conditions);
        format!(
            "openpar-profile 3\nruntime r\nrevision 1\nconfiguration c\n\
             platform synthetic-single\nsupport private-memory conditional{list}\n"
        )
    };
    bounded(admission(&inv, &plan, &profile(16)).unwrap_err());
    let refused = admission(&inv, &plan, &profile(17)).unwrap_err();
    assert!(refused[0].line.starts_with("E_PARSE"));
}

#[test]
fn requirements_need_a_profile() {
    let plan = fixture!("plan/restartable.plan");
    let refused = simulate(INV, plan).unwrap_err();
    assert!(refused[0].line.starts_with("E_PROFILE_REQUIRED"));
}

/// Whatever a file says about its own records, they stay a file's word.
#[test]
fn a_file_cannot_establish_trusted_evidence() {
    let reviewed = fixture!("profile/source-review.profile");
    let plan = fixture!("plan/restartable-reviewed.plan");
    let fine: String = reviewed
        .lines()
        .filter(|l| !l.starts_with("observed") && !l.starts_with("needs"))
        .map(|l| match l.split(' ').collect::<Vec<_>>()[..] {
            ["support", c, ..] => format!("support {c} supported\n"),
            _ => format!("{l}\n"),
        })
        .collect();
    let mut tried = 0;
    for method in Evidence::ALL {
        for origin in Origin::ALL {
            for applies in Applicability::ALL {
                for freshness in Freshness::ALL {
                    let mut text = fine.clone();
                    for c in Capability::ALL {
                        let _ = writeln!(
                            text,
                            "observed {c} {} passed origin {} applies {} freshness {}",
                            method.name(),
                            origin.name(),
                            applies.name(),
                            freshness.name()
                        );
                    }
                    let refused = admission(INV, plan, &text).unwrap_err();
                    let codes = refused.iter().map(|r| r.line.split(' ').next().unwrap());
                    let want = match (origin, method) {
                        (Origin::Model, _) => "E_EVIDENCE_UNVERIFIED",
                        (_, Evidence::Simulated | Evidence::HardwareObserved) => {
                            "E_EVIDENCE_UNTRUSTED"
                        }
                        _ => "E_EVIDENCE_INSUFFICIENT",
                    };
                    for code in codes {
                        assert!(code == want || code == "E_CAPABILITY_UNKNOWN", "{code}");
                    }
                    tried += 1;
                }
            }
        }
    }
    assert_eq!(tried, 135);
    // What a file says is never more than unverified.
    let stated = format!("{fine}observed guest-reboot built passed origin laboratory applies this-platform freshness current\n");
    let (_, seen) = ProfileFile::parse(&stated).unwrap().observed[0];
    assert_eq!(
        seen.provenance.integrity,
        openpar_core::Integrity::Unverified
    );
    // There is no way to state integrity.
    let odd = format!("{fine}observed guest-reboot built passed origin declared integrity authenticated applies unknown freshness unknown\n");
    assert!(admission(INV, plan, &odd).unwrap_err()[0]
        .line
        .starts_with("E_PARSE"));
}
/// No code of this program can call a record authenticated. The compiler
/// already refuses to let these crates make an `Authentication`. This search is
/// a second check, for example against a constructor added to the core later.
#[test]
fn nothing_authenticates_anything_yet() {
    for source in [
        include_str!("main.rs"),
        include_str!("format.rs"),
        include_str!("assess.rs"),
        include_str!("../../sim/src/lib.rs"),
        include_str!("../../plan/src/lib.rs"),
        include_str!("../../plan/src/identity.rs"),
        include_str!("../../capture/src/lib.rs"),
        include_str!("../../capture/src/linux.rs"),
        include_str!("../../capture/src/tables.rs"),
        // The files with unsafe code, which could forge any value.
        include_str!("../../boot-stage/src/firmware.rs"),
        include_str!("../../monitor/src/arch/mod.rs"),
        include_str!("../../probe/src/firmware.rs"),
        include_str!("../../probe/src/main.rs"),
        include_str!("../../probe/src/lib.rs"),
        include_str!("../../probe/src/discover.rs"),
        include_str!("../../tables/src/lib.rs"),
        include_str!("../../boot-stage/src/lib.rs"),
        include_str!("../../boot-stage/src/main.rs"),
        include_str!("../../monitor/src/lib.rs"),
        include_str!("../../monitor/src/main.rs"),
    ] {
        for word in ["Authenticated", "Authentication", "Stage::Hardware"] {
            assert!(!source.contains(word), "{word}");
        }
    }
}

#[test]
fn numbers_are_strict() {
    for (text, want) in [
        ("0", Some(0)),
        ("0x10", Some(16)),
        ("0xffffffffffffffff", Some(u64::MAX)),
        ("18446744073709551616", None),
        ("0x10000000000000000", None),
        ("+1", None),
        ("0x+1", None),
        ("-1", None),
        ("", None),
        ("0x", None),
        ("1_000", None),
    ] {
        assert_eq!(format::number(text), want, "{text}");
    }
}

#[test]
fn malformed_plans() {
    let refuse = |change: &dyn Fn(&str) -> String| {
        let refused = simulate(INV, &change(GOOD)).unwrap_err();
        assert!(refused[0].line.starts_with("E_"), "{refused:?}");
        refused[0].line.clone()
    };
    refuse(&|p| p.replace("openpar-intent 2", "openpar-intent 1"));
    refuse(&|_| String::new());
    refuse(&|p| format!("{p}device partition:1 02:00.0\n"));
    refuse(&|p| format!("{p}monitor resident\n"));
    refuse(&|p| format!("{p}claim partition:1 locality single-node\n"));
    refuse(&|p| format!("{p}claim partition:1 core-count 1\n"));
    refuse(&|p| format!("{p}claim partition:1 memory-size 4096\n"));
    refuse(&|p| p.replace("cores 2-3", "core-count 0"));
    refuse(&|p| p.replace("cores 2-3", "cores 3-2"));
    refuse(&|p| p.replace("cores 2-3", "cores 0-4294967295"));
    refuse(&|p| p.replace("monitor dedicated\n", ""));
    refuse(&|p| p.replace("claim partition:2 locality any\n", ""));
    refuse(&|p| p.replace("partition:2", "partition:4294967296"));
    let absent = refuse(&|p| p.replace("partition:", "held:"));
    assert_eq!(absent, "E_PARTITION_MISSING");
}

/// Small files that ask for enormous work.
#[test]
fn hostile_plans_stay_bounded() {
    let claim_all = |holders: u32, cores: &str| {
        let mut p = String::from("openpar-intent 2\nmonitor resident\n");
        for n in 0..holders {
            let _ = writeln!(p, "claim partition:{n} cores {cores}");
            let _ = writeln!(p, "claim partition:{n} memory 0x200000 0x400000");
            let _ = writeln!(p, "claim partition:{n} locality any");
        }
        p
    };
    let refused = simulate(INV, &claim_all(1024, "0-65535")).unwrap_err();
    assert!(refused[0].line.starts_with("E_PARSE"), "{refused:?}");
    let refused = simulate(INV, &claim_all(1024, "0-63")).unwrap_err();
    assert_eq!(refused.len(), MAX_REASONS + 1);
    assert!(cut(&refused[MAX_REASONS]));
    let refused = simulate(INV, &claim_all(1025, "0")).unwrap_err();
    assert!(refused[0].line.starts_with("E_PARSE"));
}

#[test]
fn oversized_files_are_refused() {
    let path = env::temp_dir().join(format!("openpar-oversized-{}", std::process::id()));
    fs::write(&path, vec![b'#'; format::MAX_FILE as usize + 1]).unwrap();
    let refused = load(path.as_os_str()).unwrap_err();
    fs::remove_file(&path).unwrap();
    assert!(refused[0].line.starts_with("E_LIMIT"));
}
