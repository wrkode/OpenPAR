// SPDX-License-Identifier: Apache-2.0
//! Captures, devices, identities, drift and machine-readable reasons.
use super::tests::{fixture, golden, GOOD, INV};
use super::*;
use std::path::PathBuf;

const TWO_NICS: &str = fixture!("plan/two-nics.plan");
const MODEL: &str = fixture!("profile/model-server.profile");
const REVIEWED: &str = fixture!("profile/source-review-server.profile");

/// First word of each reason.
fn codes<T>(result: Result<T>) -> Vec<String> {
    let Err(reasons) = result else {
        panic!("was accepted");
    };
    let code = |r: &Reason| r.line.split([' ', '\n']).next().unwrap().to_string();
    reasons.iter().map(code).collect()
}
/// The synthetic captures predate completeness rows, so what they gave is
/// reproduced under legacy completeness, asked for explicitly for this test's
/// thread; diff_tests and the core's boundary tests check the
/// refusal without it.
fn captured(facts: &str) -> String {
    crate::format::LEGACY_COMPLETENESS.set(true);
    import(facts, "synthetic-server", 4).unwrap()
}

#[test]
fn golden_captures() {
    let plain = |facts| import(facts, "x", 4);
    golden(
        "import-laptop-uniform.txt",
        plain(fixture!("capture/laptop-uniform.facts")),
    );
    // Construction 3 stays as it was, for the records that name it.
    golden(
        "import-laptop-uniform-construction3.txt",
        import(fixture!("capture/laptop-uniform.facts"), "x", 3),
    );
    golden(
        "import-contradictory.txt",
        plain(fixture!("capture/contradictory.facts")),
    );
    golden(
        "import-fragmented.txt",
        plain(fixture!("capture/fragmented.facts")),
    );
    let odd = fixture!("capture/cache-contradictory.facts");
    assert_eq!(codes(plain(odd)), ["E_CACHE_CONTRADICTORY"]);
    let hybrid = captured(fixture!("capture/laptop-hybrid.facts"));
    golden(
        "hybrid-kinds.txt",
        simulate(&hybrid, fixture!("plan/kinds.plan")),
    );
    golden("assess-laptop-hybrid.txt", assess(&hybrid, Some(REVIEWED)));
    let numa = captured(fixture!("capture/server-dual-numa.facts"));
    golden("numa.txt", simulate(&numa, fixture!("plan/numa.plan")));
    golden(
        "separate-failure.txt",
        simulate(&numa, fixture!("plan/separate-failure.plan")),
    );
}
#[test]
fn golden_device_admissions() {
    let admit = |facts| admission(&captured(facts), TWO_NICS, MODEL);
    golden(
        "nics-server-single.txt",
        admit(fixture!("capture/server-single.facts")),
    );
    golden(
        "nics-many-cores.txt",
        admit(fixture!("capture/server-many-cores.facts")),
    );
    golden(
        "nics-multi-segment.txt",
        admit(fixture!("capture/multi-segment.facts")),
    );
    golden(
        "nics-shared-dma-group.txt",
        admit(fixture!("capture/shared-dma-group.facts")),
    );
    golden(
        "nics-shared-reset.txt",
        admit(fixture!("capture/shared-reset.facts")),
    );
    golden(
        "nics-remapping-incomplete.txt",
        admit(fixture!("capture/remapping-incomplete.facts")),
    );
    let segments = captured(fixture!("capture/multi-segment.facts"));
    let plan = fixture!("plan/two-nics-reviewed.plan");
    golden("nics-reviewed.txt", admission(&segments, plan, REVIEWED));
}
#[test]
fn golden_virtual_functions() {
    let card = captured(fixture!("capture/sriov.facts"));
    let whole = fixture!("plan/virtual-whole.plan");
    golden("virtual-whole.txt", admission(&card, whole, MODEL));
    let split = fixture!("plan/virtual-split.plan");
    golden("virtual-split.txt", admission(&card, split, MODEL));
    golden("virtual-assess.txt", assess(&card, None));
}
/// What a runtime cannot do is never passed over, whatever else is in order.
#[test]
fn an_unsupported_feature_is_never_ignored() {
    let inv = captured(fixture!("capture/server-single.facts"));
    assert!(admission(&inv, TWO_NICS, MODEL).is_ok());
    let needed = [
        ("dma-remapping", 3),
        ("interrupt-remapping", 3),
        ("device-reset-containment", 2),
        ("exclusive-cpu", 2),
        ("private-memory", 2),
        ("operator-relaunch", 2),
        ("host-independence", 1),
    ];
    for (c, times) in needed {
        let supported = format!("support {c} supported");
        assert!(MODEL.contains(&supported));
        for (word, code) in [
            ("unsupported", "E_CAPABILITY_UNSUPPORTED"),
            ("unknown", "E_CAPABILITY_UNKNOWN"),
        ] {
            let weak = MODEL.replace(&supported, &format!("support {c} {word}"));
            assert_eq!(
                codes(admission(&inv, TWO_NICS, &weak)),
                vec![code; times],
                "{c}"
            );
        }
        let silent = MODEL.replace(&format!("{supported}\n"), "");
        let refused = codes(admission(&inv, TWO_NICS, &silent));
        assert_eq!(refused, vec!["E_CAPABILITY_UNKNOWN"; times], "{c}");
    }
    for extra in ["limit processors 15", "limit segments 0", "needs tpm"] {
        assert!(admission(&inv, TWO_NICS, &format!("{MODEL}{extra}\n")).is_err());
    }
}

/// Each of these was once admitted.
#[test]
fn captures_that_once_got_through() {
    let facts = fixture!("capture/server-single.facts");
    let admit = |facts: &str| admission(&captured(facts), TWO_NICS, MODEL);
    let row = |at: &str| {
        facts
            .lines()
            .find(|l| l.contains(&format!("device at={at} ")))
            .unwrap()
    };
    let nvme = row("0000:01:00.0");
    let open = nvme.replace("dma-group=20 remap=yes", "dma-group=none remap=no");
    assert_ne!(open, nvme);
    let got = codes(admit(&facts.replace(nvme, &open)));
    assert_eq!(got, ["E_DEVICE_UNCONTAINED"; 2]);
    let sibling = "device at=0000:03:00.1 class=020000 parent=0000:00:1c.0 firmware-dma=no\n";
    let got = codes(admit(&format!("{facts}{sibling}")));
    assert_eq!(got, ["E_DOMAIN_UNKNOWN"; 2]);
    let seen = assess(&captured(&facts.replace(nvme, &open)), None).unwrap();
    assert!(seen.contains("every plan is blocked: 0000:01:00.0 could"));
    let seen = assess(&captured(&format!("{facts}{sibling}")), None).unwrap();
    assert!(
        seen.contains("its neighbor 0000:03:00.1 is unknown"),
        "{seen}"
    );
    let dark = facts.replace("pci list=complete", "pci list=unknown");
    let seen = assess(&captured(&dark), None).unwrap();
    assert!(seen.contains("every plan is blocked: the list of devices"));
    assert!(codes(admit(&dark)).contains(&"E_DEVICE_LIST_UNKNOWN".to_string()));
}
/// Only the model itself earns the evidence of the model.
#[test]
fn another_model_is_another_runtime() {
    let inv = captured(fixture!("capture/server-single.facts"));
    for (from, to) in [
        ("revision 1", "revision 999"),
        ("configuration two-partitions", "configuration nonsense"),
    ] {
        let intent = TWO_NICS.replace(from, to);
        let profile = MODEL.replace(from, to);
        assert!(intent != TWO_NICS && profile != MODEL);
        let got = codes(admission(&inv, &intent, &profile));
        assert!(
            got.iter().all(|c| c == "E_EVIDENCE_INSUFFICIENT"),
            "{got:?}"
        );
    }
    let odd = format!("{REVIEWED}observed guest-reboot documented passed origin declared applies unknown freshness unknown\n")
        .replace("support guest-reboot unsupported\n", "");
    let got = codes(admission(
        &inv,
        fixture!("plan/two-nics-reviewed.plan"),
        &odd,
    ));
    assert_eq!(got, ["E_PARSE"], "an observation without a statement");
}
#[test]
fn drift_invalidates_a_plan() {
    let before = captured(fixture!("capture/drift-before.facts"));
    let after = captured(fixture!("capture/drift-after.facts"));
    let plan = resolve(&before, TWO_NICS).unwrap();
    assert!(verify(&before, &plan, Some(TWO_NICS)).is_ok());
    golden("drift.txt", verify(&after, &plan, None));
    // Even a change that the plan does not touch refuses it. Then there is no
    // other reason, and resolving again gives the same placement.
    let spare = before.replace("feature vmx yes", "feature vmx unknown");
    assert_eq!(codes(verify(&spare, &plan, None)), ["E_INVENTORY_DRIFT"]);
    let again = resolve(&spare, TWO_NICS).unwrap();
    let claims = |p: &str| -> Vec<String> {
        let rows = p.lines().filter(|l| l.starts_with("claim"));
        rows.map(String::from).collect()
    };
    assert_eq!(claims(&again), claims(&plan));
    assert_ne!(again, plan);
    let other = TWO_NICS.replace("core-count 2", "core-count 3");
    assert_eq!(
        codes(verify(&before, &plan, Some(&other))),
        ["E_INTENT_DRIFT"]
    );
}
/// A plan that is still valid, but is not what was asked for.
#[test]
fn a_plan_that_lost_a_row_is_noticed() {
    let inv = captured(fixture!("capture/drift-before.facts"));
    let plan = resolve(&inv, TWO_NICS).unwrap();
    for (from, to) in [
        ("claim partition:2 device 0000:04:00.0\n", ""),
        (
            "claim partition:2 cores 4\n",
            "claim partition:2 cores 10\n",
        ),
        ("monitor resident\n", "# comment\nmonitor resident\n"),
    ] {
        assert!(plan.contains(from), "{from}");
        let changed = plan.replace(from, to);
        assert!(verify(&inv, &changed, None).is_ok());
        let result = verify(&inv, &changed, Some(TWO_NICS));
        if to.contains('#') {
            assert!(result.is_ok(), "a comment changes nothing");
        } else {
            assert_eq!(codes(result), ["E_PLAN_ALTERED"]);
        }
    }
}
/// A decision ends with any change to what it was based on, and the reason
/// names that part.
#[test]
fn a_decision_holds_only_for_what_was_judged() {
    let inv = captured(fixture!("capture/server-single.facts"));
    let file = |bytes: &[u8]| ("partition:1:kernel".to_string(), Digest::of(bytes));
    let kernel = file(b"kernel");
    let intent = format!("{TWO_NICS}image partition:1 kernel {}\n", kernel.1);
    let decision = decide(&inv, &intent, MODEL).unwrap();
    let again = |inv: &str, intent: &str, profile: &str, images: &[(String, Digest)]| {
        revalidate(&decision, inv, intent, profile, images)
    };
    assert!(again(&inv, &intent, MODEL, std::slice::from_ref(&kernel)).is_ok());
    let parts = |r: Result<String>| -> Vec<String> {
        let stale = |r: Reason| {
            let mut words = r.line.split(' ');
            let code = words.next().unwrap().to_string();
            match code.as_str() {
                "E_DECISION_STALE" => words.next().unwrap().to_string(),
                _ => code,
            }
        };
        r.unwrap_err().into_iter().map(stale).collect()
    };
    // Order, comments and group names are not changes.
    let mut rows: Vec<_> = inv.lines().collect();
    rows[1..].reverse();
    let same = rows.join("\n") + "\n# a comment\n";
    assert!(again(&same, &intent, MODEL, std::slice::from_ref(&kernel)).is_ok());

    // A feature that nothing needs. It is still another machine, and the plan
    // is tied to the inventory. The component that changed is named too.
    let other = format!("{inv}feature rdt yes observed hardware-advertisement\n");
    let found = parts(again(&other, &intent, MODEL, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["part=inventory", "part=topology", "part=plan"]);
    let other = format!("{inv}feature rdt yes declared firmware-description by a on b via c\n");
    let found = parts(again(&other, &intent, MODEL, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["part=inventory", "part=firmware", "part=plan"]);
    let other = format!("{inv}discovery kernel 6.1.0-synthetic\n");
    let found = parts(again(&other, &intent, MODEL, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["part=inventory", "part=discovery", "part=plan"]);
    // A record of another construction is never compared part by part.
    let legacy = crate::import(
        fixture!("capture/server-single.facts"),
        "synthetic-server",
        2,
    )
    .unwrap();
    let found = parts(again(
        &legacy,
        &intent,
        MODEL,
        std::slice::from_ref(&kernel),
    ));
    assert_eq!(found, ["E_IDENTITY_CONSTRUCTION"]);
    let old = decide(&legacy, &intent, MODEL).unwrap();
    assert!(old.starts_with("openpar-admission 1\ninventory "));
    let found = revalidate(&old, &inv, &intent, MODEL, std::slice::from_ref(&kernel));
    assert_eq!(parts(found), ["E_IDENTITY_CONSTRUCTION"]);
    assert!(revalidate(&old, &legacy, &intent, MODEL, std::slice::from_ref(&kernel)).is_ok());
    assert!(decision.starts_with("openpar-admission 2\nconstruction 4\ninventory "));
    let other = intent.replace("core-count 2", "core-count 3");
    let found = parts(again(&inv, &other, MODEL, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["part=intent", "part=plan"]);
    // A weaker limit is another statement, even if the plan stays within it.
    let other = format!("{MODEL}limit segments 9\n");
    assert_ne!(other, MODEL);
    let found = parts(again(&inv, &intent, &other, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["part=evidence"]);
    // Nothing is taken over from the decision: what is refused now is refused.
    let worse = MODEL.replace(
        "support private-memory supported",
        "support private-memory unknown",
    );
    let found = parts(again(&inv, &intent, &worse, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["E_CAPABILITY_UNKNOWN"; 2]);
    let split = inv.replace(
        "domain reset device:0000:04:00.0 device:0000:04:00.0 inferred",
        "domain reset device:0000:03:00.0 device:0000:04:00.0 inferred",
    );
    assert_ne!(split, inv);
    let found = parts(again(&split, &intent, MODEL, std::slice::from_ref(&kernel)));
    assert_eq!(found, ["E_DOMAIN_SPLIT", "part=inventory", "part=topology"]);

    let images = |given: &[(String, Digest)]| parts(again(&inv, &intent, MODEL, given));
    assert_eq!(images(&[file(b"another kernel")]), ["E_IMAGE_CHANGED"]);
    let other = ("partition:2:kernel".to_string(), kernel.1);
    assert_eq!(images(&[kernel.clone(), other]), ["E_IMAGE_UNEXPECTED"]);
    assert_eq!(
        images(&[kernel.clone(), kernel.clone()]),
        ["E_IMAGE_UNEXPECTED"]
    );
    for (row, why) in [
        ("partition:7 kernel", "about nobody"),
        ("partition:1 kernel", "named twice"),
    ] {
        let odd = format!("{intent}image {row} {}\n", Digest::of(b"odd"));
        let refused = admission(&inv, &odd, MODEL).unwrap_err();
        assert!(refused[0].line.contains(why), "{}", refused[0].line);
    }
    assert_eq!(parts(again(&inv, &intent, MODEL, &[])), ["E_IMAGE_MISSING"]);

    // Rules of another release.
    let old = policy_digest(Stage::Hardware, &rules());
    let policy = policy().to_string();
    let before = decision.replace(&policy, &old.to_string());
    let found = revalidate(&before, &inv, &intent, MODEL, std::slice::from_ref(&kernel));
    assert_eq!(parts(found), ["part=policy"]);
    for bad in [
        String::new(),
        decision.replace("policy", "police"),
        format!("{decision}policy {policy}\n"),
        decision.replace(&format!("policy {policy}\n"), ""),
    ] {
        let refused = codes(revalidate(
            &bad,
            &inv,
            &intent,
            MODEL,
            std::slice::from_ref(&kernel),
        ));
        assert!(refused[0] == "E_PARSE" || refused[0] == "E_SCHEMA_VERSION");
    }
}
/// The rules in words, with the digest of the sources that apply them. A change
/// to any of those shows up here, so that whoever reviews it sees that earlier
/// decisions end.
#[test]
fn golden_policy() {
    let mut text = String::new();
    let rules = rules();
    Stage::Simulation.policy(&rules, &mut text).unwrap();
    Stage::Hardware.policy(&rules, &mut text).unwrap();
    golden("policy.txt", Ok(text));
}
#[test]
fn a_changed_plan_is_checked_like_any_other() {
    let inv = captured(fixture!("capture/drift-before.facts"));
    let plan = resolve(&inv, TWO_NICS).unwrap();
    let check = |from: &str, to: &str| {
        assert!(plan.contains(from), "{from}");
        codes(verify(&inv, &plan.replace(from, to), None))
    };
    let second = "claim partition:2 cores 4";
    assert_eq!(
        check(second, "claim partition:2 cores 2"),
        ["E_CORE_CONFLICT"]
    );
    assert_eq!(
        check(
            "partition:2 device 0000:04:00.0",
            "partition:2 device 0000:03:00.0"
        ),
        [
            "E_DEVICE_CONFLICT",
            "E_DOMAIN_SPLIT",
            "E_DOMAIN_SPLIT",
            "E_DOMAIN_SPLIT"
        ]
    );
    assert_eq!(check("monitor resident", "monitor somewhere"), ["E_PARSE"]);
    // A plan has no open requests.
    assert_eq!(check(second, "claim partition:2 core-count 1"), ["E_PARSE"]);
}

/// Canonical text is input for the same thing again.
#[test]
fn canonical_text_reads_back() {
    for facts in [
        fixture!("capture/laptop-hybrid.facts"),
        fixture!("capture/server-dual-numa.facts"),
        fixture!("capture/shared-reset.facts"),
        fixture!("capture/multi-segment.facts"),
    ] {
        let once = captured(facts);
        assert_eq!(canonical(&once).unwrap(), once);
        // Rows in another order, and groups under other names.
        let mut rows: Vec<String> = once.lines().map(String::from).collect();
        rows[1..].reverse();
        for r in rows.iter_mut().filter(|r| r.starts_with("domain")) {
            let mut words: Vec<_> = r.split(' ').map(String::from).collect();
            words[2] = format!("renamed/{}", words[2]);
            *r = words.join(" ");
        }
        assert_eq!(canonical(&rows.join("\n")).unwrap(), once);
    }
    let inv = captured(fixture!("capture/server-single.facts"));
    let plan = resolve(&inv, TWO_NICS).unwrap();
    let shown = verify(&inv, &plan, None).unwrap();
    let digest = Digest::of(plan.as_bytes());
    assert!(shown.contains(&format!("identity plan {digest}")));
}

#[test]
fn identities_by_kind_of_file() {
    let here = |name: &str| {
        let path = format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        identify(PathBuf::from(path).as_os_str()).unwrap()
    };
    assert!(here("server.inv").starts_with("inventory sha256:"));
    assert!(here("two.plan").starts_with("intent sha256:"));
    assert!(here("profile/model.profile").starts_with("profile sha256:"));
    // Any other file is named by its bytes, as other tools would.
    let bytes = fixture!("golden/two.txt").as_bytes();
    let want = format!("artifact {}\n", Digest::of(bytes));
    assert_eq!(here("golden/two.txt"), want);
}

#[test]
fn reasons_for_programs() {
    let inv = captured(fixture!("capture/shared-reset.facts"));
    let text = json(&admission(&inv, TWO_NICS, MODEL));
    let want = r#"{"type":"reason","code":"E_DOMAIN_SPLIT","category":"UnsatisfiableConstraints","partition":"partition:1","resource":"device:0000:03:00.0","conflicting_owner":"unassigned","through":"device:0000:03:00.1","dependency":"reset","explanation":"The two resources depend on each other but do not have the same owner.","detail":"E_DOMAIN_SPLIT holder=partition:1 resource=device:0000:03:00.0 kind=reset other=device:0000:03:00.1 owner=unassigned"}
{"type":"result","accepted":false}
"#;
    assert_eq!(text, want);
    let accepted = json(&simulate(INV, GOOD));
    assert_eq!(
        accepted.lines().last(),
        Some(r#"{"type":"result","accepted":true}"#)
    );
    assert_eq!(quote("a\"b\\c\nd\u{1}é"), r#""a\"b\\c\nd\u0001é""#);
}
/// Every code that the tool can print has words to go with it.
#[test]
fn no_reason_is_internal() {
    let sources = [
        include_str!("main.rs"),
        include_str!("format.rs"),
        include_str!("../../capture/src/lib.rs"),
        include_str!("../../capture/src/linux.rs"),
    ];
    let mut seen = 0;
    for source in sources {
        for part in source.split("\"E_").skip(1) {
            let fits = |c: &char| c.is_ascii_uppercase() || *c == '_';
            let code = format!("E_{}", part.chars().take_while(fits).collect::<String>());
            assert!(reason::FILES.iter().any(|(c, _)| *c == code), "{code}");
            seen += 1;
        }
    }
    assert!(seen > 30, "{seen}");
}
#[test]
fn pci_addresses_are_strict() {
    let good = format::pci("0001:a0:1f.7").unwrap();
    assert_eq!(good.to_string(), "0001:a0:1f.7");
    for bad in [
        "00:1f.6",
        "0000:00:20.0",
        "0000:00:1f.8",
        "0000:00:1f",
        "0000:00:1f.6 ",
        "0000:00:+f.6",
        "0000:00:1f.6:0",
        "10000:00:00.0",
        "0000:0:00.0",
        "",
    ] {
        assert_eq!(format::pci(bad), None, "{bad}");
    }
}
/// However the budget runs out, the last reason says so, and nothing else is
/// blamed for it.
#[test]
fn an_unfinished_check_says_so_last() {
    let inv = captured(fixture!("capture/server-single.facts"));
    let file = document(TWO_NICS).unwrap();
    let found = |work, reasons| {
        let mut budget = Budget { work, reasons };
        let parsed = InventoryFile::parse(&inv).unwrap();
        parsed
            .with_layers(|i, _| allocate_within(i, &file.intent, &mut budget).map(|_| budget.work))
            .unwrap()
    };
    let left = found(Budget::DEFAULT.work, 9).unwrap();
    let needed = Budget::DEFAULT.work - left;
    assert!(found(needed, 9).is_ok());
    for work in (0..needed).step_by(7) {
        let last = *found(work, 9).unwrap_err().last().unwrap();
        assert_eq!(last, Finding::BudgetExhausted, "{work}");
    }
    let many = |last: &str| {
        let mut all: Vec<Reason> = vec!["E_PARSE x".into(); MAX_REASONS];
        all.push(last.into());
        codes::<()>(Err(close(all))).pop().unwrap()
    };
    assert_eq!(many("E_PARSE y"), "E_LIMIT");
    let tired: Reason = (&Finding::BudgetExhausted).into();
    let mut all: Vec<Reason> = vec!["E_PARSE x".into(); MAX_REASONS];
    all.push(tired);
    assert_eq!(close(all).len(), MAX_REASONS + 1);
    let mut all: Vec<Reason> = vec!["E_PARSE x".into(); MAX_REASONS];
    all.push((&Finding::ReasonsTruncated).into());
    let last = codes::<()>(Err(close(all))).pop().unwrap();
    assert_eq!(last, "E_REASONS_TRUNCATED");
}
#[test]
fn trials_of_the_model_are_paid_for() {
    let inv = captured(fixture!("capture/server-single.facts"));
    let paid = |work| {
        plan(&inv, TWO_NICS, |_, plan, _, left| {
            left.work = work;
            pay_for_trials(&plan, left).map(|()| work - left.work)
        })
    };
    let cost = paid(1_000_000).unwrap();
    assert!(cost > 100, "{cost}");
    assert!(paid(cost).is_ok());
    assert_eq!(codes(paid(cost - 1)), ["E_BUDGET_EXHAUSTED"]);
}
/// The program that makes simulated evidence decides as well.
#[test]
fn the_policy_covers_the_model() {
    assert_ne!(rules(), rules_digest(FRONTEND));
    assert!(openpar_sim::RULES[0].1.contains("fn trial("));
}
#[test]
fn every_code_is_documented() {
    let text = include_str!("../../../docs/specifications/resource-model.md");
    let files = reason::FILES.iter().map(|(code, _)| *code);
    let model = openpar_core::Finding::CODES.iter().copied();
    let refusals = openpar_core::capability::Refusal::CODES.iter().copied();
    for code in files.chain(model).chain(refusals) {
        assert!(text.contains(&format!("`{code}`")), "{code}");
    }
}
/// The plan and the intent are checked one after the other. Running out in
/// between must not look like a pass.
#[test]
fn verification_never_passes_with_too_little_work() {
    let inv = captured(fixture!("capture/server-single.facts"));
    let plan = resolve(&inv, TWO_NICS).unwrap();
    let passes = |work, intent| {
        let budget = Budget {
            work,
            ..Budget::DEFAULT
        };
        match verify_within(&inv, &plan, intent, budget) {
            Ok(_) => true,
            refused => {
                assert_eq!(codes(refused), ["E_BUDGET_EXHAUSTED"], "{work}");
                false
            }
        }
    };
    let least = |intent| {
        let (mut low, mut high) = (0, 1_000_000);
        assert!(passes(high, intent));
        while low < high {
            let middle = (low + high) / 2;
            if passes(middle, intent) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        high
    };
    let (one, both) = (least(None), least(Some(TWO_NICS)));
    assert!(both > one + 10, "{one} {both}");
    for work in (one..both).step_by(3) {
        assert!(!passes(work, Some(TWO_NICS)));
    }
}
#[test]
fn a_report_names_devices_that_block_every_plan() {
    let inv = captured(fixture!("capture/server-single.facts"));
    let blocked = |inv: &str| {
        let text = on_inventory(inv, |i| Ok(assess::report(i, None))).unwrap();
        let rows = text.lines().filter(|l| l.starts_with("every plan is"));
        rows.map(String::from).collect::<Vec<_>>()
    };
    assert!(blocked(&inv).is_empty());
    for state in ["no", "unknown"] {
        let change = |l: &str| match l.strip_prefix("device 0000:03:00.0 ") {
            Some(_) => l.replace("remapped yes", &format!("remapped {state}")) + "\n",
            None => format!("{l}\n"),
        };
        let open: String = inv.lines().map(change).collect();
        assert_ne!(open, inv);
        let rows = blocked(&open);
        assert!(
            rows.len() == 1 && rows[0].contains("0000:03:00.0"),
            "{rows:?}"
        );
    }
}

/// A machine that a runtime cannot take is still one that OpenPAR can
/// describe and divide. The two verdicts never mix.
#[test]
fn a_runtime_limit_does_not_make_the_machine_unsupported() {
    let hybrid = captured(fixture!("capture/laptop-hybrid.facts"));
    let narrow = REVIEWED
        .replace("limit processors 60", "limit processors 8")
        .replace("needs ept", "needs ept\nneeds sgx");
    let text = assess(&hybrid, Some(&narrow)).unwrap();
    let line = |start: &str| {
        let found = text.lines().find(|l| l.starts_with(start));
        found
            .unwrap_or_else(|| panic!("{start}: {text}"))
            .to_string()
    };
    assert!(line("summary openpar-model:").contains(": compatible"));
    let runtime = |part: &str| {
        line(&format!(
            "summary runtime example-runtime@r1/static {part}:"
        ))
    };
    assert!(runtime("limits").ends_with("limits: outside, processors 12 above 8"));
    assert!(runtime("representation").ends_with("unknown, feature sgx"));
    assert!(runtime("qualifies-this-machine")
        .ends_with("no. This is about the runtime, not about OpenPAR"));
    assert!(line("summary unknown:").contains("feature sgx"));
    assert!(line("summary needs-physical-qualification:").contains("reset="));
    // Without a profile, nothing is said about any runtime.
    let alone = assess(&hybrid, None).unwrap();
    assert!(alone.contains("summary runtime: no profile given"));
    assert!(alone.contains("summary openpar-model: compatible"));
}

/// The report answers questions about neighbors from lists it makes once. The
/// answers must be those that the core's `neighbors` gives, on every fixture.
#[test]
fn neighbors_from_lists_agree_with_the_core() {
    use openpar_core::{Domain, DomainKind, Resource};
    let mut captures: Vec<String> = vec![];
    for entry in std::fs::read_dir(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/capture"
    ))
    .unwrap()
    {
        let path = entry.unwrap().path();
        let facts = std::fs::read_to_string(&path).unwrap();
        if let Ok(inventory) = crate::import(&facts, "synthetic", 4) {
            captures.push(inventory);
            // The same machine with some boundaries left open or missing.
            let last = captures.last().unwrap().clone();
            // The first DMA boundary is open instead.
            let mut done = false;
            let open: Vec<String> = last
                .lines()
                .map(|l| match l.split(' ').collect::<Vec<_>>()[..] {
                    ["domain", "dma", _, member, basis] if !done => {
                        done = true;
                        format!("domain dma unisolated {member} {basis}")
                    }
                    _ => l.to_string(),
                })
                .collect();
            captures.push(open.join("\n") + "\n");
            let lines: Vec<&str> = last
                .lines()
                .filter(|l| !l.starts_with("domain reset"))
                .collect();
            captures.push(lines.join("\n") + "\n");
        }
    }
    let mut asked = 0;
    for text in &captures {
        let _ = on_inventory(text, |i| {
            let machine = assess::Machine::new(i);
            for (at, kind) in DomainKind::ISOLATION.into_iter().enumerate() {
                for d in i.endpoints() {
                    let mut want = Ok(());
                    for n in i.neighbors(d) {
                        let domain = i
                            .membership(kind, Resource::Device(n.address))
                            .map(|m| m.domain);
                        if domain == Some(Domain::Unisolated) {
                            want =
                                Err(format!("its neighbor {} has no {kind} boundary", n.address));
                            break;
                        }
                        if domain.is_none() {
                            want = Err(format!(
                                "{kind} boundary of its neighbor {} is unknown",
                                n.address
                            ));
                            break;
                        }
                    }
                    assert_eq!(machine.neighbors_fine(at, kind, d.address), want);
                    asked += 1;
                }
            }
            Ok(String::new())
        });
    }
    assert!(asked > 300, "{asked}");
}

const UNGROUPED: &str = fixture!("capture/laptop-ungrouped-graphics.facts");

/// The whole assessment of one synthetic laptop, word for word.
#[test]
fn golden_ungrouped_graphics() {
    let laptop = import(UNGROUPED, "synthetic-laptop", 4).unwrap();
    golden("assess-ungrouped-graphics.txt", assess(&laptop, None));
    golden(
        "assess-ungrouped-graphics-reviewed.txt",
        assess(&laptop, Some(REVIEWED)),
    );
}

/// A complete list with a device that no IOMMU group isolates still blocks
/// every plan, also plans that do not ask for that device. An incomplete list
/// blocks for a reason of its own.
#[test]
fn an_unassigned_device_without_isolation_blocks_every_plan() {
    let complete = captured(UNGROUPED);
    let text = assess(&complete, None).unwrap();
    assert!(text.contains("device-list=complete "));
    assert!(text.contains(
        "every plan is blocked: 0000:00:02.0 could reach memory or interrupts of others\n"
    ));
    assert!(!text.contains("the list of devices may be incomplete"));
    assert!(text.contains("summary openpar-model: blocked for every plan, 1 reason above\n"));
    let refused = codes(admission(&complete, TWO_NICS, MODEL));
    assert!(!refused.is_empty());
    let open = captured(&UNGROUPED.replace("pci list=complete", "pci list=unknown"));
    let text = assess(&open, None).unwrap();
    assert!(text.contains("every plan is blocked: the list of devices may be incomplete\n"));
    assert!(text.contains("summary openpar-model: blocked for every plan, 2 reasons above\n"));
    assert!(!codes(admission(&open, TWO_NICS, MODEL)).is_empty());
}

/// The sources of interrupt remapping are shown apart, with what each
/// does not prove, and only for inventories that record them.
#[test]
fn interrupt_remapping_is_explained() {
    let text = assess(&captured(UNGROUPED), None).unwrap();
    assert!(text.contains("\ninterrupt-remapping advertised=yes detected=unknown active=yes coverage=unknown sources-agree=yes qualified=no\n"), "{text}");
    assert!(text.contains(
        "\nnote: firmware describes a remapping unit that the operating system does not show"
    ));
    assert!(text.contains(
        "\nnote: the kernel said that it ignores the remapping unit of integrated graphics"
    ));
    assert!(text.contains(
        "\nnote: remapping that the operating system switched on is not hardware qualification\n"
    ));
    assert!(text.contains("interrupt-remapping (sources above)"));
    assert!(text.contains("; interrupt remapping;"));
    let old = captured(fixture!("capture/server-single.facts"));
    assert!(!assess(&old, None)
        .unwrap()
        .contains("\ninterrupt-remapping "));
}

/// Whether the runtime can describe the machine, its limits, its claims,
/// whether the profile is about this machine and what the evidence is, apart.
/// A profile about another platform qualifies nothing, and its limits can
/// still be compared.
#[test]
fn a_profile_for_another_machine_qualifies_nothing() {
    let summary = |label: &str| {
        let inventory = import(UNGROUPED, label, 4).unwrap();
        let text = assess(&inventory, Some(REVIEWED)).unwrap();
        let start = "summary runtime example-runtime@r1/static ";
        text.lines()
            .filter_map(|l| l.strip_prefix(start))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let other = summary("synthetic-laptop");
    assert_eq!(
        other,
        [
            "representation: unknown, feature interrupt-remapping",
            "limits: within the limits that the profile states",
            "capabilities: claimed=0 claimed-with-conditions=5 not-supported=4 unknown=2",
            "applies-to-this-machine: no, the profile is about platform synthetic-server",
            "evidence: insufficient, observations source-reviewed=11, of them on this machine's hardware 0; the inventory is not authenticated",
            "qualifies-this-machine: no. This is about the runtime, not about OpenPAR",
        ]
    );
    let same = summary("synthetic-server");
    assert_eq!(
        same[3],
        "applies-to-this-machine: the platform labels match, which only the operator states"
    );
    assert_eq!(same[5], other[5]);
    assert_eq!(same[1], other[1]);
}

/// Summary lines become objects of their own in machine-readable output.
#[test]
fn summaries_are_structured() {
    let laptop = import(UNGROUPED, "synthetic-laptop", 4).unwrap();
    let text = json(&assess(&laptop, Some(REVIEWED)));
    assert!(text.contains(r#"{"type":"summary","topic":"openpar-model","verdict":"blocked for every plan, 1 reason above"}"#), "{text}");
    assert!(text.contains(r#"{"type":"summary","topic":"runtime-applies-to-this-machine","runtime":"example-runtime@r1/static","verdict":"no, the profile is about platform synthetic-server"}"#));
    assert!(!text.contains(r#""text":"summary "#));
}
