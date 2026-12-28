// SPDX-License-Identifier: Apache-2.0
//! Construction 4: cores, dies and sockets named by the smallest hardware
//! thread identifier in them, with each environment's own numbers kept as
//! provenance. Every machine here is synthetic.
use super::*;
use crate::tests::fixture;
use std::collections::BTreeMap;

/// One processor: hardware identifier, package, die and core as the
/// environment numbered them, its kind, and the environment's own number.
type Cpu = (u32, u32, u32, u32, &'static str, Option<u32>);

fn facts(smt: &str, cpus: &[Cpu], extra: &str) -> String {
    let mut f = format!(
        "openpar-capture 2
discovery setting=environment value=linux
granule bytes=4096
smt state={smt}
node id=0
memory start=0x100000 end=0x80000000 node=0
pci list=complete
"
    );
    for (id, package, die, core, kind, number) in cpus {
        f += &format!("cpu id={id} package={package} die={die} core={core} node=0 kind={kind}");
        if let Some(n) = number {
            f += &format!(" number={n}");
        }
        f += "\n";
    }
    f + extra
}

/// These synthetic facts state no completeness, as records from before it
/// was recorded did, so placement on them is asked for under legacy
/// completeness, explicitly, for this test's thread.
fn inventory(facts: &str) -> String {
    crate::format::LEGACY_COMPLETENESS.set(true);
    import(facts, "synthetic", 4).unwrap()
}

/// Processor to core, socket and die, from an inventory of format 4.
fn places(inventory: &str) -> BTreeMap<u32, (u32, u32, u32)> {
    let mut found = BTreeMap::new();
    let mut dies = BTreeMap::new();
    for line in inventory.lines() {
        let w: Vec<&str> = line.split(' ').collect();
        let n = |i: usize| w[i].parse::<u32>().unwrap();
        match w[0] {
            "cpu" => {
                found.insert(n(1), (n(3), n(5), 0));
            }
            "cpu-die" => {
                dies.insert(n(1), n(2));
            }
            _ => {}
        }
    }
    for (cpu, place) in found.iter_mut() {
        place.2 = dies[cpu];
    }
    found
}

fn codes(r: Result<String>) -> Vec<String> {
    let reasons = r.unwrap_err();
    reasons
        .iter()
        .map(|r| r.line.split([' ', '\n']).next().unwrap().to_string())
        .collect()
}

/// An x2APIC-style layout: thread, core, die and package fields.
fn layout(packages: u32, dies: u32, cores: u32, threads: u32) -> Vec<Cpu> {
    let mut cpus = vec![];
    let mut number = 0;
    for p in 0..packages {
        for d in 0..dies {
            for c in 0..cores {
                for t in 0..threads {
                    let id = p << 8 | d << 5 | c << 1 | t;
                    cpus.push((id, p, d, c, "uniform", Some(number)));
                    number += 1;
                }
            }
        }
    }
    cpus
}

#[test]
fn sparse_and_x2apic_identifiers_name_their_cores() {
    let cpus = [
        (0, 0, 0, 0, "uniform", Some(0)),
        (1, 0, 0, 0, "uniform", Some(1)),
        (8, 0, 0, 4, "uniform", Some(2)),
        (9, 0, 0, 4, "uniform", Some(3)),
        // Beyond what an 8-bit APIC identifier can hold.
        (300, 1, 0, 0, "uniform", Some(4)),
        (301, 1, 0, 0, "uniform", Some(5)),
        (70_000, 2, 0, 3, "uniform", Some(6)),
        (70_001, 2, 0, 3, "uniform", Some(7)),
    ];
    let inv = inventory(&facts("on", &cpus, ""));
    let got = places(&inv);
    let core = |cpu| got[&cpu].0;
    assert_eq!(
        [0, 1, 8, 9, 300, 301, 70_000, 70_001].map(core),
        [0, 0, 8, 8, 300, 300, 70_000, 70_000]
    );
    assert_eq!(
        got[&301].1, 300,
        "a socket is named by its smallest processor"
    );
    assert!(inv.contains("numbering 70001 number 7 package 2 die 0 core 3\n"));
    assert!(identify_text(&inv).contains("construction 4"));
}

#[test]
fn smt_on_and_off() {
    let off = facts("off", &layout(1, 1, 4, 1), "");
    let on = facts("on", &layout(1, 1, 4, 2), "");
    let cores = |text: &str| {
        let mut c: Vec<u32> = places(&inventory(text)).values().map(|p| p.0).collect();
        c.dedup();
        c
    };
    assert_eq!(cores(&off), [0, 2, 4, 6]);
    assert_eq!(cores(&on), [0, 2, 4, 6]);
    assert!(inventory(&off).contains("cpu 2 core 2 "));
    assert!(inventory(&on).contains("cpu 3 core 2 "));
    // SMT said to be off, with two processors in one core: refused as before.
    let wrong = facts("off", &layout(1, 1, 2, 2), "");
    assert_eq!(
        codes(canonical(&inventory_unchecked(&wrong))),
        ["E_SMT_CONTRADICTION"; 2]
    );
}

/// Import that does not check its own output, to see what the core says.
fn inventory_unchecked(facts: &str) -> String {
    openpar_capture::import(facts, "synthetic").unwrap()
}

#[test]
fn sockets_and_dies_are_kept_apart() {
    let inv = inventory(&facts("on", &layout(2, 2, 2, 2), ""));
    let got = places(&inv);
    // Package 1, die 1, core 1, thread 1.
    let id = 1 << 8 | 1 << 5 | 1 << 1 | 1;
    assert_eq!(got[&id], (id - 1, 1 << 8, 1 << 8 | 1 << 5));
    let dies: std::collections::BTreeSet<u32> = got.values().map(|p| p.2).collect();
    assert_eq!(dies.len(), 4, "two dies in each of two sockets");
    let sockets: std::collections::BTreeSet<u32> = got.values().map(|p| p.1).collect();
    assert_eq!(sockets.into_iter().collect::<Vec<_>>(), [0, 256]);
    // Cores of different dies never share a name, though the environment
    // gave them the same core number.
    assert_ne!(got[&(1 << 5)].0, got[&0].0);
}

#[test]
fn hybrid_processors_keep_their_kinds() {
    let cpus = [
        (0, 0, 0, 0, "performance", Some(0)),
        (1, 0, 0, 0, "performance", Some(1)),
        (8, 0, 0, 4, "performance", Some(2)),
        (9, 0, 0, 4, "performance", Some(3)),
        (64, 0, 0, 32, "efficiency", Some(4)),
        (66, 0, 0, 33, "efficiency", Some(5)),
        (68, 0, 0, 34, "efficiency", Some(6)),
    ];
    let inv = inventory(&facts("on", &cpus, ""));
    assert!(inv.contains("cpu 9 core 8 socket 0 node 0 kind performance\n"));
    assert!(inv.contains("cpu 66 core 66 socket 0 node 0 kind efficiency\n"));
    let plan = "openpar-intent 2\nmonitor resident\nclaim monitor memory-size 0x1000000\n\
                claim monitor locality any\nclaim partition:1 core-count 1\n\
                claim partition:1 core-kind efficiency\nclaim partition:1 memory-size 0x1000000\n\
                claim partition:1 locality any\n";
    let placed = resolve(&inv, plan).unwrap();
    assert!(placed.contains("claim partition:1 cores 64\n"), "{placed}");
}

#[test]
fn offline_and_missing_processors() {
    // Linux knows a switched-off processor only by its own number.
    let cpus = layout(1, 1, 2, 2);
    let off = facts("on", &cpus, "offline cpu=4\n");
    let inv = inventory(&off);
    assert!(inv.contains("offline 4\n") && inv.contains("processors unknown\n"));
    // That number belongs to a listed processor: a contradiction.
    let both = facts("on", &cpus, "offline cpu=3\n");
    assert_eq!(
        codes(canonical(&inventory_unchecked(&both))),
        ["E_OFFLINE_LISTED"]
    );
    // A core whose smallest processor is missing gets another name. With a
    // list that may be incomplete, that is not called a change.
    let all = inventory(&facts("on", &cpus, ""));
    let missing = facts(
        "on",
        &cpus[1..],
        "completeness aspect=processor-enumeration state=incomplete\n",
    );
    let missing = inventory(&missing);
    assert!(missing.contains("cpu 1 core 1 "));
    let (text, outcome) = compare_as(&all, &missing, false).unwrap();
    assert_eq!(outcome, diff::Outcome::Incomparable, "{text}");
    assert!(
        text.contains("incomparable topology cpu:1 processor-list-incomplete"),
        "{text}"
    );
    assert!(!text.contains("change topology cpu:"), "{text}");
}

#[test]
fn contradictory_topology_is_refused() {
    let inv = inventory(&facts("on", &layout(1, 1, 2, 2), ""));
    let refused = |from: &str, to: &str| {
        assert!(inv.contains(from), "{from}");
        codes(canonical(&inv.replace(from, to)))
    };
    // A core not named by its smallest processor, and split from the
    // processor that the environment numbered alike.
    assert_eq!(
        refused("cpu 0 core 0 ", "cpu 0 core 1 "),
        [
            "E_NUMBERING_CONTRADICTORY",
            "E_TOPOLOGY_NOT_CANONICAL",
            "E_TOPOLOGY_NOT_CANONICAL"
        ]
    );
    // A socket not named by its smallest processor, with every other
    // relation intact.
    let renamed = inv.replace(" socket 0 ", " socket 1 ");
    assert_eq!(codes(canonical(&renamed)), ["E_TOPOLOGY_NOT_CANONICAL"]);
    // Without the environment's numbers, each rule has to hold on its own.
    let bare = |inv: &str| -> String {
        inv.lines()
            .filter(|l| !l.starts_with("numbering "))
            .map(|l| format!("{l}\n"))
            .collect()
    };
    // A die not named by its smallest processor.
    let pair = bare(&inventory(&facts("on", &layout(1, 1, 1, 2), "")));
    let wrong = pair
        .replace("cpu-die 0 0\n", "cpu-die 0 1\n")
        .replace("cpu-die 1 0\n", "cpu-die 1 1\n");
    assert_eq!(codes(canonical(&wrong)), ["E_TOPOLOGY_NOT_CANONICAL"]);
    // A die that spans two sockets.
    let two = bare(&inventory(&facts("off", &layout(2, 1, 1, 1), "")));
    assert!(two.contains("cpu-die 256 256\n"), "{two}");
    let spans = two.replace("cpu-die 256 256\n", "cpu-die 256 0\n");
    assert_eq!(codes(canonical(&spans)), ["E_TOPOLOGY_NOT_CANONICAL"]);
    // A die for a processor that is not listed.
    let extra = format!("{two}cpu-die 9 0\n");
    assert_eq!(codes(canonical(&extra)), ["E_TOPOLOGY_NOT_CANONICAL"]);
    // A core split across two dies, which the numbers contradict as well.
    assert_eq!(
        refused("cpu-die 1 0\n", "cpu-die 1 1\n"),
        ["E_NUMBERING_CONTRADICTORY", "E_TOPOLOGY_NOT_CANONICAL"]
    );
    // A processor without a die.
    let none = inv
        .replace("cpu-die 3 0\n", "")
        .replace("numbering 3 number 3 package 0 die 0 core 1\n", "");
    assert_eq!(codes(canonical(&none)), ["E_TOPOLOGY_NOT_CANONICAL"]);
    // A numbering without its processor's die does not even parse.
    assert_eq!(refused("cpu-die 3 0\n", ""), ["E_PARSE"]);
    // The environment's numbers group differently than the names do.
    assert_eq!(
        refused(
            "numbering 1 number 1 package 0 die 0 core 0\n",
            "numbering 1 number 1 package 0 die 0 core 1\n"
        ),
        ["E_NUMBERING_CONTRADICTORY"; 2]
    );
    // Two processors with one number.
    assert_eq!(
        refused("numbering 1 number 1 ", "numbering 1 number 0 "),
        ["E_NUMBERING_CONTRADICTORY"]
    );
    // Rows of format 4 in format 3 do not parse.
    let three = inv.replace("openpar-inventory 4", "openpar-inventory 3");
    assert_eq!(codes(canonical(&three)), ["E_PARSE"]);
}

#[test]
fn genuine_membership_changes_are_changes() {
    let cpus = layout(1, 1, 2, 2);
    let before = inventory(&facts("on", &cpus, ""));
    // Processor 2 now shares a core with processors 0 and 1.
    let mut moved = cpus.clone();
    moved[2].3 = 0;
    let after = inventory(&facts("on", &moved, ""));
    let (text, outcome) = compare_as(&before, &after, false).unwrap();
    assert_eq!(outcome, diff::Outcome::Different, "{text}");
    assert!(text.contains("change topology cpu:2 changed"), "{text}");
    // Processor 3 is now alone in a core that it names.
    assert!(text.contains("change topology cpu:3 changed"), "{text}");
    assert!(text.contains("identity topology changed"), "{text}");
}

#[test]
fn equivalent_topology_with_other_numbering() {
    // Linux numbers the dies of the second socket from 1; UEFI from 0. The
    // processors are listed in another order, with other numbers.
    let linux = layout(2, 1, 2, 2);
    let uefi: Vec<Cpu> = linux
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &(id, p, _, c, kind, _))| (id, p, 0, c + 7, kind, Some(i as u32)))
        .collect();
    let mut linux = linux;
    for cpu in &mut linux {
        cpu.2 = cpu.1;
    }
    let (a, b) = (
        inventory(&facts("on", &linux, "")),
        inventory(&facts("on", &uefi, "")),
    );
    assert_eq!(places(&a), places(&b));
    let (text, outcome) = compare_as(&a, &b, false).unwrap();
    assert_eq!(outcome, diff::Outcome::Different, "{text}");
    // Only the environment's numbers differ, in the discovery component.
    assert!(!text.contains("identity topology changed"), "{text}");
    assert!(text.contains("identity discovery changed"), "{text}");
    let changes: Vec<&str> = text.lines().filter(|l| l.starts_with("change ")).collect();
    assert!(!changes.is_empty());
    assert!(
        changes
            .iter()
            .all(|l| l.starts_with("change discovery numbering:")),
        "{text}"
    );
    // Under construction 3 the same two would differ in their topology.
    let old = |f: &str| import(f, "synthetic", 3).unwrap();
    let (text, _) = compare_as(
        &old(&facts("on", &linux, "")),
        &old(&facts("on", &uefi, "")),
        false,
    )
    .unwrap();
    assert!(text.contains("identity topology changed"), "{text}");
}

/// The same facts under construction 3 and 4: the same processors, the same
/// membership, the same placements, and construction 3 exactly as before.
#[test]
fn migration_keeps_membership_and_history() {
    for facts in [
        fixture!("capture/laptop-hybrid.facts"),
        fixture!("capture/server-dual-numa.facts"),
        fixture!("capture/server-many-cores.facts"),
        fixture!("capture/laptop-uniform.facts"),
    ] {
        let (three, four) = (
            import(facts, "x", 3).unwrap(),
            import(facts, "x", 4).unwrap(),
        );
        let cores = |inv: &str| -> BTreeMap<u32, u32> {
            inv.lines()
                .filter(|l| l.starts_with("cpu "))
                .map(|l| {
                    let w: Vec<&str> = l.split(' ').collect();
                    (w[1].parse().unwrap(), w[3].parse().unwrap())
                })
                .collect()
        };
        let (old, new) = (cores(&three), cores(&four));
        assert_eq!(
            old.keys().collect::<Vec<_>>(),
            new.keys().collect::<Vec<_>>()
        );
        // One old core is exactly one new core.
        let mut map = BTreeMap::new();
        for (cpu, core) in &old {
            assert_eq!(*map.entry(core).or_insert(new[cpu]), new[cpu]);
        }
        let distinct: std::collections::BTreeSet<_> = map.values().collect();
        assert_eq!(distinct.len(), map.len());
        // Every row of construction 3 other than the cores is still there.
        let rest = |inv: &str| -> Vec<String> {
            inv.lines()
                .skip(1)
                .filter(|l| !l.starts_with("cpu ") && !l.starts_with("cache "))
                .filter(|l| !l.starts_with("cpu-die ") && !l.starts_with("numbering "))
                .map(String::from)
                .collect()
        };
        assert_eq!(rest(&three), rest(&four));
        // Identities never coincide, and neither is compared with the other.
        let (text, outcome) = compare_as(&three, &four, false).unwrap();
        assert_eq!(outcome, diff::Outcome::Incomparable, "{text}");
        assert!(text.contains("construction 3/4"), "{text}");
    }
}

/// A record of construction 3 holds against its inventory of format 3, and is
/// refused against the same machine in format 4.
#[test]
fn records_of_construction_3_still_revalidate() {
    let facts = fixture!("capture/server-single.facts");
    let plan = fixture!("plan/two-nics.plan");
    let profile = fixture!("profile/model-server.profile");
    let three = import(facts, "synthetic-server", 3).unwrap();
    let four = import(facts, "synthetic-server", 4).unwrap();
    let record = decide(&three, plan, profile).unwrap();
    assert!(
        record.starts_with("openpar-admission 2\nconstruction 3\n"),
        "{record}"
    );
    assert!(revalidate(&record, &three, plan, profile, &[]).is_ok());
    let found = codes(revalidate(&record, &four, plan, profile, &[]));
    assert_eq!(found, ["E_IDENTITY_CONSTRUCTION"]);
}

fn identify_text(text: &str) -> String {
    on_layered(text, |i, _| {
        let (_, layered) = inventory_name(i);
        Ok(format!(
            "construction {}",
            layered.map_or(2, |l| l.construction.number())
        ))
    })
    .unwrap()
}

/// Random machines, each numbered by two environments in two ways: the
/// names are always valid and always the same, whatever the numbering, and
/// any change of one processor's core that import accepts is a change.
#[test]
fn random_numberings_agree() {
    use crate::diff_tests::Dice;
    for seed in 0..200 {
        let mut dice = Dice(seed);
        let mut roll = |n: u64| dice.roll(n) as u32;
        let (packages, dies, cores) = (1 + roll(3), 1 + roll(3), 1 + roll(5));
        let threads = 1 + roll(2);
        // Sparse identifiers: gaps between packages, dies and cores.
        let (gap_core, gap_die, gap_package) = (roll(3), roll(3), roll(4));
        let mut cpus = vec![];
        for p in 0..packages {
            for d in 0..dies {
                for c in 0..cores {
                    for t in 0..threads {
                        let id = (((p << (2 + gap_die)) | d) << (3 + gap_core) | c) << 1 | t;
                        let id = id << gap_package;
                        cpus.push((id, p, d, c, "uniform", None::<u32>));
                    }
                }
            }
        }
        let smt = if threads == 2 { "on" } else { "off" };
        // Two environments: one numbers dies across the machine, the other
        // within each package; each numbers processors in its own order.
        let (shift, start) = (roll(5), roll(cpus.len() as u64));
        let a: Vec<Cpu> = cpus
            .iter()
            .enumerate()
            .map(|(i, &(id, p, d, c, k, _))| (id, p, p * dies + d, c, k, Some(i as u32)))
            .collect();
        let b: Vec<Cpu> = cpus
            .iter()
            .enumerate()
            .map(|(i, &(id, p, d, c, k, _))| {
                let n = (i as u32 + start) % cpus.len() as u32;
                (id, p + shift, d, c * 3 + 1, k, Some(n))
            })
            .collect();
        let (x, y) = (
            inventory(&facts(smt, &a, "")),
            inventory(&facts(smt, &b, "")),
        );
        assert_eq!(places(&x), places(&y), "seed {seed}");
        let (text, _) = compare_as(&x, &y, false).unwrap();
        assert!(
            !text.contains("identity topology changed"),
            "seed {seed}: {text}"
        );
        // Moving one processor into another core is seen.
        if threads == 2 && cores > 1 {
            let mut moved = a.clone();
            moved[1].3 = a[2].3;
            if let Ok(z) = import(&facts(smt, &moved, ""), "synthetic", 4) {
                let (text, _) = compare_as(&x, &z, false).unwrap();
                assert!(text.contains("identity topology changed"), "seed {seed}");
            }
        }
    }
}
