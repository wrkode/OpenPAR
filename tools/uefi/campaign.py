#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A repeatability campaign under emulation: a frozen baseline, attempts
that each leave a record, and an evaluation against fixed criteria.

  tools/uefi/campaign.py freeze PLAN.json BASELINE.json
  tools/uefi/campaign.py run BASELINE.json OUTDIR CAMPAIGN
  tools/uefi/campaign.py evaluate BASELINE.json OUTDIR CAMPAIGN REPORT-PREFIX

PLAN.json names the implementation revision, the four artifacts (paths), the
input sets (directories written by the input generators of that revision),
and the campaigns: for each, a list of experiments with the input set, the
number of attempts and the boot-stage build. `freeze` records, from the
files themselves: the revision and its source tree identities, the four
artifacts' digests, the toolchain, QEMU and OVMF versions and digests, the
harness's identity, every experiment's configuration identity (the digest of
each input file), the acceptance criteria and the evidence schema. Nothing is
taken from a previous campaign.

`run` makes the attempts in a fixed order. Before each, it digests the
selected boot stage and the experiment's input files (the monitor image among
them) and compares them with the baseline; a mismatch is a selection error,
recorded, and the attempt is not made. Each attempt runs in its own new
directory (the harness refuses to overwrite one) and writes attempt.json
whatever happens: a harness exception is recorded as a harness failure, kept
apart from the component's outcomes. An attempt directory left without its
record by an interrupted campaign is recorded as interrupted when the
campaign resumes; it is never rerun or replaced.

`evaluate` reads every planned attempt's record and writes
REPORT-PREFIX.json (machine-readable) and REPORT-PREFIX.md (human-readable):
per configuration, attempts, outcomes, normalized accounting identities,
boot instances, bring-up durations, observation completeness, processor and
ownership accounting, resources; then each criterion with its result. Exit
status 0 only if every criterion holds. Timings describe emulation only.
"""
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCHEMA = "openpar-campaign-evidence 1"
INPUTS = ["MANIFEST.TXT", "INVENT.BIN", "PLAN.BIN", "MONITOR.BIN", "INJECT.TXT",
          "EXPECTED.TXT", "BUILDS.TXT", "OBSERVER.TXT"]
FROZEN = ["crates/boot-stage", "crates/monitor", "crates/native-model", ".cargo",
          "Cargo.lock"]
HARNESS = ["tools/uefi/boot.py", "tools/uefi/campaign.py", "tools/uefi/manifest.py"]
CLASSES = ["SUCCESS", "REFUSED", "EXPECTED-FAILURE", "FAILED", "INCONCLUSIVE"]

# The acceptance criteria as evaluated below.
CRITERIA = {
    "success": [
        "every planned attempt has an evidence record",
        "every attempt's artifacts and inputs match the baseline",
        "no harness failure or interruption",
        "the planned number of expected successful outcomes (SUCCESS, as expected)",
        "zero unexpected terminal failures",
        "zero incorrect ownership reports",
        "zero unexplained normalized accounting differences",
        "zero duplicate boot instance identities",
        "zero incomplete observations classified as success",
        "zero resource accounting discrepancies",
    ],
    "failure": [
        "every planned attempt has an evidence record",
        "every attempt's artifacts and inputs match the baseline",
        "no harness failure or interruption",
        "every attempt ends in its expected class",
        "zero incomplete observations classified as success",
        "zero resource accounting discrepancies",
    ],
}


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def tool(*args):
    try:
        return subprocess.run(list(args), capture_output=True, text=True,
                              timeout=60).stdout.splitlines()[0].strip()
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True,
                          check=True).stdout.strip()


def config_identity(directory):
    return {f: sha(os.path.join(directory, f)) for f in INPUTS
            if os.path.exists(os.path.join(directory, f))}


def attempts_of(baseline, campaign):
    """The planned attempts, in order: (index, name, experiment)."""
    out, index = [], 0
    for e in baseline["campaigns"][campaign]:
        for k in range(e["count"]):
            index += 1
            name = e["experiment"] if e["count"] == 1 else f"{e['experiment']}-{k + 1:03d}"
            out.append((index, name, e))
    return out


def freeze(plan_path, out_path):
    plan = json.loads(os.path.expandvars(open(plan_path).read()))
    rev = plan["revision"]
    # The implementation is frozen: the components' sources at the harness's
    # revision must be those of the implementation revision.
    for d in FROZEN:
        if git("rev-parse", f"{rev}:{d}") != git("rev-parse", f"HEAD:{d}"):
            raise SystemExit(f"freeze: {d} differs between {rev} and the harness's revision")
    qemu = subprocess.run(["sh", "-c", "command -v qemu-system-x86_64"], capture_output=True,
                          text=True).stdout.strip()
    share = os.path.join(os.path.dirname(os.path.realpath(qemu)), "..", "share", "qemu")
    code = os.environ.get("OVMF_CODE", os.path.join(share, "edk2-x86_64-code.fd"))
    store = os.environ.get("OVMF_VARS", os.path.join(share, "edk2-i386-vars.fd"))
    baseline = {
        "schema": SCHEMA,
        "frozen-at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "implementation": {
            "revision": git("rev-parse", rev),
            "tree": git("rev-parse", f"{rev}^{{tree}}"),
            "subtrees": {d: git("rev-parse", f"{rev}:{d}") for d in FROZEN + ["tools/uefi"]},
        },
        "artifacts": {k: {"path": os.path.abspath(v), "sha256": sha(v),
                          "bytes": os.path.getsize(v)} for k, v in plan["artifacts"].items()},
        "toolchain": {"rustc": tool("rustc", "+" + plan.get("toolchain", "1.85.0"), "-V"),
                      "cargo": tool("cargo", "+" + plan.get("toolchain", "1.85.0"), "-V"),
                      "python": platform.python_version(),
                      "host": f"{platform.system()} {platform.machine()} {platform.release()}"},
        "emulator": {"qemu": tool("qemu-system-x86_64", "--version"),
                     "qemu-sha256": sha(os.path.realpath(qemu)),
                     "ovmf-code": os.path.basename(code), "ovmf-code-sha256": sha(code),
                     "ovmf-vars": os.path.basename(store), "ovmf-vars-sha256": sha(store)},
        "harness": {"revision": git("rev-parse", "HEAD"),
                    "files": {f: sha(os.path.join(ROOT, f)) for f in HARNESS}},
        "inputs": {k: os.path.abspath(v) for k, v in plan["inputs"].items()},
        "configurations": {},
        "campaigns": plan["campaigns"],
        "criteria": {c: CRITERIA["success" if c.startswith("success") else "failure"]
                     for c in plan["campaigns"]},
        "evidence": {"record": "attempt.json and run.txt per attempt",
                     "fields": ["index", "attempt", "experiment", "build", "selected",
                                "status", "outcome", "as-expected"]},
    }
    if git("status", "--porcelain"):
        raise SystemExit("freeze: the harness's working tree is not clean")
    for campaign, experiments in plan["campaigns"].items():
        for e in experiments:
            d = os.path.join(plan["inputs"][e["inputs"]], e["experiment"])
            builds = os.path.join(d, "BUILDS.TXT")
            if os.path.exists(builds):
                want = "experiments" if "boot-stage experiments" in open(builds).read() else "default"
                if want != e["build"]:
                    raise SystemExit(f"freeze: {e['experiment']} is defined for the {want} "
                                     f"build, planned with {e['build']}")
            key = f"{e['inputs']}/{e['experiment']}"
            baseline["configurations"][key] = config_identity(d)
    json.dump(baseline, open(out_path, "w"), indent=1, sort_keys=True)
    print(f"baseline {out_path}: revision {baseline['implementation']['revision'][:7]}, "
          f"{len(baseline['configurations'])} configurations, "
          f"{sum(e['count'] for c in plan['campaigns'].values() for e in c)} planned attempts")


def run(baseline_path, outdir, campaign):
    sys.path.insert(0, HERE)
    import boot
    baseline = json.load(open(baseline_path))
    root = os.path.join(outdir, campaign)
    os.makedirs(root, exist_ok=True)
    stages = {"default": baseline["artifacts"]["boot-stage-default"],
              "experiments": baseline["artifacts"]["boot-stage-experiments"]}
    for index, name, e in attempts_of(baseline, campaign):
        place = os.path.join(root, name)
        record = os.path.join(place, "attempt.json")
        if os.path.exists(record):
            continue
        a = {"schema": SCHEMA, "index": index, "attempt": name, "experiment": e["experiment"],
             "inputs": e["inputs"], "build": e["build"], "started": time.time()}
        if os.path.exists(place):
            # Started before and never finished: recorded, not rerun.
            a.update(status="interrupted", outcome=None, ended=time.time())
            json.dump(a, open(record, "w"), indent=1)
            print(f"{index:4} {name} INTERRUPTED (found without a record)", flush=True)
            continue
        stage = stages[e["build"]]
        d = os.path.join(baseline["inputs"][e["inputs"]], e["experiment"])
        key = f"{e['inputs']}/{e['experiment']}"
        selected = {"boot-stage": sha(stage["path"]), "configuration": config_identity(d)}
        a["selected"] = selected
        wrong = []
        if selected["boot-stage"] != stage["sha256"]:
            wrong.append("boot stage differs from the baseline")
        if selected["configuration"] != baseline["configurations"][key]:
            wrong.append("inputs differ from the baseline")
        monitor = selected["configuration"].get("MONITOR.BIN")
        builds = os.path.join(d, "BUILDS.TXT")
        m = monitor_build(builds)
        if m in ("default", "experiments"):
            if monitor != baseline["artifacts"][f"monitor-{m}"]["sha256"]:
                wrong.append(f"MONITOR.BIN is not the baseline's {m} monitor")
        elif m == "inert":
            # A deliberately inert image: pinned by the configuration's
            # identity above; it must not be either monitor artifact.
            if monitor in (baseline["artifacts"]["monitor-default"]["sha256"],
                           baseline["artifacts"]["monitor-experiments"]["sha256"]):
                wrong.append("MONITOR.BIN is a monitor artifact, the experiment names an inert image")
        elif m is not None:
            wrong.append(f"unknown monitor build {m!r} in BUILDS.TXT")
        a["monitor-build"] = m
        if wrong:
            os.makedirs(place)
            a.update(status="selection-error", outcome=None, reason="; ".join(wrong),
                     ended=time.time())
            json.dump(a, open(record, "w"), indent=1)
            print(f"{index:4} {name} SELECTION-ERROR {a['reason']}", flush=True)
            continue
        try:
            outcome, reason, took = boot.one(stage["path"], baseline["inputs"][e["inputs"]],
                                            root, e["experiment"], name)
            ran = open(os.path.join(place, "run.txt")).read()
            a.update(status="completed", outcome=outcome, reason=reason, seconds=round(took, 1),
                     **{"as-expected": "as-expected yes" in ran})
        except Exception as ex:  # a failure of the harness, not of the component
            os.makedirs(place, exist_ok=True)
            a.update(status="harness-failure", outcome=None, reason=f"{type(ex).__name__}: {ex}")
        a["ended"] = time.time()
        json.dump(a, open(record, "w"), indent=1)
        print(f"{index:4} {name} {a['status']} {a.get('outcome')} "
              f"{'' if a.get('as-expected') else 'NOT AS EXPECTED '}{a.get('reason', '')}"[:200],
              flush=True)


def monitor_build(path):
    """The monitor build BUILDS.TXT names ("default", "experiments",
    "inert"), or None if it names none or does not exist."""
    if not os.path.exists(path):
        return None
    for line in open(path):
        words = line.split()
        if len(words) == 2 and words[0] == "monitor":
            return words[1]
    return None


def read_run(path):
    r = {}
    if not os.path.exists(path):
        return r
    for line in open(path):
        key, _, value = line.rstrip("\n").partition(" ")
        if key == "dimension":
            k, _, v = value.partition(" ")
            r.setdefault("dimensions", {})[k] = v
        elif key == "input":
            f, _, d = value.partition(" ")
            r.setdefault("inputs", {})[f] = d.replace("sha256:", "")
        else:
            r[key] = value
    return r


def memory_consistent(line):
    """monitor memory total=T a=.. b=..: the parts add up to the total."""
    if not line:
        return True
    kv = dict(w.split("=", 1) for w in line.split() if "=" in w)
    total = int(kv.pop("total"))
    return sum(int(v) for v in kv.values()) == total


def account_consistent(line):
    """The processor accounting is consistent in itself."""
    if not line:
        return True
    k = {a: int(b) for a, b in (w.split("=") for w in line.split())}
    return (k["monitor"] + k["partition"] + k["unassigned"] == k["expected"]
            and k["unavailable"] <= k["unassigned"]
            and k["observed"] == 1 + k["started"] - k["missing"])


def spread(values):
    if not values:
        return None
    return {"n": len(values), "min": min(values), "median": statistics.median(values),
            "max": max(values)}


def evaluate(baseline_path, outdir, campaign, prefix):
    baseline = json.load(open(baseline_path))
    root = os.path.join(outdir, campaign)
    kind = "success" if campaign.startswith("success") else "failure"
    planned = attempts_of(baseline, campaign)
    rows, configs = [], {}
    for index, name, e in planned:
        a_path = os.path.join(root, name, "attempt.json")
        a = json.load(open(a_path)) if os.path.exists(a_path) else {"status": "missing"}
        r = read_run(os.path.join(root, name, "run.txt"))
        key = f"{e['inputs']}/{e['experiment']}"
        stage = baseline["artifacts"]["boot-stage-" + e["build"]]["sha256"]
        recorded_ok = (a.get("status") == "completed"
                       and r.get("artifact", "").replace("sha256:", "") == stage
                       and r.get("inputs", {}) == {f: v for f, v in baseline["configurations"][key].items()
                                                   if f in r.get("inputs", {})}
                       and set(r.get("inputs", {})) == {f for f in baseline["configurations"][key]
                                                        if f not in ("EXPECTED.TXT", "BUILDS.TXT",
                                                                     "OBSERVER.TXT")})
        row = {"index": index, "attempt": name, "experiment": e["experiment"], "build": e["build"],
               "status": a.get("status"), "outcome": a.get("outcome"),
               "as-expected": bool(a.get("as-expected")), "artifact-verified": recorded_ok,
               "expected-class": r.get("expected-class"),
               "boot-instance": r.get("identity-boot-instance"),
               "normal": r.get("accounting-normal"),
               "observation": r.get("dimensions", {}).get("observation"),
               "accounting": r.get("dimensions", {}).get("accounting"),
               "bring-up-ms": int(r["bring-up"].split()[0].split("=")[1]) if "bring-up" in r else None,
               "bound-ms": int(r["bring-up"].split()[1].split("=")[1]) if "bring-up" in r else None,
               "seconds": float(r["seconds"]) if "seconds" in r else None,
               "host-peak-rss-kib": int(r.get("host-peak-rss-kib", 0)) or None,
               "memory-consistent": memory_consistent(r.get("monitor-memory")),
               "account-consistent": account_consistent(r.get("processor-account")),
               "processor-account": r.get("processor-account"),
               "monitor-owns": r.get("monitor-owns"),
               "log-records": int(r["log-records"]) if "log-records" in r else None}
        rows.append(row)
        configs.setdefault(e["experiment"], []).append(row)
    summary = {}
    for exp, rs in configs.items():
        summary[exp] = {
            "attempts": len(rs),
            "outcomes": {c: sum(r["outcome"] == c for r in rs) for c in CLASSES
                         if any(r["outcome"] == c for r in rs)},
            "not-completed": sum(r["status"] != "completed" for r in rs),
            "normalized-accounting": sorted({r["normal"] for r in rs if r["normal"]}),
            "boot-instances": [r["boot-instance"] for r in rs],
            "distinct-boot-instances": len({r["boot-instance"] for r in rs if r["boot-instance"]}),
            "bring-up-ms": spread([r["bring-up-ms"] for r in rs if r["bring-up-ms"] is not None]),
            "bound-ms": sorted({r["bound-ms"] for r in rs if r["bound-ms"] is not None}),
            "run-seconds": spread([r["seconds"] for r in rs if r["seconds"] is not None]),
            "observation": {str(o).lower(): sum(r["observation"] == o for r in rs)
                            for o in {r["observation"] for r in rs}},
            "processor-accounting": sorted({r["processor-account"] for r in rs if r["processor-account"]}),
            "ownership-accounting": {str(o).lower(): sum(r["accounting"] == o for r in rs)
                                     for o in {r["accounting"] for r in rs}},
            "max-host-peak-rss-kib": max([r["host-peak-rss-kib"] or 0 for r in rs]),
            "monitor-owns": sorted({r["monitor-owns"] for r in rs if r["monitor-owns"]}),
            "max-log-records": max([r["log-records"] or 0 for r in rs]),
        }
    instances = [r["boot-instance"] for r in rows if r["boot-instance"]]
    want = sum(e["count"] for e in baseline["campaigns"][campaign])
    checks = {
        "every planned attempt has an evidence record":
            sum(r["status"] not in ("missing",) for r in rows) == len(planned),
        "every attempt's artifacts and inputs match the baseline":
            all(r["artifact-verified"] for r in rows if r["status"] == "completed")
            and not any(r["status"] == "selection-error" for r in rows),
        "no harness failure or interruption":
            not any(r["status"] in ("harness-failure", "interrupted") for r in rows),
        "every attempt ends in its expected class":
            all(r["as-expected"] for r in rows),
        "the planned number of expected successful outcomes (SUCCESS, as expected)":
            sum(r["outcome"] == "SUCCESS" and r["as-expected"] and r["artifact-verified"]
                for r in rows) == want,
        "zero unexpected terminal failures":
            not any(r["outcome"] == "FAILED" or (r["outcome"] and not r["as-expected"]) for r in rows),
        "zero incorrect ownership reports":
            not any(r["accounting"] == "mismatch" for r in rows)
            and all(r["accounting"] == "match" for r in rows if r["outcome"] == "SUCCESS"),
        "zero unexplained normalized accounting differences":
            all(len(s["normalized-accounting"]) == 1 for s in summary.values()),
        "zero duplicate boot instance identities":
            len(instances) == len(set(instances)) and len(instances) == len(rows),
        "zero incomplete observations classified as success":
            not any(r["outcome"] == "SUCCESS" and r["observation"] != "complete" for r in rows),
        "zero resource accounting discrepancies":
            all(r["memory-consistent"] and r["account-consistent"] for r in rows),
    }
    criteria = {c: checks[c] for c in CRITERIA[kind]}
    harness = [r for r in rows if r["status"] != "completed"]
    result = {"schema": SCHEMA, "campaign": campaign, "kind": kind,
              "baseline": {"path": os.path.abspath(baseline_path), "sha256": sha(baseline_path),
                           "revision": baseline["implementation"]["revision"]},
              "planned": len(planned), "configurations": summary, "criteria": criteria,
              "harness-failures": [{"attempt": r["attempt"], "status": r["status"]} for r in harness],
              "passed": all(criteria.values()), "attempts": rows}
    json.dump(result, open(prefix + ".json", "w"), indent=1, sort_keys=True)
    with open(prefix + ".md", "w") as f:
        f.write(f"# Campaign `{campaign}` ({kind})\n\nBaseline `{baseline['implementation']['revision'][:12]}`, "
                f"{len(planned)} planned attempts, {len(rows) - len(harness)} completed. "
                "Timings describe emulation (TCG) only.\n\n")
        f.write("| Configuration | Attempts | Outcomes | Normalized accounting | Distinct boot instances "
                "| Bring-up ms (min / median / max; bound) | Observation | Ownership accounting "
                "| Processor accounting | Host peak RSS (KiB) | Log records (max) |\n"
                "|---|---|---|---|---|---|---|---|---|---|---|\n")
        for exp, s in summary.items():
            b = s["bring-up-ms"]
            f.write(f"| `{exp}` | {s['attempts']} | "
                    + ", ".join(f"{k} {v}" for k, v in s["outcomes"].items())
                    + (f", not completed {s['not-completed']}" if s["not-completed"] else "")
                    + " | " + (", ".join(f"`{d[:12]}`" for d in s["normalized-accounting"]) or "—")
                    + f" | {s['distinct-boot-instances']} | "
                    + (f"{b['min']} / {b['median']} / {b['max']}; {', '.join(map(str, s['bound-ms']))}"
                       if b else "—")
                    + " | " + ", ".join(f"{k} {v}" for k, v in sorted(s["observation"].items(), key=str))
                    + " | " + ", ".join(f"{k} {v}" for k, v in sorted(s["ownership-accounting"].items(), key=str))
                    + " | " + ("<br>".join(s["processor-accounting"]) or "—")
                    + f" | {s['max-host-peak-rss-kib']} | {s['max-log-records']} |\n")
        f.write("\n| Criterion | Result |\n|---|---|\n")
        for c, ok in criteria.items():
            f.write(f"| {c} | {'holds' if ok else '**does not hold**'} |\n")
        f.write(f"\nHarness failures (kept apart from the component): {len(harness)}"
                + "".join(f"\n- `{r['attempt']}`: {r['status']}" for r in harness) + "\n")
    print(f"{campaign}: {'PASSED' if result['passed'] else 'NOT PASSED'}")
    for c, ok in criteria.items():
        print(f"  {'holds' if ok else 'DOES NOT HOLD'}: {c}")
    return 0 if result["passed"] else 1


def main():
    a = sys.argv[1:]
    if a[:1] == ["freeze"] and len(a) == 3:
        freeze(a[1], a[2])
    elif a[:1] == ["run"] and len(a) == 4:
        run(a[1], a[2], a[3])
    elif a[:1] == ["evaluate"] and len(a) == 5:
        sys.exit(evaluate(a[1], a[2], a[3], a[4]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
