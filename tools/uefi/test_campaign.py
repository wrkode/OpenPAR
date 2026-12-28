#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host tests of the campaign tool (tools/uefi/campaign.py), with
synthetic records and a stand-in for the harness; no emulator. Every
criterion must reject the evidence that breaks it, and a run must leave a
record for every attempt, whatever happens.

  python3 -I tools/uefi/test_campaign.py
"""
import copy
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("campaign", os.path.join(HERE, "campaign.py"))
campaign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(campaign)

ACCOUNT = ("expected=4 observed=4 monitor=1 partition=3 unassigned=0 unavailable=0 started=3 "
           "missing=0 duplicate=0 delayed=0 late=0 contradictory=0 incomplete=0 interference=0")
MEMORY = "total=100 monitor=10 partitions=60 startup=1 boot-stage=9 unassigned=10 reserved=10"


def setup(tmp, count=3):
    stage = os.path.join(tmp, "bs.efi")
    open(stage, "wb").write(b"stage")
    monitor = os.path.join(tmp, "m.elf")
    open(monitor, "wb").write(b"monitor")
    inputs = os.path.join(tmp, "in")
    d = os.path.join(inputs, "t4")
    os.makedirs(d)
    for f, data in (("MANIFEST.TXT", b"m"), ("INVENT.BIN", b"i"), ("PLAN.BIN", b"p"),
                    ("MONITOR.BIN", b"monitor"), ("EXPECTED.TXT", b"monitor initialized\n"),
                    ("BUILDS.TXT", b"boot-stage default\nmonitor default\n")):
        open(os.path.join(d, f), "wb").write(data)
    art = {"path": stage, "sha256": campaign.sha(stage)}
    mon = {"path": monitor, "sha256": campaign.sha(monitor)}
    baseline = {"implementation": {"revision": "f" * 40},
                "artifacts": {"boot-stage-default": art, "boot-stage-experiments": art,
                              "monitor-default": mon, "monitor-experiments": mon},
                "inputs": {"processors": inputs},
                "configurations": {"processors/t4": campaign.config_identity(d)},
                "campaigns": {"success": [{"experiment": "t4", "inputs": "processors", "count": count,
                                           "build": "default"}]}}
    path = os.path.join(tmp, "baseline.json")
    json.dump(baseline, open(path, "w"))
    return baseline, path, d


def write_attempt(tmp, baseline, d, k, **change):
    name = f"t4-{k:03d}"
    place = os.path.join(tmp, "out", "success", name)
    os.makedirs(place, exist_ok=True)
    a = {"status": "completed", "outcome": "SUCCESS", "as-expected": True}
    a.update(change.get("attempt", {}))
    json.dump(a, open(os.path.join(place, "attempt.json"), "w"))
    run = {"outcome": "SUCCESS", "expected-class": "SUCCESS", "as-expected": "yes",
           "dimension observation": "complete", "dimension accounting": "match",
           "accounting-normal": "abc", "identity-boot-instance": f"{k:016x}",
           "bring-up": "elapsed-ms=2500 bound-ms=6500", "seconds": "8.0",
           "artifact": "sha256:" + baseline["artifacts"]["boot-stage-default"]["sha256"],
           "monitor-memory": MEMORY, "processor-account": ACCOUNT, "log-records": "3",
           "host-peak-rss-kib": "500000"}
    run.update(change.get("run", {}))
    with open(os.path.join(place, "run.txt"), "w") as f:
        for key, v in run.items():
            if v is not None:
                f.write(f"{key} {v}\n")
        for fname in ("MANIFEST.TXT", "INVENT.BIN", "PLAN.BIN", "MONITOR.BIN"):
            digest = change.get("inputs", {}).get(fname, campaign.sha(os.path.join(d, fname)))
            f.write(f"input {fname} sha256:{digest}\n")


def judge(changes, count=3):
    tmp = tempfile.mkdtemp(prefix="openpar-campaign-test-")
    try:
        baseline, path, d = setup(tmp, count)
        for k in range(1, count + 1):
            if changes.get(k) == "absent":
                continue
            write_attempt(tmp, baseline, d, k, **changes.get(k, {}))
        out = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            status = campaign.evaluate(path, os.path.join(tmp, "out"), "success",
                                       os.path.join(tmp, "report"))
        finally:
            sys.stdout.close()
            sys.stdout = out
        result = json.load(open(os.path.join(tmp, "report.json")))
        return status, {c for c, ok in result["criteria"].items() if not ok}
    finally:
        shutil.rmtree(tmp)


def expect(name, changes, broken):
    status, failed = judge(changes)
    if broken is None:
        ok = status == 0 and not failed
    else:
        ok = status == 1 and broken in failed
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {sorted(failed) or 'passed'}")
    if not ok:
        sys.exit(1)


def main():
    expect("complete, consistent evidence", {}, None)
    expect("an attempt without its record", {2: "absent"},
           "every planned attempt has an evidence record")
    expect("a boot stage other than the baseline's",
           {2: {"run": {"artifact": "sha256:" + "0" * 64}}},
           "every attempt's artifacts and inputs match the baseline")
    expect("an input other than the baseline's", {3: {"inputs": {"PLAN.BIN": "0" * 64}}},
           "every attempt's artifacts and inputs match the baseline")
    expect("a harness failure", {1: {"attempt": {"status": "harness-failure", "outcome": None}}},
           "no harness failure or interruption")
    expect("an interrupted attempt", {1: {"attempt": {"status": "interrupted", "outcome": None}}},
           "no harness failure or interruption")
    expect("a FAILED attempt", {2: {"attempt": {"outcome": "FAILED", "as-expected": False},
                                    "run": {"outcome": "FAILED", "as-expected": "no"}}},
           "zero unexpected terminal failures")
    expect("an INCONCLUSIVE attempt is not a success",
           {2: {"attempt": {"outcome": "INCONCLUSIVE", "as-expected": False}}},
           "the planned number of expected successful outcomes (SUCCESS, as expected)")
    expect("an accounting mismatch", {3: {"run": {"dimension accounting": "mismatch"}}},
           "zero incorrect ownership reports")
    expect("another normalized accounting", {2: {"run": {"accounting-normal": "abd"}}},
           "zero unexplained normalized accounting differences")
    expect("a repeated boot instance", {2: {"run": {"identity-boot-instance": f"{1:016x}"}}},
           "zero duplicate boot instance identities")
    expect("a missing boot instance", {2: {"run": {"identity-boot-instance": None}}},
           "zero duplicate boot instance identities")
    expect("an incomplete observation called a success",
           {1: {"run": {"dimension observation": "incomplete"}}},
           "zero incomplete observations classified as success")
    expect("memory that does not add up",
           {1: {"run": {"monitor-memory": MEMORY.replace("reserved=10", "reserved=11")}}},
           "zero resource accounting discrepancies")
    expect("processors that do not add up",
           {1: {"run": {"processor-account": ACCOUNT.replace("observed=4", "observed=3")}}},
           "zero resource accounting discrepancies")
    run_tests()
    print("campaign tool: all hold")


def run_tests():
    """run(): a record for every attempt; selection checked first; nothing
    overwritten; an interrupted attempt recorded, not rerun."""
    tmp = tempfile.mkdtemp(prefix="openpar-campaign-test-")
    calls = []

    def one(stage, inputs, outdir, name, run):
        calls.append(run)
        os.makedirs(os.path.join(outdir, run))
        if run.endswith("002"):
            raise RuntimeError("observer lost")
        open(os.path.join(outdir, run, "run.txt"), "w").write("as-expected yes\n")
        return "SUCCESS", "", 1.0

    sys.modules["boot"] = types.SimpleNamespace(one=one)
    out = sys.stdout
    sys.stdout = open(os.devnull, "w")
    try:
        baseline, path, d = setup(tmp, count=4)
        root = os.path.join(tmp, "out", "success")
        os.makedirs(os.path.join(root, "t4-003"))  # left by an interrupted campaign
        campaign.run(path, os.path.join(tmp, "out"), "success")
        status = {n: json.load(open(os.path.join(root, n, "attempt.json")))["status"]
                  for n in sorted(os.listdir(root))}
        assert status == {"t4-001": "completed", "t4-002": "harness-failure",
                          "t4-003": "interrupted", "t4-004": "completed"}, status
        assert calls == ["t4-001", "t4-002", "t4-004"], calls
        # Resuming changes nothing already recorded.
        campaign.run(path, os.path.join(tmp, "out"), "success")
        assert calls == ["t4-001", "t4-002", "t4-004"], calls
        # A changed artifact: a selection error, and no attempt made.
        b2 = copy.deepcopy(baseline)
        b2["campaigns"]["success"][0]["count"] = 5
        json.dump(b2, open(path, "w"))
        open(baseline["artifacts"]["boot-stage-default"]["path"], "wb").write(b"other")
        campaign.run(path, os.path.join(tmp, "out"), "success")
        a5 = json.load(open(os.path.join(root, "t4-005", "attempt.json")))
        assert a5["status"] == "selection-error" and "boot stage" in a5["reason"], a5
        assert calls == ["t4-001", "t4-002", "t4-004"], calls
    finally:
        sys.stdout.close()
        sys.stdout = out
        del sys.modules["boot"]
        shutil.rmtree(tmp)
    print("ok   run: records every attempt, checks selection, never reruns or overwrites")
    for text, want in (("boot-stage default\nmonitor default\n", "default"),
                       ("boot-stage experiments\nmonitor experiments\n", "experiments"),
                       ("boot-stage default\nmonitor inert\n", "inert"),
                       ("boot-stage default\n", None)):
        tmp = tempfile.mkdtemp(prefix="openpar-campaign-test-")
        path = os.path.join(tmp, "BUILDS.TXT")
        open(path, "w").write(text)
        assert campaign.monitor_build(path) == want, (text, campaign.monitor_build(path))
        shutil.rmtree(tmp)
    assert campaign.monitor_build("/nonexistent/BUILDS.TXT") is None
    print("ok   the monitor build is read exactly: default, experiments, inert")


if __name__ == "__main__":
    main()
