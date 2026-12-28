#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host tests of the harness's judgement (tools/uefi/boot.py), with
synthetic observations and no emulator. A missing, contradictory, stale or
failed observation, or incomplete evidence, must never be a success.

  python3 -I tools/uefi/test_boot.py
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("boot", os.path.join(HERE, "boot.py"))
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
boot.time.sleep = lambda s: None

BOOT, PLAN = 0x5EED, 0xA11
INIT = boot.MONITOR["initialized"]
PARK = boot.MONITOR["parked"]
LINES = [
    "step identity plan=0000000000000a11 boot-instance=0000000000005eed source=rdseed",
    "step handover ok version=3 bytes=1 digest=ab block-area=0x1 processors=3",
    "monitor block bytes=1 digest=ab",
    "monitor identity boot-instance=0000000000005eed",
    "monitor processors expected=3 observed=3 monitor=1 partition=2",
    "monitor bring-up elapsed-ms=3000 bound-ms=7000",
    "monitor verdict initialized",
]
EXTRA = {"account": "expected=3 observed=3 monitor=1 partition=2",
         "cpus": ["bsp", "parked", "reset"], "apics": [0, 1, 2]}
HALT = (True, INIT, (3, BOOT, PLAN))
CPUS = [{"halted": True, "RAX": INIT, "RDI": 3, "RIP": 1},
        {"halted": True, "RAX": PARK, "RDI": 1, "RIP": 2},
        {"halted": True, "RAX": 0, "RDI": 0, "RIP": 0xFFF0}]


def judge(fault=None, lines=LINES, halts=None, cpus=CPUS, early=None):
    seq = list(halts or [HALT, HALT])
    boot.halted_with = lambda sock: seq.pop(0)
    boot.all_cpus = lambda sock: [dict(c) for c in cpus]
    try:
        return boot.monitor_outcome("monitor initialized", lines, None, dict(EXTRA), fault, early)[:2]
    except OSError as e:
        return "INCONCLUSIVE", str(e)


def check(name, got, want):
    if got[0] != want:
        print(f"FAIL: {name}: {got}, wanted {want}")
        sys.exit(1)
    print(f"ok   {name}: {got[0]}")


def main():
    check("complete evidence", judge(), "SUCCESS")
    check("delayed observation", judge("delayed"), "SUCCESS")
    check("stale observation", judge("stale", early=(False, 0, (0, 0, 0))), "INCONCLUSIVE")
    check("contradictory observation", judge("contradictory"), "INCONCLUSIVE")
    check("missing observation", judge("missing"), "INCONCLUSIVE")
    check("observer failure", judge("failure"), "INCONCLUSIVE")
    check("samples that disagree", judge(halts=[(True, 0, (0, 0, 0)), HALT]), "INCONCLUSIVE")
    check("a processor not halted", judge(halts=[(False, INIT, (3, BOOT, PLAN))] * 2), "FAILED")
    check("a processor started that must not be",
          judge(cpus=CPUS[:2] + [{"halted": True, "RAX": PARK, "RDI": 2, "RIP": 2}]), "FAILED")
    check("a parked processor with another identity",
          judge(cpus=[CPUS[0], {"halted": True, "RAX": PARK, "RDI": 9, "RIP": 2}, CPUS[2]]), "FAILED")
    check("another accounting",
          judge(lines=[l.replace("observed=3", "observed=2") for l in LINES]), "FAILED")
    check("a bring-up beyond its bound",
          judge(lines=[l.replace("elapsed-ms=3000", "elapsed-ms=7001") for l in LINES]), "FAILED")
    check("another boot instance at the halt",
          judge(halts=[(True, INIT, (3, BOOT + 1, PLAN))] * 2), "FAILED")
    failed = [l for l in LINES if "verdict" not in l] + ["monitor verdict bringup-failed missing apic=2"]
    extra = dict(EXTRA, cpus=["bsp", "parked", "exception"])
    seq = [(True, boot.MONITOR["bringup-failed"], (3, 2, BOOT))] * 2
    boot.halted_with = lambda sock: seq.pop(0)
    bsp = {"halted": True, "RAX": boot.MONITOR["bringup-failed"], "RDI": 3, "RIP": 1}
    boot.all_cpus = lambda sock: [bsp, CPUS[1], {"halted": True, "RAX": boot.MONITOR["exception"],
                                                "RDI": 6, "RIP": 3}]
    check("an application processor halted by an exception, expected",
          boot.monitor_outcome("monitor bringup-failed missing 2", failed, None, extra)[:2],
          "EXPECTED-FAILURE")
    assert boot.expected_class("monitor initialized", {}) == "SUCCESS"
    assert boot.expected_class("monitor refused 0x105", {}) == "REFUSED"
    assert boot.expected_class("refused manifest X", {}) == "REFUSED"
    assert boot.expected_class("monitor bringup-failed missing 3", {}) == "EXPECTED-FAILURE"
    assert boot.expected_class("monitor exception 6", {}) == "EXPECTED-FAILURE"
    assert boot.expected_class("monitor initialized", {"class": "INCONCLUSIVE"}) == "INCONCLUSIVE"
    # Injection evidence that its control cannot give.
    line = "monitor confirmation target={} reported={} after-ms=3 own-stack=yes complete=yes"
    seq = [line.format(t, t) for t in (1, 2, 3)]
    assert boot.confirmation_order(seq) == "in-order"
    assert boot.confirmation_order([seq[1], seq[0], seq[2]]) == "out-of-order"
    assert boot.confirmation_order(["monitor verdict initialized"]) == "none"
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"\0" * 4096 + b"\xa5" * (8 << 20) + b"\0" * 4096 + b"\xa5" * 4096)
    assert boot.scrubbed_runs(f.name) == [(4096, 8 << 20)]
    with open(f.name, "r+b") as g:
        g.seek(4096 + (4 << 20))
        g.write(b"\0")
    assert boot.scrubbed_runs(f.name) == [], "a run broken in the middle is no heap"
    os.unlink(f.name)
    print("harness judgement: all hold")


if __name__ == "__main__":
    main()
