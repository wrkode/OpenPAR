#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Classifies the differences between a Linux and a UEFI inventory of the same
virtual machine (the discovery comparison).

  tools/uefi/reconcile.py OPENPARCTL LINUX.inv UEFI.inv

Runs `openparctl --json diff LINUX UEFI` and puts every item into one of the
classes below, by fixed rules, each with the
rule that decided it. Nothing is resolved and neither side is preferred: a
class says what kind of difference it is, not which side is right.

  expected-observation   what one environment can see and the other cannot,
                         or describes another way
  expected-operational   state that the running environment itself made:
                         memory that it allocated or reserved, interrupt
                         remapping that it switched on, groups that it formed
  conflicting            both sides state the property, and differ
  incomparable           unknown, or not observable, on one side
  unexplained            no rule applies
  suspected-defect       a difference that a rule names as a likely defect
                         of OpenPAR's own tools (no rule names one at
                         present)
"""
import json
import subprocess
import sys


def rule(item):
    kind, comp, ident = item["type"], item.get("component"), item.get("id", "")
    if item["type"] == "incomparable":
        return "incomparable", item["reason"]
    if kind != "change":
        return None
    before, after = item.get("before", ""), item.get("after", "")
    if ident.startswith("setting:") or ident.startswith("completeness:"):
        return "expected-observation", "each environment records itself and how it saw each aspect"
    if ident.startswith("fact:"):
        return "conflicting", "a fact known on both sides with different states"
    if ident.startswith("numbering:"):
        return ("expected-observation",
                "each environment numbers processors, packages, dies and cores its own way; "
                "construction 4 names the topology by hardware thread identifiers instead")
    if ident.startswith("cpu:") or ident.startswith("cpu-die:"):
        # Under construction 4 the names do not depend on any numbering, so a
        # different core, die or socket is a different membership.
        return "conflicting", "the place of a processor differs"
    if ident.startswith("memory:") or ident.startswith("reserved:"):
        return ("expected-operational",
                "firmware and the operating system allocate and reserve memory differently; "
                "compare usable and reserved ranges, not their cut")
    if ident.startswith("device:") and ident.endswith(":remapped"):
        return "expected-operational", "interrupt remapping is the running environment's state"
    if ident.startswith("domain:"):
        # Both sides state the domain and differ: who shares an isolation or
        # reset boundary changed. That is an ownership difference, never
        # expected away.
        return "conflicting", "a dependency domain that both sides state differs"
    if ident.startswith("device:") or ident.startswith("cache:") or ident.startswith("node:"):
        return "conflicting", "a part of the machine that one side lists and the other does not"
    return None


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    ctl, linux, uefi = sys.argv[1:]
    run = subprocess.run([ctl, "--json", "diff", linux, uefi], capture_output=True, text=True)
    items = [json.loads(l) for l in run.stdout.splitlines() if l.strip()]
    # Exit 1 is invalid input: nothing was compared, so nothing is classified.
    reasons = [i for i in items if i.get("type") not in ("comparison", "identity", "change",
                                                          "incomparable", "revalidation", "result")]
    if run.returncode not in (0, 2, 3) or reasons:
        for r in reasons:
            print(f"reason {json.dumps(r)}", file=sys.stderr)
        sys.exit(f"FAIL: openparctl diff exit {run.returncode}; nothing classified")
    counts = {}
    rows = []
    for item in items:
        if item["type"] == "comparison":
            print(f"comparison {item['result']} construction {item['construction']}")
        elif item["type"] == "identity":
            print(f"identity {item['name']} {item['state']}")
        decided = rule(item)
        if item["type"] in ("change", "incomparable"):
            cls, why = decided or ("unexplained", "no rule applies")
            counts[cls] = counts.get(cls, 0) + 1
            rows.append((cls, item.get("component"), item.get("id"), item.get("change", item.get("reason")), why))
    for cls in ["expected-observation", "expected-operational", "conflicting", "incomparable",
                "unexplained", "suspected-defect"]:
        print(f"class {cls} {counts.get(cls, 0)}")
    for cls, comp, ident, what, why in rows:
        print(f"item {cls} {comp} {ident} {what} | {why}")


if __name__ == "__main__":
    main()
