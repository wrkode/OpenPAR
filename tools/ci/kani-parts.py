#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks the Kani parts of every crate and prints them as JSON.

Each crate with Kani harnesses has a verify/ directory with a parts.txt:
crates/core and crates/native-model. A harness is named as in its crate; each
part carries the crate's directory, where cargo kani runs.

  tools/ci/kani-parts.py               JSON for a GitHub Actions matrix: hosted parts only
  tools/ci/kani-parts.py --check       only the check
  tools/ci/kani-parts.py --workstation the harnesses of workstation parts, one per line

A part whose header says "(workstation)", as in "# part NAME (workstation): ...",
needs more memory than a hosted runner has. tools/verify.sh workstation runs it,
and the hosted matrix leaves it out. It is still an obligation: a verification
that skips it is not complete.

Every function marked #[kani::proof] in crates/*/verify/*.rs has to be in
exactly one part of its crate, and every name in a part has to be such a
harness. Otherwise it exits 1, and no Kani job starts.

  tools/ci/kani-parts.py --workstation-dirs   "DIR HARNESS" per workstation harness
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


CRATES = ("crates/core", "crates/native-model", "crates/execution-model")


def harnesses(crate):
    found = []
    for path in sorted(glob.glob(os.path.join(ROOT, crate, "verify/*.rs"))):
        module = "verify_" + os.path.basename(path)[:-3]
        with open(path) as f:
            for block in f.read().split("#[kani::proof]")[1:]:
                function = re.search(r"fn (\w+)", block).group(1)
                found.append(f"{module}::{function}")
    return found


def parts(crate):
    out, name = [], None
    with open(os.path.join(ROOT, crate, "verify/parts.txt")) as f:
        for line in f:
            line = line.strip()
            m = re.match(r"# part (\S+)( \(workstation\))?:", line)
            if m:
                name = m.group(1)
                out.append({"part": name, "harnesses": [], "workstation": bool(m.group(2)),
                            "dir": crate})
            elif line and not line.startswith("#"):
                if name is None:
                    sys.exit(f"FAIL: {line} comes before any part")
                out[-1]["harnesses"].append(line)
    return out


def main():
    got, total = [], 0
    for crate in CRATES:
        want, mine = harnesses(crate), parts(crate)
        named = [h for p in mine for h in p["harnesses"]]
        wrong = sorted({h for h in named if named.count(h) > 1})
        missing = sorted(set(want) - set(named))
        unknown = sorted(set(named) - set(want))
        empty = [p["part"] for p in mine if not p["harnesses"]]
        if wrong or missing or unknown or empty or not want:
            sys.exit(f"FAIL: {crate}: twice {wrong}, in no part {missing}, not a harness {unknown}, "
                     f"empty parts {empty}, {len(want)} harnesses")
        got += mine
        total += len(want)
    names = [p["part"] for p in got]
    if len(set(names)) != len(names):
        sys.exit(f"FAIL: a part name is used twice: {names}")
    station = [h for p in got if p["workstation"] for h in p["harnesses"]]
    if sys.argv[1:] == ["--check"]:
        print(f"kani parts: {total} harnesses in {len(got)} parts, each once; "
              f"{len(station)} on the workstation")
        return
    if sys.argv[1:] == ["--workstation"]:
        print("\n".join(station))
        return
    if sys.argv[1:] == ["--workstation-dirs"]:
        print("\n".join(f"{p['dir']} {h}" for p in got if p["workstation"] for h in p["harnesses"]))
        return
    print(json.dumps([{"part": p["part"], "harnesses": " ".join(p["harnesses"]),
                       "count": len(p["harnesses"]), "dir": p["dir"]}
                      for p in got if not p["workstation"]]))


if __name__ == "__main__":
    main()
