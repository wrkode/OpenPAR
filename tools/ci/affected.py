#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Decides from a list of changed files what a verification tier has to cover.

  tools/ci/affected.py [--base REV]     files changed since REV (default: the
                                        merge base with origin/main), plus
                                        uncommitted ones
  tools/ci/affected.py --files F...     these files

Prints one line per decision, "key value", for tools/verify.sh:

  scope      docs | some | all
  packages   Cargo packages whose tests have to run, or "all"
  faults     source files whose faults have to run, or "all", or "none"
  kani       yes | no

The rules are fixed and in this order. Every file is classified; a file that no
rule names makes the scope "all", so an unknown impact selects more, not less.

  *.md and docs/ except docs/specifications/resource-model.md     docs only
  crates/X/src/** (not tests)                      package X and its dependents;
                                                   the faults of all files of X
  crates/X/tests/**, unit/**, src/*tests*.rs       package X; all faults of X,
                                                   since a weaker test can let
                                                   any of them through
  crates/core/verify/**, crates/native-model/verify/**, crates/execution-model/verify/**
                                                   Kani, that crate
  crates/core/src/**, crates/native-model/src/**, crates/execution-model/src/**  Kani as well
  fixtures/**, docs/specifications/resource-model.md              all packages, all faults
  tools/discover.sh, tools/test.sh,                the faults of the tools
    tools/heartbeat.py
  tools/faults/**, Cargo.toml, Cargo.lock,         everything
    crates/*/Cargo.toml, .github/**, tools/**,
    anything else
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools", "faults"))
sys.dont_write_bytecode = True
from faults import FAULTS  # noqa: E402

TOOLS = ("tools/discover.sh", "tools/test.sh", "tools/heartbeat.py")


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True,
                          text=True).stdout


def changed(base):
    if base is None:
        try:
            base = git("merge-base", "HEAD", "origin/main").strip()
        except subprocess.CalledProcessError:
            return None
    names = git("diff", "--name-only", base).split()
    names += git("ls-files", "--others", "--exclude-standard").split()
    return sorted(set(names))


def packages():
    """Package of each crate directory, and who depends on whom."""
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    by_dir, users = {}, {}
    for p in meta["packages"]:
        folder = os.path.relpath(os.path.dirname(p["manifest_path"]), ROOT)
        by_dir[folder] = p["name"]
        for d in p["dependencies"]:
            users.setdefault(d["name"], set()).add(p["name"])
    return by_dir, users


def dependents(name, users):
    found, todo = {name}, [name]
    while todo:
        for u in users.get(todo.pop(), ()):
            if u not in found:
                found.add(u)
                todo.append(u)
    return found


def decide(files):
    by_dir, users = packages()
    scope, pkgs, faults, kani = "docs", set(), set(), False
    everything = False
    for f in files:
        crate = next((d for d in by_dir if f.startswith(d + "/")), None)
        if f.endswith(".md") and f != "docs/specifications/resource-model.md" or \
                (f.startswith("docs/") and f != "docs/specifications/resource-model.md"):
            continue
        scope = "some"
        if crate and not f.endswith("Cargo.toml"):
            name = by_dir[crate]
            own = {x for x, _, _ in FAULTS if x.startswith(crate + "/")}
            if re.search(r"/(tests|unit)/|tests?\.rs$", f):
                pkgs.add(name)
                faults |= own
            elif f.startswith(("crates/core/verify/", "crates/native-model/verify/", "crates/execution-model/verify/")):
                pkgs.add(name)
                kani = True
            else:
                pkgs |= dependents(name, users)
                faults |= own
                kani = kani or f.startswith(("crates/core/src/", "crates/native-model/src/", "crates/execution-model/src/"))
        elif f.startswith("fixtures/") or f == "docs/specifications/resource-model.md":
            pkgs.add("all")
            faults.add("all")
        elif f in TOOLS:
            pkgs.add("openparctl")
            faults |= {x for x, _, _ in FAULTS if x.startswith("tools/")}
        else:
            everything = True
    if everything:
        return {"scope": "all", "packages": "all", "faults": "all", "kani": "yes"}
    return {
        "scope": scope,
        "packages": "all" if "all" in pkgs else " ".join(sorted(pkgs)) or "none",
        "faults": "all" if "all" in faults else " ".join(sorted(faults)) or "none",
        "kani": "yes" if kani else "no",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base")
    p.add_argument("--files", nargs="*")
    a = p.parse_args()
    files = a.files if a.files is not None else changed(a.base)
    if files is None:
        result = {"scope": "all", "packages": "all", "faults": "all", "kani": "yes"}
    else:
        result = decide(files)
    for k in ("scope", "packages", "faults", "kani"):
        print(k, result[k])


if __name__ == "__main__":
    main()
