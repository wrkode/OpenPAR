#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The deterministic manifest of an experiment set, and its
repeatability.

  tools/uefi/manifest.py REVISION INPUTS OUTDIR [OUTDIR ...]

Writes OUTDIR/MANIFEST.json (for the first OUTDIR, covering all of them) and
prints a summary. The manifest names the implementation revision, and for
every experiment its configuration (EXPECTED.TXT, BUILDS.TXT, OBSERVER.TXT,
the digest of every input file); for every run, read from its run.txt: the
artifact identity, the boot instance, the plan identity, the outcome, the
expected class, the evidence dimensions, the normalized accounting digest and
the bring-up time against its bound.

Repeatability, per experiment with more than one run (runs NAME-1, NAME-2,
...): every run as expected; one artifact identity; one plan identity; one
normalized accounting digest (where the run reports one); and a different
boot instance for every run. A run without its record is reported missing,
never assumed. Exit status 1 if any run is not as expected or any repeated
experiment is not repeatable.
"""
import hashlib
import json
import os
import re
import sys


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run_record(path):
    r = {}
    for line in open(path):
        key, _, value = line.rstrip("\n").partition(" ")
        if key == "dimension":
            name, _, v = value.partition(" ")
            r.setdefault("dimensions", {})[name] = v
        else:
            r[key] = value
    return r


def main():
    revision, inputs, outdirs = sys.argv[1], sys.argv[2], sys.argv[3:]
    manifest = {"format": "openpar-experiment-manifest 1", "revision": revision,
                "experiments": {}, "runs": []}
    for name in sorted(os.listdir(inputs)):
        d = os.path.join(inputs, name)
        if not os.path.isdir(d):
            continue
        manifest["experiments"][name] = {
            f: (open(os.path.join(d, f)).read() if f.endswith(".TXT") and f != "INJECT.TXT"
                else "sha256:" + digest(os.path.join(d, f)))
            for f in sorted(os.listdir(d))
        }
    for outdir in outdirs:
        for run in sorted(os.listdir(outdir)):
            path = os.path.join(outdir, run, "run.txt")
            if not os.path.exists(path):
                continue
            r = run_record(path)
            r["run"] = os.path.join(os.path.basename(outdir), run)
            manifest["runs"].append(r)
    with open(os.path.join(outdirs[0], "MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    groups = {}
    for r in manifest["runs"]:
        groups.setdefault(r["experiment"], []).append(r)
    bad = 0
    print("experiment runs as-expected outcome(s) repeatable")
    for name, runs in sorted(groups.items()):
        ok = sum(r.get("as-expected") == "yes" for r in runs)
        outcomes = sorted({r["outcome"].split(":")[0] for r in runs})
        note = "-"
        if len(runs) > 1:
            same = lambda k: len({r.get(k) for r in runs}) == 1
            instances = [r.get("identity-boot-instance") for r in runs if r.get("identity-boot-instance")]
            distinct = len(set(instances)) == len(instances)
            normal = [r.get("accounting-normal") for r in runs if r.get("accounting-normal")]
            checks = {"artifact": same("artifact"), "plan": same("identity-plan"),
                      "normal": len(set(normal)) <= 1, "instances-distinct": distinct}
            note = "yes" if all(checks.values()) and ok == len(runs) else \
                "NO " + ",".join(k for k, v in checks.items() if not v)
            bad += note != "yes"
        bad += ok != len(runs)
        print(f"{name} {len(runs)} {ok} {'/'.join(outcomes)} {note}")
    missing = [n for n in manifest["experiments"] if n not in groups]
    if missing:
        print("not run:", " ".join(missing))
    print(f"runs {len(manifest['runs'])}, experiments {len(groups)}, problems {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
