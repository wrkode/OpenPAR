#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rewrites tools/faults/times.txt from a full verification run, and evaluates
how the fault parts would be cut for other part counts.

  tools/ci/fault-times.py RUN-ID             write times.txt from that run
  tools/ci/fault-times.py --evaluate N ...   predict each cut from times.txt

RUN-ID: every job named "faults, part I of N" of the run prints, in its step
"Seconds per fault", the seconds of each of its faults (tools/faults/run.py
--times). This collects all parts (through `gh`, read only), requires that
every fault of tools/faults/faults.py has a time, and writes the file in the
order of the faults. tools/faults/run.py --balance reads it by default, so the
next run is cut by these times. Run it after each full verification and commit
the file with the run's record (docs/verification/overview.md, "Fault times").

--evaluate: for each part count N, the cut tools/faults/run.py would make
(longest first onto the least-loaded part), the slowest part's fault seconds
and its estimated wall clock with two faults at once, plus a fixed per-part
overhead (OVERHEAD seconds: start-up, seed build, controls; default 300). It changes nothing.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location("run", os.path.join(ROOT, "tools", "faults", "run.py"))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
TIMES = os.path.join(ROOT, "tools", "faults", "times.txt")


def faults():
    space = {}
    with open(os.path.join(ROOT, "tools", "faults", "faults.py")) as f:
        exec(compile(f.read(), "faults.py", "exec"), space)
    return next(v for v in space.values() if isinstance(v, list) and v and isinstance(v[0], tuple))


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def collect(run_id):
    repo = gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").strip()
    jobs = json.loads(gh("run", "view", run_id, "--json", "jobs,headSha"))
    parts = [j for j in jobs["jobs"] if re.match(r"faults, part \d+ of \d+$", j["name"])]
    if not parts:
        sys.exit(f"run {run_id} has no fault parts")
    seconds = {}
    for j in parts:
        log = gh("api", "--allow-escape-sequences", f"repos/{repo}/actions/jobs/{j['databaseId']}/logs")
        for line in log.splitlines():
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            m = re.search(r"\s([0-9a-f]{16}) ([0-9]+(?:\.[0-9]+)?)\s*$", line)
            if m:
                seconds[m.group(1)] = float(m.group(2))
    return seconds, jobs["headSha"][:7], len(parts)


def write(run_id):
    seconds, sha, parts = collect(run_id)
    all_faults = faults()
    missing = [n + 1 for n, f in enumerate(all_faults) if run.key(f) not in seconds]
    if missing:
        sys.exit(f"no time for {len(missing)} faults, for example {missing[:5]}: not a complete run")
    with open(TIMES, "w") as f:
        f.write(f"# Seconds per fault on a hosted ubuntu-24.04 runner, two at once, from full\n"
                f"# verification run {run_id} of {sha}: all {len(all_faults)} faults measured in one run,\n"
                f"# collected by tools/ci/fault-times.py. For cutting the parts only:\n"
                f"# tools/faults/run.py --balance. Key: tools/faults/run.py key(), seconds\n")
        for fault in all_faults:
            f.write(f"{run.key(fault)} {seconds[run.key(fault)]:.1f}\n")
    print(f"times.txt: {len(all_faults)} faults from run {run_id} ({parts} parts)")


def evaluate(counts, overhead):
    chosen = list(enumerate(faults()))
    times = {}
    with open(TIMES) as f:
        for line in f:
            w = line.split()
            if len(w) == 2 and not line.startswith("#"):
                times[w[0]] = float(w[1])
    total = sum(times.get(run.key(f), 0) for _, f in chosen)
    print(f"faults {len(chosen)}, with times {sum(run.key(f) in times for _, f in chosen)}, "
          f"worker-minutes {total / 60:.0f}")
    print("parts slowest-part-fault-s est-wall-min fault-runner-min est-runner-min")
    for n in counts:
        where = run.balance(chosen, n, TIMES)
        load = [0.0] * n
        for i, f in chosen:
            load[where[i]] += times.get(run.key(f), 0)
        wall = max(load) / 2 + overhead
        print(f"{n} {max(load):.0f} {wall / 60:.1f} {sum(load) / 2 / 60:.0f} {(sum(load) / 2 + n * overhead) / 60:.0f}")


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--evaluate":
        overhead = float(os.environ.get("OVERHEAD", "300"))
        evaluate([int(a) for a in sys.argv[2:]], overhead)
    elif len(sys.argv) == 2:
        write(sys.argv[1])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
