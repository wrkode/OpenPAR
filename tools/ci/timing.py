#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measures where the time of a GitHub Actions run goes.

  tools/ci/timing.py RUN-ID [--logs] [--json FILE]

Reads job and step times from the GitHub API with the gh command, so it needs
gh and read access to the repository. It changes nothing.

Prints, for the run and for each job:
  queue      from the run's creation to the job's creation (waiting for 'needs')
  allocation from the job's creation to its start (waiting for a runner)
  steps      each step's duration
and the run's wall-clock time, the sum of job times (runner minutes, before
GitHub rounds each job up to a whole minute), the billed estimate with that
rounding, and the critical path.

With --logs it also reads the job logs and prints, from their time stamps, the
duration of each fault (tools/faults/run.py prints one line as each ends) and
of each Kani harness, and where the remaining minutes of a job went.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys


def gh(*args):
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def when(text):
    if not text:
        return None
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def seconds(a, b):
    return (b - a).total_seconds() if a and b else 0.0


def repository():
    return gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").strip()


STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+)Z (.*)$")


def log_events(repo, job):
    """(time, text) for each line of a job's log."""
    try:
        text = gh("run", "view", "--repo", repo, "--job", str(job), "--log")
    except subprocess.CalledProcessError:
        return []
    events = []
    for line in text.splitlines():
        # Job name, step name and the line with its time stamp, apart by tabs.
        m = STAMP.match(line.split("\t", 2)[-1].lstrip("\ufeff"))
        if m:
            events.append((datetime.datetime.fromisoformat(m.group(1)[:26] + "+00:00"), m.group(2)))
    return events


def fault_times(events):
    """Seconds between consecutive results, per fault, with --jobs in mind."""
    out = []
    start = None
    for t, text in events:
        if text.startswith("positive control:"):
            start = t
        m = re.match(r"^(CAUGHT|MISSED|INVALID|UNSTABLE|CRASHED)\s+(\d+) (\S+)", text)
        if m and start:
            out.append((int(m.group(2)), m.group(1), m.group(3), seconds(start, t)))
            start = t
    return out


def kani_times(events):
    """Seconds per harness, from the line that names it to the next one."""
    out, name, start = [], None, None
    for t, text in events:
        m = re.search(r"Checking harness (\S+)", text)
        if m:
            if name:
                out.append((name, seconds(start, t)))
            name, start = m.group(1), t
        elif name and text.startswith("Complete -"):
            out.append((name, seconds(start, t)))
            name = None
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run")
    p.add_argument("--logs", action="store_true")
    p.add_argument("--json")
    a = p.parse_args()
    repo = repository()
    run = json.loads(gh("api", f"repos/{repo}/actions/runs/{a.run}"))
    attempt = run.get("run_attempt", 1)
    jobs = json.loads(gh("api", f"repos/{repo}/actions/runs/{a.run}/attempts/{attempt}/jobs?per_page=100"))["jobs"]
    created = when(run["run_started_at"] or run["created_at"])
    ends = [when(j["completed_at"]) for j in jobs if j["completed_at"]]
    end = max(ends) if ends else None
    print(f"run {a.run} attempt {attempt} {run['name']} {run['head_sha'][:7]} {run['conclusion']}")
    print(f"wall clock {seconds(created, end) / 60:.1f} min")
    total = billed = 0.0
    report = {"run": a.run, "sha": run["head_sha"], "wall_s": seconds(created, end), "jobs": []}
    for j in sorted(jobs, key=lambda j: j["started_at"] or ""):
        jc, js, je = when(j["created_at"]), when(j["started_at"]), when(j["completed_at"])
        dur = seconds(js, je)
        total += dur
        billed += -(-dur // 60) * 60 * (10 if "macos" in " ".join(j.get("labels", [])) else 1)
        entry = {"name": j["name"], "queue_s": seconds(created, jc), "allocation_s": seconds(jc, js),
                 "duration_s": dur, "conclusion": j["conclusion"], "labels": j.get("labels", []),
                 "steps": []}
        print(f"\n{j['name']}: {dur / 60:.1f} min, queued {entry['queue_s']:.0f} s, "
              f"runner after {entry['allocation_s']:.0f} s, {j['conclusion']}, {','.join(entry['labels'])}")
        for s in j.get("steps", []):
            d = seconds(when(s["started_at"]), when(s["completed_at"]))
            entry["steps"].append({"name": s["name"], "duration_s": d})
            if d >= 1:
                print(f"  {d:7.0f} s  {s['name']}")
        if a.logs and j["conclusion"] in ("success", "failure"):
            events = log_events(repo, j["id"])
            faults = fault_times(events)
            if faults:
                entry["faults"] = faults
                ts = sorted((f[3] for f in faults), reverse=True)
                print(f"  faults: {len(faults)}, between results median {ts[len(ts) // 2]:.0f} s, "
                      f"longest {ts[0]:.0f} s")
            harnesses = kani_times(events)
            if harnesses:
                entry["kani"] = harnesses
                for name, d in sorted(harnesses, key=lambda h: -h[1]):
                    print(f"  kani {d:7.0f} s  {name}")
        report["jobs"].append(entry)
    print(f"\nrunner time {total / 60:.1f} min; billed estimate {billed / 60:.0f} min "
          f"(each job rounded up to a minute, macOS counted ten times)")
    longest = max(report["jobs"], key=lambda e: e["queue_s"] + e["allocation_s"] + e["duration_s"])
    print(f"critical path ends with: {longest['name']}")
    report["runner_s"], report["billed_min"] = total, billed / 60
    if a.json:
        with open(a.json, "w") as f:
            json.dump(report, f, indent=1, default=str)


if __name__ == "__main__":
    sys.exit(main())
