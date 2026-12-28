#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fails a Kani run whose reachability checks did not all hold.

  tools/ci/kani-covers.py LOG     judge the output of cargo kani in LOG
  tools/ci/kani-covers.py -       the same, from standard input
  tools/ci/kani-covers.py --self-test

Kani reports a harness as verified when no assertion fails, even if a
kani::cover! was never satisfied: an unsatisfied cover is printed, not counted
as a failure. A proof whose assumptions allow no input would then pass
vacuously. This reads what Kani printed and fails if

  - a summary line "** S of T cover properties satisfied" has S < T,
  - a check has "Status: UNSATISFIABLE" (only covers have that status), or
  - a cover check ("Check N: ....cover.K") has "Status: UNREACHABLE",

and also if the text holds no "VERIFICATION:-" line at all, since then it is
not the output of a Kani run. Output without covers passes: harnesses without
cover! are judged by the "Complete - N successfully verified harnesses" line,
which the callers check separately.

Exit status: 0 every cover satisfied (or none), 1 otherwise, 2 usage.
"""
import re
import sys

SUMMARY = re.compile(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+cover propert(?:y|ies)\s+satisfied")
CHECK = re.compile(r"^\s*Check\s+\d+:\s+(\S+)")
STATUS = re.compile(r"Status:\s+([A-Z_]+)")


def judge(text):
    """Returns (problems, satisfied, total) for the text of one Kani run."""
    problems, satisfied, total = [], 0, 0
    check = None
    for number, line in enumerate(text.splitlines(), 1):
        m = SUMMARY.search(line)
        if m:
            s, t = int(m.group(1)), int(m.group(2))
            satisfied, total = satisfied + s, total + t
            if s < t:
                problems.append(f"line {number}: {s} of {t} cover properties satisfied")
            continue
        m = CHECK.match(line)
        if m:
            check = m.group(1)
            continue
        m = STATUS.search(line)
        if m:
            status = m.group(1)
            if status == "UNSATISFIABLE":
                problems.append(f"line {number}: cover {check or '?'} is unsatisfiable")
            elif status == "UNREACHABLE" and check and ".cover." in check:
                problems.append(f"line {number}: cover {check} is unreachable")
    if "VERIFICATION:-" not in text:
        problems.append("no VERIFICATION line: this is not the output of a Kani run")
    return problems, satisfied, total


SATISFIED = """\
Checking harness execution::rounds_progress...
Check 1: execution::rounds_progress.assertion.1
\t - Status: SUCCESS
\t - Description: "every round makes progress"
Check 2: execution::rounds_progress.cover.1
\t - Status: SATISFIED
\t - Description: "a partition-local failure"
Check 3: execution::rounds_progress.cover.2
\t - Status: SATISFIED
\t - Description: "an escalated failure"

SUMMARY:
 ** 0 of 1 failed

 ** 2 of 2 cover properties satisfied

VERIFICATION:- SUCCESSFUL
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
"""

UNSATISFIED = """\
Check 2: execution::rounds_progress.cover.1
\t - Status: SATISFIED
\t - Description: "a partition-local failure"
Check 3: execution::rounds_progress.cover.2
\t - Status: UNSATISFIABLE
\t - Description: "an escalated failure"

SUMMARY:
 ** 0 of 1 failed

 ** 1 of 2 cover properties satisfied

VERIFICATION:- SUCCESSFUL
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
"""

UNREACHABLE = """\
Check 1: execution::contracts.cover.1
\t - Status: UNREACHABLE
\t - Description: "a well-formed state exists"
Check 2: execution::contracts.assertion.1
\t - Status: UNREACHABLE
\t - Description: "an assertion nobody reaches"
VERIFICATION:- SUCCESSFUL
"""

TERSE_UNSATISFIED = """\
SUMMARY:
 ** 0 of 312 failed (4 unreachable)

 ** 0 of 1 cover properties satisfied (1 unreachable)

VERIFICATION:- SUCCESSFUL
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
"""

NO_COVERS = """\
SUMMARY:
 ** 0 of 14263 failed (1173 unreachable)

VERIFICATION:- SUCCESSFUL
Verification Time: 272.3139s
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
"""

TWO_HARNESSES = """\
 ** 2 of 2 cover properties satisfied
VERIFICATION:- SUCCESSFUL
 ** 1 of 3 cover properties satisfied
VERIFICATION:- SUCCESSFUL
Complete - 2 successfully verified harnesses, 0 failures, 2 total.
"""


def self_test():
    cases = [
        ("satisfied", SATISFIED, True, (2, 2)),
        ("unsatisfied", UNSATISFIED, False, (1, 2)),
        ("unreachable cover, unreachable assertion", UNREACHABLE, False, (0, 0)),
        ("terse, unsatisfied", TERSE_UNSATISFIED, False, (0, 1)),
        ("no covers", NO_COVERS, True, (0, 0)),
        ("second of two harnesses unsatisfied", TWO_HARNESSES, False, (3, 5)),
        ("empty output", "", False, (0, 0)),
    ]
    bad = 0
    for name, text, passes, counts in cases:
        problems, satisfied, total = judge(text)
        ok = (not problems) == passes and (satisfied, total) == counts
        if name.startswith("unreachable"):
            # The unreachable assertion alone is not a cover problem.
            ok = ok and len(problems) == 1
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {'passes' if not problems else 'fails'}")
        bad += not ok
    if bad:
        print(f"FAIL: {bad} self-test cases", file=sys.stderr)
        return 1
    print(f"all {len(cases)} cases hold")
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    if argv[0] == "-":
        text = sys.stdin.read()
    else:
        with open(argv[0], encoding="utf-8", errors="replace") as f:
            text = f.read()
    problems, satisfied, total = judge(text)
    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    if problems:
        return 1
    print(f"covers: {satisfied} of {total} satisfied")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
