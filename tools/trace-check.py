#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measures decision coverage of the handover and bring-up safe logic and checks the
traceability inventory (docs/verification/traceability.md).

  tools/trace-check.py

Decision coverage, as defined in docs/specifications/monitor.md, section 7: the
consequential decisions are the refusal outcomes its safe logic can
produce, one per enum variant of

  handover_v2::Error                    crates/native-model/src/handover_v2.rs
  ImageError, and the transfer variants crates/boot-stage/src/lib.rs
    of Refusal and Mismatch
  monitor::Refusal                      crates/monitor/src/lib.rs
  bootstrap::ManifestError, version 2   crates/native-model/src/bootstrap.rs
    uses it (Header, MonitorNotAllowed, AdmissionRecord)

plus the acceptance of each (a good input accepted). A variant is *covered*
when at least one host test asserts that exact outcome: the variant's name
appears inside an `assert!`, `assert_eq!` or `assert_ne!` statement, or in
the cases of a `for` loop whose body asserts, in a test file of the crates
above, other than one that checks a refusal's code or text. The tool prints
every variant with the test files that assert it and exits 1 if any is not
covered. It measures what tests assert, not which lines run: it is not line
or branch coverage, and 100 % here means every refusal outcome is asserted at
least once, nothing more.

It also checks the traceability inventory: every test named there exists, and
every deliberate fault number named there exists and targets the file named.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = [
    "crates/native-model/tests/handover_v2.rs",
    "crates/native-model/tests/bringup.rs",
    "crates/native-model/tests/bootstrap.rs",
    "crates/boot-stage/tests/transfer.rs",
    "crates/monitor/tests/entry.rs",
    "crates/execution-model/tests/models.rs",
]
# (label, file, enum, variants to measure or None for all, prefixes tests use)
ENUMS = [
    ("contract v2", "crates/native-model/src/handover_v2.rs", "Error", None, ["Error::", "E::"]),
    ("image", "crates/boot-stage/src/lib.rs", "ImageError", None, ["ImageError::"]),
    ("boot stage transfer", "crates/boot-stage/src/lib.rs", "Refusal",
     ["Identity", "Image", "Unavailable", "Load", "Manifest", "Digest", "Entry"], ["Refusal::"]),
    ("boot stage transfer", "crates/boot-stage/src/lib.rs", "Mismatch", ["Bootstrap"], ["Mismatch::"]),
    # Timer and Memory are decided by the privileged interface (no PIT
    # answer) or cannot occur (the contract's checks exclude it); no safe
    # decision produces them, so they are not measured here.
    ("monitor", "crates/monitor/src/lib.rs", "Refusal",
     ["Layout", "Environment", "BlockOutside", "BlockLength", "Handover"], ["Refusal::"]),
    # Processor initialization.
    ("contract v3", "crates/native-model/src/handover_v3.rs", "Error", None, ["v3::Error::", "X::"]),
    ("bring-up failure", "crates/native-model/src/bringup.rs", "Failure", None, ["Failure::"]),
    ("bring-up outcome", "crates/native-model/src/bringup.rs", "Outcome", None, ["Outcome::"]),
    ("owner", "crates/native-model/src/bringup.rs", "Owner", None, ["Owner::"]),
    ("verdict", "crates/native-model/src/bringup.rs", "Verdict", None, ["Verdict::"]),
    ("derived state", "crates/native-model/src/bringup.rs", "Derived", None, ["Derived::"]),
    ("recovery eligibility", "crates/native-model/src/bringup.rs", "Eligibility", None, ["Eligibility::"]),
    ("execution image", "crates/execution-model/src/image.rs", "Refusal", None, ["ImageRefusal::"]),
    ("execution record", "crates/execution-model/src/execution.rs", "Refusal", None, ["RecordRefusal::"]),
    ("execution mechanism", "crates/execution-model/src/restart.rs", "Refusal", None, ["Decided::"]),
    ("execution failure class", "crates/execution-model/src/scope.rs", "Class", None, ["Class::"]),
    ("execution observation", "crates/execution-model/src/observation.rs", "Seen", None, ["Seen::"]),
    ("manifest version 2", "crates/native-model/src/bootstrap.rs", "ManifestError",
     ["Header", "MonitorNotAllowed", "AdmissionRecord"], ["ManifestError::"]),
]


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def variants(path, name):
    text = read(path)
    m = re.search(r"pub enum " + name + r"\s*\{(.*?)\n\}", text, re.S)
    body = re.sub(r"//[^\n]*", "", m.group(1))
    return re.findall(r"^\s*([A-Z][A-Za-z0-9]*)\b", body, re.M)


def balanced(text, at, open_, close):
    """The end of the bracketed group that starts at TEXT[AT] (== OPEN_)."""
    depth = 0
    for j in range(at, len(text)):
        depth += (text[j] == open_) - (text[j] == close)
        if depth == 0:
            return j + 1
    return len(text)


def statements(text):
    """Every assertion macro with its arguments, and the header (the list of
    cases) of every `for` loop whose body asserts (a table-driven assertion)."""
    out = []
    for m in re.finditer(r"\bassert(?:_eq|_ne)?!\(", text):
        out.append(text[m.start():balanced(text, m.end() - 1, "(", ")")])
    for m in re.finditer(r"\bfor\b[^{]*\{", text):
        loop = text[m.start():balanced(text, m.end() - 1, "{", "}")]
        if "assert" in loop:
            # Only the header, where a table-driven test lists its cases;
            # a name used elsewhere in the body is not an asserted outcome.
            out.append(m.group(0))
    return out


def main():
    tests = {t: read(t) for t in TESTS}
    # Assertions only: from `assert` to the end of its statement, and not
    # those that check a code or a text (they name variants without
    # producing them).
    asserts = {t: [m for m in statements(text) if ".code()" not in m and ".text()" not in m]
               for t, text in tests.items()}
    total = covered = 0
    print("decision coverage (refusal outcomes asserted by host tests):")
    for label, path, enum, only, prefixes in ENUMS:
        for v in only or variants(path, enum):
            total += 1
            where = [os.path.basename(t) for t, text in tests.items()
                     if any(re.search(re.escape(p + v) + r"\b", stmt)
                            for stmt in asserts[t] for p in prefixes)]
            if where:
                covered += 1
            print(f"  {'ok ' if where else 'NO '} {label}: {enum}::{v}  {' '.join(where) or '-'}")
    print(f"covered {covered} of {total}")
    # The traceability inventory.
    inventory = read("docs/verification/traceability.md")
    faults_src = read("tools/faults/faults.py")
    spec = {}
    exec(compile(faults_src, "faults.py", "exec"), spec)
    faults = next(v for v in spec.values() if isinstance(v, list) and v and isinstance(v[0], tuple))
    errors = []
    all_tests = "".join(tests.values())
    for row in re.findall(r"^\|(.+)\|\s*$", inventory, re.M):
        cells = [c.strip() for c in row.split("|")]
        if len(cells) < 4 or cells[0] in ("Decision", "---") or set(cells[0]) <= set("-"):
            continue
        for name in re.findall(r"`([a-z_0-9]+)`", cells[2]):
            if not re.search(r"fn " + name + r"\(", all_tests):
                errors.append(f"test {name} not found")
        file = re.search(r"`([^`]+\.rs)`", cells[1])
        for n in re.findall(r"\b(\d{3})\b", cells[3]):
            n = int(n)
            if not 1 <= n <= len(faults):
                errors.append(f"fault {n} does not exist")
            elif file and faults[n - 1][0] != file.group(1):
                errors.append(f"fault {n} targets {faults[n - 1][0]}, not {file.group(1)}")
    for e in errors:
        print("FAIL:", e)
    if errors or covered != total:
        sys.exit(1)
    print("traceability inventory: every test and fault named exists")


if __name__ == "__main__":
    main()
