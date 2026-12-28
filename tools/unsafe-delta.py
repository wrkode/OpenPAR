#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reports what changed in unsafe Rust between a baseline revision and now.

  tools/unsafe-delta.py [BASE [HEAD]]

BASE defaults to origin/main; HEAD to the working copy. For each component of
tools/unsafe-metrics.py it prints the baseline, the current value and the
difference of every measure, and then every unsafe block and item that was
added, removed or changed. A site is identified by its file, its enclosing
function and its order within that function; "changed" means its text differs
(whitespace aside). Independent review coverage cannot be measured from the
sources: a changed or added site is not reviewed until a review says so, whatever
its baseline status. Measurement boundaries are those of
tools/unsafe-metrics.py, unchanged.

  tools/unsafe-delta.py --assumptions FILE [--update]

The assumption records of docs/development/unsafe-policy.md, section 5: every
site of a privileged component has one record in FILE (tools/unsafe-sites.txt)
naming what its safety argument assumes and the code or files that establish
or could break it (`depends`). The check fails when a site has no record, a
record names no site, a field is missing, or a site's own text (`text`) or
the text of anything it depends on (`argument`) differs from the hashes
recorded at its last reassessment: a site whose own text is unchanged is
flagged when its premises change. It cannot tell whether an argument still
holds, nor find a dependency nobody recorded; it makes someone look.
--update rewrites the two hashes of every record from the working copy, after
the reassessment the records' `reviewed` lines state; it changes nothing else.
"""
import hashlib
import re
import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = "origin/main"
spec = importlib.util.spec_from_file_location("metrics", os.path.join(ROOT, "tools", "unsafe-metrics.py"))
metrics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metrics)
KEYS = ["lines", "unsafe-lines", "blocks", "items", "safety", "files-with-unsafe"]


def listing(rev, paths):
    """{relative path: text} of the .rs files under PATHS at REV (None: working copy)."""
    out = {}
    for p in paths:
        if rev is None:
            for f in metrics.files([p]):
                out[os.path.relpath(f, ROOT)] = open(f, encoding="utf-8").read()
            continue
        names = subprocess.run(["git", "-C", ROOT, "ls-tree", "-r", "--name-only", rev, "--", p],
                               capture_output=True, text=True, check=True).stdout.split()
        for n in names:
            if n.endswith(".rs"):
                out[n] = subprocess.run(["git", "-C", ROOT, "show", f"{rev}:{n}"],
                                        capture_output=True, text=True, check=True).stdout
    return out


def totals(texts):
    t = dict.fromkeys(KEYS, 0)
    for text in texts.values():
        for k, v in metrics.measure_text(text).items():
            t[k] += v
    return t


def keyed(texts):
    out, seen = {}, {}
    for f, text in sorted(texts.items()):
        for kind, owner, line, body in metrics.sites(text):
            n = seen.get((f, owner), 0)
            seen[(f, owner)] = n + 1
            out[(f, owner, n)] = (kind, line, body)
    return out


FIELDS = ["preconditions", "ownership", "lifetime", "concurrency", "initialization", "context",
          "interruptibility", "callers", "environment", "failure", "evidence", "reviewed", "status"]
STATUS = ("accepted", "recorded", "suspended")
PRIVILEGED = ("probe-firmware-interface", "boot-stage-firmware-interface", "monitor-privileged-interface")


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def function_text(text, name):
    """The text of every function NAME in TEXT (signature to closing brace),
    whitespace-normalized, in order; empty if there is none."""
    code = metrics.strip(text)
    out = []
    for m in re.finditer(r"\bfn\s+" + re.escape(name) + r"\b", code):
        # The body's brace, or the `;` of a declaration, outside () and [].
        brace, depth, j = -1, 0, m.end()
        while j < len(code):
            c = code[j]
            depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(c, 0)
            if depth == 0 and c in "{;":
                brace = j if c == "{" else -1
                break
            j += 1
        if brace < 0:
            continue
        depth, j = 0, brace
        while j < len(code):
            depth += {"{": 1, "}": -1}.get(code[j], 0)
            if depth == 0:
                break
            j += 1
        out.append(" ".join(text[m.start():j + 1].split()))
    return "\n".join(out)


def dependency_text(spec):
    """The text a `depends` entry names: FILE, or FILE fn=NAME."""
    words = spec.split()
    path = os.path.join(ROOT, words[0])
    if not os.path.exists(path):
        return None
    text = open(path, encoding="utf-8").read()
    if len(words) == 1:
        return text
    if len(words) == 2 and words[1].startswith("fn="):
        found = function_text(text, words[1][3:])
        return found or None
    return None


def read_records(path):
    records, current = [], None
    for number, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("site "):
            current = {"id": line.split()[1], "line": number, "depends": []}
            records.append(current)
            continue
        if current is None or not line.startswith("  "):
            raise SystemExit(f"{path}:{number}: not inside a site record")
        key, _, value = line.strip().partition(" ")
        if key == "depends":
            current["depends"].append(value.strip())
        elif key in current:
            raise SystemExit(f"{path}:{number}: {key} twice in {current['id']}")
        else:
            current[key] = value.strip()
    return records


def argument(record):
    parts = []
    for spec in sorted(record["depends"]):
        text = dependency_text(spec)
        parts.append(spec + "\n" + (text if text is not None else "<missing>"))
    return sha("\n".join(parts))


def assumptions(path, update):
    records = read_records(path)
    current = {}
    for name in PRIVILEGED:
        current.update(keyed(listing(None, metrics.DEFAULT[name])))
    problems = []
    seen = set()
    for r in records:
        at = r.get("at", "").split()
        if len(at) < 3:
            problems.append(f"{r['id']}: no `at FILE OWNER ORDINAL`")
            continue
        key = (at[0], " ".join(at[1:-1]), int(at[-1]) - 1)
        if key not in current:
            problems.append(f"{r['id']}: names no site ({' '.join(at)})")
            continue
        if key in seen:
            problems.append(f"{r['id']}: a second record for {' '.join(at)}")
        seen.add(key)
        for field in FIELDS + ["kind", "text", "argument"]:
            if not r.get(field):
                problems.append(f"{r['id']}: no {field}")
        if r.get("status") and r["status"] not in STATUS:
            problems.append(f"{r['id']}: status {r['status']} is none of {', '.join(STATUS)}")
        if not r["depends"]:
            problems.append(f"{r['id']}: depends on nothing; its argument has premises")
        for spec in r["depends"]:
            if dependency_text(spec) is None:
                problems.append(f"{r['id']}: depends on {spec}, which does not exist")
        kind, _, body = current[key]
        text_now, argument_now = sha(body), argument(r)
        if update:
            r["text"], r["argument"] = text_now, argument_now
            continue
        if r.get("text") != text_now:
            problems.append(f"{r['id']}: its own text changed since it was reassessed ({' '.join(at)})")
        if r.get("argument") != argument_now:
            problems.append(f"{r['id']}: something it depends on changed since it was reassessed ({' '.join(at)})")
    for key in sorted(set(current) - seen):
        f, owner, n = key
        problems.append(f"no record for the {current[key][0]} at {f}:{current[key][1]} in {owner} (#{n + 1})")
    if update:
        lines = open(path, encoding="utf-8").read().split("\n")
        by_line = {r["line"]: r for r in records}
        out, record = [], None
        for number, line in enumerate(lines, 1):
            if number in by_line:
                record = by_line[number]
            stripped = line.strip()
            if record and line.startswith("  ") and stripped.split(" ", 1)[0] in ("text", "argument"):
                key = stripped.split(" ", 1)[0]
                line = f"  {key} {record[key]}"
            out.append(line)
        open(path, "w", encoding="utf-8").write("\n".join(out))
    for p in problems:
        print("unsafe-assumptions:", p)
    print(f"unsafe-assumptions: {len(records)} records, {len(current)} sites, "
          f"{'all current' if not problems else str(len(problems)) + ' to look at'}")
    return 1 if problems else 0


def main():
    if sys.argv[1:2] == ["--assumptions"]:
        sys.exit(assumptions(sys.argv[2], "--update" in sys.argv[3:]))
    base = sys.argv[1] if len(sys.argv) > 1 else BASELINE
    head = sys.argv[2] if len(sys.argv) > 2 else None
    print(f"unsafe delta: {base} -> {head or 'working copy'}")
    print("component measure base now delta")
    for name, paths in metrics.DEFAULT.items():
        a, b = totals(listing(base, paths)), totals(listing(head, paths))
        for k in KEYS:
            if a[k] or b[k]:
                print(f"{name} {k} {a[k]} {b[k]} {b[k] - a[k]:+d}")
    print("sites (privileged components):")
    changed = 0
    for name, paths in metrics.DEFAULT.items():
        if name in ("probe-all", "native-model", "boot-stage-complete", "monitor-complete"):
            continue
        a, b = keyed(listing(base, paths)), keyed(listing(head, paths))
        for key in sorted(set(a) | set(b)):
            f, owner, n = key
            if key not in b:
                status, (kind, line, _) = "removed", a[key]
            elif key not in a:
                status, (kind, line, _) = "added", b[key]
            elif a[key][2] != b[key][2]:
                status, (kind, line, _) = "changed", b[key]
            else:
                continue
            changed += 1
            print(f"  {status} {kind} {f}:{line} in {owner} (#{n + 1})")
    if not changed:
        print("  none")
    print(f"sites added, removed or changed: {changed}; each needs review before it counts as reviewed")


if __name__ == "__main__":
    main()
