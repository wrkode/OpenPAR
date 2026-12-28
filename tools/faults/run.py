#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Puts known faults into a copy of the sources and checks that a test notices.

  run.py SCRATCH [--revision REV | --working-copy] [--jobs N] [--part I/N]
         [--balance FILE] [--times FILE] [--cold] [--list] [WORD ...]
  run.py --anchors

--anchors only checks, in a second, that every fault still applies to the
working copy: its text occurs exactly once, the change differs, and no fault is
listed twice. It compiles nothing. tools/check.sh runs it.

The sources come from one commit, taken once, so nothing can change them while
the faults run. --working-copy takes the files as they are, and the report says
so. WORDs select faults by file or text.

--part I/N runs one of N parts. With --balance FILE (tools/faults/times.txt by
default, if it exists) the parts are cut by the seconds that each fault took
before, longest first onto the part with the least so far, so that the parts
end together. A fault not in the file counts as the median. The cut depends
only on the list of faults and the file, so every part sees the same cut.
--times FILE writes the seconds of this run, for the next.

Every worker builds the unchanged sources once, its seed. Each fault then
starts from a fresh copy of the frozen sources and a fresh copy of that seed,
in the same directory, so nothing of an earlier fault can remain. Cargo
rebuilds what the change touches. A fault in a crate's source has to rebuild
that crate, or the result is INFRA: the experiment did not happen as intended.
--cold builds every fault from nothing instead, as before, for comparison.

Each fault gets one of these results:
  CAUGHT    tests failed, and some of the same tests failed again
  MISSED    every test passed
  UNSTABLE  tests failed once and not again, which proves nothing
  INVALID   the changed sources do not compile, so there was no experiment
  CRASHED   a test program died. Probably noticed, not counted
  TIMEOUT   a build or test did not end within the limit
  INFRA     the harness could not run the experiment as intended, or the
            host tool tests found the machine too busy for their real-clock
            checks (exit 4). Never counted as noticed

Exit 0 only if every fault was CAUGHT and the controls are in order. The
controls are unmodified sources, as many at once as there are jobs, before and
after. A positive control is a fault that has to be caught.

This shows that tests notice these faults. It says nothing about others.
"""
import argparse
import concurrent.futures as futures
import hashlib
import os
import platform
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from faults import FAULTS, POSITIVE  # noqa: E402

LIMIT = 900
# This test compares a digest of the sources, so it fails for any change at all.
# That is its purpose, and it says nothing about whether a fault was understood.
BLIND = ["--skip", "golden_policy"]


def problems(root):
    """Faults that no longer apply to the sources under root."""
    def problem(fault):
        name, old, new = fault
        try:
            with open(os.path.join(root, name)) as f:
                found = f.read().count(old)
        except FileNotFoundError:
            return f"{name}: no such file"
        return None if found == 1 and old != new else f"{name}: {found} times: {old!r}"
    wrong = list(filter(None, map(problem, FAULTS + [POSITIVE])))
    twice = len(FAULTS) - len(set(FAULTS))
    return wrong + ([f"{twice} faults are listed twice"] if twice else [])


def key(fault):
    """Names a fault by its content, so that times survive a new order."""
    return hashlib.sha256("\0".join(fault).encode()).hexdigest()[:16]


def package(root, name):
    """The Cargo package of a source file in the sources under root, or None
    for a file outside any package, such as a script."""
    m = re.match(r"crates/([^/]+)/", name)
    if not m:
        return None
    return manifests(root).get(m.group(1), (None, set()))[0]


def manifests(root):
    """Package name and path dependencies of each crate directory."""
    found = {}
    folder = os.path.join(root, "crates")
    for crate in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        path = os.path.join(folder, crate, "Cargo.toml")
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        name = re.search(r'^name = "([^"]+)"', text, re.M)
        uses = set(re.findall(r'path = "\.\./([^"]+)"', text))
        # Path dependencies in [dependencies] only: what links the library.
        normal = re.search(r"^\[dependencies\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
        links = set(re.findall(r'path = "\.\./([^"]+)"', normal.group(1))) if normal else set()
        found[crate] = (name.group(1) if name else None, uses, links)
    return found


def dependents(root, name):
    """The package of a source file and every package Cargo must rebuild."""
    m = re.match(r"crates/([^/]+)/", name)
    if not m:
        return set()
    crates = manifests(root)
    # A changed library changes every library that links it, through
    # [dependencies] only; a dev-dependency is not passed on. Then every
    # package that uses one of those, as a dependency or a dev-dependency, is
    # rebuilt for its tests.
    changed, todo = {m.group(1)}, [m.group(1)]
    while todo:
        here = todo.pop()
        for crate, (_, _, links) in crates.items():
            if here in links and crate not in changed:
                changed.add(crate)
                todo.append(crate)
    found = changed | {c for c, (_, uses, _) in crates.items() if uses & changed}
    return {crates[c][0] for c in found if crates.get(c, (None,))[0]}


def balance(chosen, parts, path):
    """Each fault's part: longest first onto the part with the least time."""
    times = {}
    if path and os.path.exists(path):
        with open(path) as f:
            for line in f:
                words = line.split()
                if len(words) == 2 and not line.startswith("#"):
                    try:
                        times[words[0]] = float(words[1])
                    except ValueError:
                        pass
    if not times:
        return {n: i % parts for i, (n, _) in enumerate(chosen)}
    known = sorted(times.values())
    median = known[len(known) // 2]
    cost = [(times.get(key(f), median), n) for n, f in chosen]
    load = [0.0] * parts
    where = {}
    for seconds, n in sorted(cost, key=lambda c: (-c[0], c[1])):
        least = min(range(parts), key=lambda i: (load[i], i))
        load[least] += seconds
        where[n] = least
    return where


def copy(source, target):
    """A full copy with times kept. Copy-on-write where the system has it."""
    if sys.platform == "darwin":
        command = ["cp", "-c", "-pR", source, target]
    elif sys.platform.startswith("linux"):
        command = ["cp", "-a", "--reflink=auto", source, target]
    else:
        command = None
    if command and subprocess.run(command, capture_output=True).returncode == 0:
        return
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(source, target, symlinks=True)


CHILDREN = set()  # process groups that are running, to stop on interruption


def stop_children():
    for group in list(CHILDREN):
        try:
            os.killpg(group, signal.SIGKILL)
        except OSError:
            pass


def run(command, where, target):
    """Exit code and output. Nothing stays behind after a timeout."""
    env = dict(os.environ, CARGO_TARGET_DIR=target, RUSTFLAGS="-Awarnings", LC_ALL="C",
               CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never")
    # Would rewrite what the tests compare with, or build something else.
    for name in ("OPENPAR_BLESS", "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(name, None)
    with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as out:
        p = subprocess.Popen(command, cwd=where, env=env, stdout=out, stderr=out,
                             start_new_session=True)
        CHILDREN.add(p.pid)
        try:
            code = p.wait(LIMIT)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            code = None
        finally:
            CHILDREN.discard(p.pid)
        out.seek(0)
        return code, out.read()


def gone(path):
    """Removes a directory and says whether it is really gone. A copy into a
    directory that still exists would land inside it, next to what an earlier
    fault left there."""
    shutil.rmtree(path, ignore_errors=True)
    return not os.path.lexists(path)


def freeze(args, scratch):
    frozen = os.path.join(scratch, "frozen")
    os.mkdir(frozen)
    git = ["git", "-C", ROOT]
    if args.working_copy:
        names = subprocess.run(git + ["ls-files", "-coz", "--exclude-standard"],
                               check=True, capture_output=True).stdout.split(b"\0")
        for name in filter(None, map(os.fsdecode, names)):
            if os.path.exists(os.path.join(ROOT, name)):
                os.makedirs(os.path.join(frozen, os.path.dirname(name)), exist_ok=True)
                shutil.copy2(os.path.join(ROOT, name), os.path.join(frozen, name))
        what = "working copy"
    else:
        what = subprocess.run(git + ["rev-parse", "--verify", args.revision + "^{commit}"],
                              check=True, capture_output=True, text=True).stdout.strip()
        tar = subprocess.run(git + ["archive", what], check=True, capture_output=True).stdout
        subprocess.run(["tar", "xf", "-", "-C", frozen], input=tar, check=True)
    digest = hashlib.sha256()
    for path, folders, files in os.walk(frozen):
        folders.sort()
        for name in sorted(files):
            full = os.path.join(path, name)
            digest.update(os.path.relpath(full, frozen).encode() + b"\0")
            with open(full, "rb") as f:
                digest.update(hashlib.sha256(f.read()).digest())
    return frozen, what, digest.hexdigest()


def signature(lines):
    """What a failed test reported, without what changes from run to run: the
    number of the thread, and hints about backtraces."""
    keep = [re.sub(r"^thread '([^']*)' \(\d+\)", r"thread '\1'", l) for l in lines
            if l.strip() and not l.startswith("note: run with `RUST_BACKTRACE")]
    return "\n".join(keep)


def program_of(line):
    """A test program from Cargo's line before its results, such as
    "Running tests/linux.rs (target/.../linux-3a09b3ae8d49f0b5)" or
    "Doc-tests openpar_core", without the hash that changes with each build."""
    line = line.strip()
    if line.startswith("Doc-tests "):
        return "doctest " + line.split()[1]
    rest = line[len("Running "):]
    source, _, binary = rest.partition(" (")
    binary = re.sub(r"-[0-9a-f]{8,}$", "", os.path.basename(binary.rstrip(")")))
    return f"{binary} {source.replace('unittests ', '')}"


class Bench:
    """Workers, each with its own directory, sources, target and seed."""

    def __init__(self, scratch, frozen, jobs, cold, confirm="targeted", history=None):
        self.scratch, self.frozen, self.cold = scratch, frozen, cold
        # targeted: confirm a failure by running the same tests again; full:
        # run the whole suite a second time, as before.
        self.confirm, self.history = confirm, history or {}
        self.passed = None  # tests that every unchanged control passed
        self.local = threading.local()  # each worker's last failure reports
        self.free = queue.Queue()
        self.lock, self.count = threading.Lock(), 0
        self.retired = set()
        for k in range(jobs):
            self.free.put(os.path.join(scratch, f"worker{k}"))

    def seed(self, slot):
        """Builds the unchanged sources once, and keeps the result aside."""
        os.makedirs(slot, exist_ok=True)
        sources, target, seed = (os.path.join(slot, n) for n in ("src", "target", "seed"))
        copy(self.frozen, sources)
        for command in (["cargo", "test", "--workspace", "--no-run", "--locked"],
                        ["cargo", "build", "-p", "openparctl", "--locked"]):
            code, text = run(command, sources, target)
            if code != 0:
                return f"seed build failed: {command}"
        os.rename(target, seed)
        return None

    def seeds(self, pool):
        slots = list(self.free.queue)
        return [w for w in pool.map(self.seed, slots) if w]

    def tests(self, where, target, tool, names=None, doc=False):
        """Names of the tests that ran, those that failed, and how it ended.
        Names carry their test program, and doctests count as well. With
        names, only those tests run, by exact name, in a fresh process each
        time: doctests (doc) or all other tests. The failure of each failed
        test is kept in self.last, for comparing two runs."""
        if tool:
            code, text = run(["sh", "tools/test.sh", os.path.join(target, "debug/openparctl")],
                             where, target)
            # "FAIL: what: details". The details can differ between two runs.
            lines = [": ".join(l.split(": ")[:2]) for l in text.splitlines() if l.startswith("FAIL")]
            if code == 0:
                return ["tools/test.sh"], [], "ended"
            # Exit 4: the machine was too busy for the real-clock checks. That
            # is about the machine, never about the fault.
            if code == 4:
                return ["tools/test.sh"], ["machine too busy for real-clock checks"], "inconclusive"
            return ["tools/test.sh"], lines[:1] or ["tools/test.sh"], \
                "ended" if code is not None else "timeout"
        command = ["cargo", "test", "--workspace", "--locked", "--no-fail-fast"]
        if names is not None:
            command += ["--doc"] if doc else ["--lib", "--bins", "--tests"]
        command += ["--", *BLIND]
        if names is not None:
            # libtest's --exact does not match doctest names, so doctests are
            # chosen by name as a filter; results are kept by their full,
            # qualified name below in any case.
            command += ([] if doc else ["--exact"]) + sorted({n.split(": ", 1)[1] for n in names})
        code, text = run(command, where, target)
        ran, line_before = [], "Running ?"
        how, block, signatures = None, [], {}
        for line in text.splitlines():
            m = re.match(r"^test (.+?) \.\.\. (ok|FAILED)$", line)
            if m:
                ran.append((f"{program_of(line_before)}: {m.group(1)}", m.group(2)))
            elif line.strip().startswith(("Running ", "Doc-tests ")):
                line_before = line
            # The report of a failed test: "---- NAME stdout ----" up to the
            # next one or the list of failures.
            m = re.match(r"^---- (.+?) stdout ----$", line)
            if m or line == "failures:":
                if how:
                    signatures[how] = signature(block)
                how, block = (f"{program_of(line_before)}: {m.group(1)}" if m else None), []
            elif how:
                block.append(line)
        if how:
            signatures[how] = signature(block)
        self.local.last = signatures
        failed = sorted({name for name, how in ran if how == "FAILED"})
        if code is None:
            return [n for n, _ in ran], failed, "timeout"
        return [name for name, _ in ran], failed, "ended" if code == 0 or failed else "crashed"

    def confirmed(self, sources, target, failed, first, how):
        """The failed tests that fail again when run once more, in a fresh
        process with only the failed tests selected, with the same report, and
        that every unchanged control passed. Doctests and other tests are
        confirmed separately, by kind."""
        if self.passed is None:
            return None
        sure = []
        for doc in (False, True):
            names = [n for n in failed if n.startswith("doctest ") == doc and n in first]
            if not names:
                continue
            _, again, ended = self.tests(sources, target, False, names=names, doc=doc)
            if ended != "ended":
                continue
            sure += [n for n in names
                     if n in again and self.local.last.get(n) == first[n] and n in self.passed]
        if not sure:
            return None
        self.local.caught = sorted(sure)
        return "CAUGHT", [f"{how}, confirmed in a fresh run: {', '.join(sorted(sure))}"]

    def targeted(self, sources, target, fault):
        """Tests that noticed this fault before run first. If one fails and
        the failure is confirmed, the fault is noticed; otherwise nothing is
        concluded here and the whole suite runs."""
        before = [n for n in self.history.get(key(fault), []) if self.passed and n in self.passed]
        if not before:
            return None
        failed, first = [], {}
        for doc in (False, True):
            names = [n for n in before if n.startswith("doctest ") == doc]
            if not names:
                continue
            ran, bad, ended = self.tests(sources, target, False, names=names, doc=doc)
            if ended != "ended":
                return None
            failed += bad
            first.update(self.local.last)
        if not failed:
            return None
        found = self.confirmed(sources, target, failed, first, "earlier tests")
        return found + (len(before),) if found else None

    def try_fault(self, fault):
        """Result, reasons, tests that ran, seconds, and the tests that
        noticed the fault (for --record)."""
        began = time.monotonic()
        self.local.caught = []
        result = self.experiment(fault)
        caught = self.local.caught if result[0] == "CAUGHT" else []
        return result + (time.monotonic() - began, caught)

    def experiment(self, fault):
        if self.cold:
            with self.lock:
                self.count += 1
                slot = os.path.join(self.scratch, f"cold{self.count}")
        else:
            slot = self.free.get()
            if slot in self.retired:
                self.free.put(slot)
                return "INFRA", ["this worker was retired: its directory could not be emptied"], 0
        sources, target = os.path.join(slot, "src"), os.path.join(slot, "target")
        retire = False
        try:
            if not (gone(sources) and gone(target)):
                retire = True
                return "INFRA", ["a directory of an earlier experiment could not be removed"], 0
            copy(self.frozen, sources)
            if not self.cold:
                copy(os.path.join(slot, "seed"), target)
            tool, crate = False, None
            if fault:
                name, old, new = fault
                tool = name.startswith("tools/")
                path = os.path.join(sources, name)
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                changed = text.replace(old, new, 1)
                # A control replaces a text by itself and changes nothing.
                if text.count(old) != 1 or (changed == text) != (old == new):
                    return "INFRA", ["the fault does not apply to the frozen sources"], 0
                with open(path, "w", encoding="utf-8") as f:
                    f.write(changed)
                with open(path, encoding="utf-8") as f:
                    if f.read() != changed:
                        return "INFRA", ["the change was not written"], 0
                if old != new:
                    crate = dependents(self.frozen, name)
            build = ["cargo", "build", "-p", "openparctl"] if tool else \
                ["cargo", "test", "--workspace", "--no-run"]
            code, text = run(build + ["--locked"], sources, target)
            if code is None:
                return "TIMEOUT", ["build"], 0
            if code != 0:
                why = next((l for l in text.splitlines() if l.startswith("error")), "no end")
                # Only a diagnostic of the compiler at a place in the sources
                # means that the change does not compile. Anything else, such
                # as a killed compiler or a full disk, is about the machine.
                if not tool and re.search(r"^\s*--> crates/", text, re.M):
                    return "INVALID", [why], 0
                return "INFRA", [f"build failed without a diagnostic in the sources: {why}"], 0
            compiled = set(re.findall(r"^\s*Compiling (\S+) v", text, re.M))
            if crate and not crate <= compiled:
                return "INFRA", [f"{', '.join(sorted(crate - compiled))} not rebuilt after the change"], 0
            if not fault and not self.cold and compiled:
                return "INFRA", [f"the seed was rebuilt: {sorted(compiled)}"], 0
            if not tool and fault and self.confirm == "targeted":
                found = self.targeted(sources, target, fault)
                if found:
                    return found
            ran, failed, ended = self.tests(sources, target, tool)
            if not fault and ended == "ended" and not failed and not tool:
                with self.lock:
                    ok = set(ran)
                    self.passed = ok if self.passed is None else self.passed & ok
            if ended == "timeout":
                return "TIMEOUT", failed or ["tests"], len(ran)
            if ended == "inconclusive":
                return "INFRA", failed, len(ran)
            if ended == "crashed":
                return "CRASHED", failed, len(ran)
            if not failed:
                return "MISSED", [], len(ran)
            first = dict(getattr(self.local, "last", {}))
            if not tool and self.confirm == "targeted":
                found = self.confirmed(sources, target, failed, first, "suite")
                if found:
                    return found + (len(ran),)
            _, again, ended = self.tests(sources, target, tool)
            if ended == "inconclusive":
                return "INFRA", again, len(ran)
            # The second run has to end as the first did, or it proves nothing.
            if ended != "ended":
                return ("TIMEOUT" if ended == "timeout" else "UNSTABLE"), failed, len(ran)
            # The same test, and for Rust tests the same report: a repeated
            # name alone is not enough.
            legacy = tool or self.confirm == "full"
            last = self.local.last
            both = [name for name in failed if name in again and (legacy or (
                name in first and name in last and last[name] == first[name]
                and self.passed is not None and name in self.passed))]
            self.local.caught = both
            return ("CAUGHT" if both else "UNSTABLE"), both or failed, len(ran)
        except Exception as e:  # noqa: BLE001 - any surprise is about the harness
            return "INFRA", [f"{type(e).__name__}: {e}"], 0
        finally:
            removed = gone(target) and gone(sources)
            if self.cold:
                shutil.rmtree(slot, ignore_errors=True)
            elif removed and not retire:
                self.free.put(slot)
            else:
                # A worker whose directory cannot be emptied runs no more faults.
                self.retired.add(slot)
                self.free.put(slot)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    if sys.argv[1:] == ["--anchors"]:
        wrong = problems(ROOT)
        if wrong:
            print("FAIL: every text has to occur exactly once, and change:", *wrong,
                  sep="\n  ", file=sys.stderr)
            sys.exit(1)
        print(f"faults: all {len(FAULTS)} still apply")
        timed = set()
        if os.path.exists(os.path.join(HERE, "times.txt")):
            with open(os.path.join(HERE, "times.txt")) as f:
                timed = {line.split()[0] for line in f if line.strip() and not line.startswith("#")}
        untimed = sum(key(f) not in timed for f in FAULTS)
        print(f"faults: {len(FAULTS) - untimed} of {len(FAULTS)} have measured times"
              + (f"; {untimed} are cut as the median until tools/ci/fault-times.py runs after a full run"
                 if untimed else ""))
        sys.exit(0)
    p.add_argument("scratch")
    p.add_argument("--revision", default="HEAD")
    p.add_argument("--working-copy", action="store_true")
    p.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    p.add_argument("--part", default="1/1")
    p.add_argument("--list", action="store_true")
    p.add_argument("--balance", default=os.path.join(HERE, "times.txt"))
    p.add_argument("--times")
    p.add_argument("--cold", action="store_true")
    p.add_argument("--confirm", choices=["targeted", "full"], default="targeted")
    p.add_argument("--history", default=os.path.join(HERE, "caught.txt"))
    p.add_argument("--record")
    p.add_argument("words", nargs="*")
    args = p.parse_intermixed_args()
    part, parts = map(int, args.part.split("/"))
    if not 1 <= part <= parts:
        p.error("--part has to be I/N with I from 1 to N")
    os.makedirs(args.scratch, exist_ok=True)
    scratch = tempfile.mkdtemp(prefix="faults-", dir=os.path.abspath(args.scratch))

    def interrupted(number, _):
        stop_children()
        raise SystemExit(f"interrupted by signal {number}")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(suite(args, part, parts, scratch))
    finally:
        stop_children()
        shutil.rmtree(scratch, ignore_errors=True)


def suite(args, part, parts, scratch):
    frozen, revision, digest = freeze(args, scratch)

    wrong = problems(frozen)
    if wrong:
        print("every text has to occur exactly once, and change:", *wrong, sep="\n  ")
        return 2
    chosen = [(n, f) for n, f in enumerate(FAULTS, 1)
              if not args.words or any(w in f[0] or w in f[1] for w in args.words)]
    where = balance(chosen, parts, args.balance if parts > 1 else None)
    assert sorted(where) == [n for n, _ in chosen], "every fault in exactly one part"
    chosen = [(n, f) for n, f in chosen if where[n] == part - 1]
    history = {}
    if args.confirm == "targeted" and args.history and os.path.exists(args.history):
        with open(args.history, encoding="utf-8") as f:
            for line in f:
                if "\t" in line and not line.startswith("#"):
                    k, name = line.rstrip("\n").split("\t", 1)
                    history.setdefault(k, []).append(name)
    rustc = subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout.strip()
    print(f"revision {revision}\nsources sha256:{digest}\n{rustc} on {platform.system()} "
          f"{platform.machine()}\nfaults {len(chosen)} of {len(FAULTS)}, part {args.part}, "
          f"jobs {args.jobs}, words {args.words}, "
          f"{'cold builds' if args.cold else 'seeded builds'}, confirmation {args.confirm}, "
          f"history of {len(history)} faults", flush=True)
    if not chosen:
        print("nothing was selected")
        return 2
    if args.list:
        for n, (name, old, new) in chosen:
            print(f"{n:4} {name}\n     - {old!r}\n     + {new!r}")
        return 0
    bench = Bench(scratch, frozen, args.jobs, args.cold, args.confirm, history)

    # Two kinds of test, so two kinds of control. An unmodified tool is one
    # whose text is replaced by itself.
    tools = [f for _, f in chosen if f[0].startswith("tools/")]
    still = [None] * args.jobs + [(f[0], f[1], f[1]) for f in tools[:1]]

    def controls(when):
        results = list(pool.map(bench.try_fault, still))
        fine = all(r[0] == "MISSED" and r[2] > 0 for r in results)
        print(f"control {when}: {'in order' if fine else results}, "
              f"{results[0][2]} tests, {args.jobs} at once, host tools {'included' if tools else 'not needed'}", flush=True)
        return fine and results[0][2]

    totals, times, caught = {}, [], []
    with futures.ThreadPoolExecutor(args.jobs) as pool:
        if not args.cold:
            began = time.monotonic()
            wrong = bench.seeds(pool)
            if wrong:
                print(f"INFRA seeds: {wrong}")
                return 2
            print(f"seeds: {args.jobs} built in {time.monotonic() - began:.0f} s", flush=True)
        first = controls("before")
        positive = first and bench.try_fault(POSITIVE)
        if not first or positive[0] != "CAUGHT":
            print(f"positive control: {positive}")
            return 2
        print("positive control: caught", flush=True)
        for (n, (name, old, new)), (result, why, _, seconds, noticed) in zip(
                chosen, pool.map(bench.try_fault, [f for _, f in chosen])):
            totals[result] = totals.get(result, 0) + 1
            times.append((key((name, old, new)), seconds, n))
            if result == "CAUGHT" and not name.startswith("tools/"):
                caught += [(n, key((name, old, new)), t) for t in noticed]
            print(f"{result:8} {n:4} {name} | {', '.join(why)} | {seconds:.1f} s", flush=True)
            if result != "CAUGHT":
                print(f"     - {old!r}\n     + {new!r}", flush=True)
        last = controls("after")
    print("total", ", ".join(f"{k} {v}" for k, v in sorted(totals.items())))
    if args.record:
        with open(args.record, "w", encoding="utf-8") as f:
            f.write("# tests that caught each fault, by tools/faults/run.py --record; key<TAB>test\n")
            for n, k, t in sorted(caught):
                f.write(f"{k}\t{t}\n")
    if args.times:
        with open(args.times, "w") as f:
            f.write("# seconds per fault, by tools/faults/run.py --times; key, seconds\n")
            for k, seconds, n in sorted(times, key=lambda t: t[2]):
                f.write(f"{k} {seconds:.1f}\n")
    if not last or last != first:
        print("the controls differ, so nothing above counts")
        return 2
    return 0 if set(totals) == {"CAUGHT"} else 1


if __name__ == "__main__":
    main()
