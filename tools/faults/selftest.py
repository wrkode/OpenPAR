#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deliberate tests of tools/faults/run.py, on a made-up Cargo workspace.

  tools/faults/selftest.py

Builds a workspace of two crates, where one depends on the other, and uses the
runner's own workers on it, with real compilation and real tests:

  1. A control recompiles nothing, and all tests pass: MISSED.
  2. A change that breaks behavior in the library is CAUGHT by a test of the
     crate that depends on it, which therefore was rebuilt; one that only a
     doctest notices is CAUGHT too.
  3. A change that does not compile is INVALID.
  4. After a fault, the next control in the same worker sees nothing of it.
  5. A change that Cargo would not rebuild (its file made older than the seed)
     is INFRA, never MISSED or CAUGHT: a stale executable cannot pass for a
     tested fault.
  6. The frozen sources are the same before and after all of it.
  7. A test that fails without any fault makes the control fail, and cannot
     make a fault CAUGHT.
  8. A build that fails without a diagnostic in the sources is INFRA.
  9. A script fault is CAUGHT although its failure text differs between the
     two runs; exit 4 from the test script (too busy) is INFRA.
 10. A directory that cannot be removed afterwards retires the worker: every
     later fault there is INFRA, so nothing runs on what was left behind.
 11. A fault is CAUGHT only if a test fails, fails again alone in a fresh
     process with the same report, and passed in the unchanged control. A test
     that fails once only, or whose report differs each time, is UNSTABLE.
 12. Tests that noticed a fault before run first; if they pass, the whole
     suite runs.

Exit 0 if every one holds. Takes some seconds; needs cargo.
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import run  # noqa: E402

LIB = """/// Doubles.
///
/// ```
/// assert_eq!(lib::double(5), 10);
/// ```
pub fn double(x: u32) -> u32 {
    x * 2
}
/// Only for the doctest.
///
/// ```
/// assert_eq!(lib::LIMIT, 7);
/// ```
pub const LIMIT: u32 = 7;
#[cfg(test)]
mod tests {
    #[test]
    fn doubles() {
        assert_eq!(super::double(3), 6);
    }
    #[test]
    fn marker() {
        let _ = 0; // marker
    }
}
"""
APP = """pub fn quadruple(x: u32) -> u32 {
    lib::double(lib::double(x))
}
#[cfg(test)]
mod tests {
    #[test]
    fn quadruples() {
        assert_eq!(super::quadruple(1), 4);
    }
}
"""


def tree(root):
    files = {
        "Cargo.toml": '[workspace]\nmembers = ["crates/lib", "crates/app"]\nresolver = "2"\n',
        "crates/lib/Cargo.toml": '[package]\nname = "lib"\nversion = "0.1.0"\nedition = "2021"\n',
        "crates/lib/src/lib.rs": LIB,
        "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
                                 '[dependencies]\nlib = { path = "../lib" }\n',
        "crates/app/src/lib.rs": APP,
        # A host tool and its test script, as tools/test.sh is for the real ones.
        "tools/tool.sh": "echo ok\n",
        "tools/test.sh": 'out=$(sh tools/tool.sh)\n'
                         'case "$out" in ok) ;; busy) exit 4 ;; *) echo "FAIL: tool: $out $$" >&2; exit 1 ;; esac\n',
        # The runner also builds this package for faults in scripts.
        "crates/ctl/Cargo.toml": '[package]\nname = "openparctl"\nversion = "0.1.0"\nedition = "2021"\n',
        "crates/ctl/src/main.rs": "fn main() {}\n",
    }
    files["Cargo.toml"] = files["Cargo.toml"].replace('"crates/app"]', '"crates/app", "crates/ctl"]')
    for name, text in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
    import subprocess
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root, check=True,
                   capture_output=True)
    # Sources older than any build, as a checkout from a commit is.
    for folder, _, names in os.walk(root):
        for n in names:
            os.utime(os.path.join(folder, n), (1_600_000_000, 1_600_000_000))


def digest(root):
    h = hashlib.sha256()
    for folder, dirs, names in sorted(os.walk(root)):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(folder, n)
            with open(p, "rb") as f:
                h.update(p.encode() + f.read() + str(os.stat(p).st_mtime_ns).encode())
    return h.hexdigest()


def main():
    scratch = tempfile.mkdtemp(prefix="faults-selftest-")
    wrong = []
    try:
        frozen = os.path.join(scratch, "frozen")
        tree(frozen)
        before = digest(frozen)
        bench = run.Bench(scratch, frozen, 1, cold=False)
        seed = bench.seed(list(bench.free.queue)[0])
        if seed:
            sys.exit(f"FAIL: {seed}")

        def check(name, fault, want, why=None):
            result = bench.try_fault(fault)
            ok = result[0] == want and (why is None or any(why in w for w in result[1]))
            print(f"{'ok  ' if ok else 'FAIL'} {name}: {result[0]} {result[1]}")
            if not ok:
                wrong.append(name)

        lib = "crates/lib/src/lib.rs"
        check("1 control", None, "MISSED")
        check("2 broken behavior, caught in the crate and in its dependent",
              (lib, "x * 2", "x * 3"), "CAUGHT", "app src/lib.rs: tests::quadruples")
        check("2b only a doctest notices, confirmed as a doctest",
              (lib, "pub const LIMIT: u32 = 7;", "pub const LIMIT: u32 = 8;"),
              "CAUGHT", "suite, confirmed in a fresh run: doctest lib")
        check("3 does not compile", (lib, "x * 2", "x *"), "INVALID")
        check("4 control after faults", None, "MISSED")

        # 5: a change whose file looks older than the seed, so Cargo keeps
        # the old executable. The build step ages the file just before Cargo.
        build = run.run

        def aged(command, where, target):
            path = os.path.join(where, lib)
            if os.path.exists(path):
                os.utime(path, (1_600_000_000, 1_600_000_000))
            return build(command, where, target)
        run.run = aged
        try:
            check("5 change that Cargo does not see", (lib, "x * 2", "x * 3"), "INFRA", "not rebuilt")
        finally:
            run.run = build
        check("4b control after the stale change", None, "MISSED")

        # 8: a build that fails without a compiler diagnostic in the sources,
        # as when the compiler is killed, is about the machine.
        def killed(command, where, target):
            if "--no-run" in command:
                return 101, "error: could not compile `lib`\nprocess didn't exit successfully: (signal: 9, SIGKILL)\n"
            return build(command, where, target)
        run.run = killed
        try:
            check("8 killed compiler", (lib, "x * 2", "x * 3"), "INFRA", "without a diagnostic")
        finally:
            run.run = build

        # 9: scripts. A failure with changing details is caught; exit 4 is not.
        tool = "tools/tool.sh"
        check("9 script fault", (tool, "echo ok", "echo broken"), "CAUGHT", "FAIL: tool")
        check("9b busy machine", (tool, "echo ok", "echo busy"), "INFRA", "too busy")
        check("9c script control", (tool, "echo ok", "echo ok"), "MISSED")

        # 11: the rule for noticing. A test that fails once only, or whose
        # report changes between runs, does not make a fault caught.
        marker = "let _ = 0; // marker"
        flag = os.path.join(scratch, "flaky-flag")
        once = f'let p = std::path::Path::new({json.dumps(flag)}); if !p.exists() {{ std::fs::write(p, "").unwrap(); panic!("first time"); }}'
        check("11 fails once only", (lib, marker, once), "UNSTABLE")
        varying = 'panic!("{:?}", std::time::SystemTime::now());'
        check("11b report differs each time", (lib, marker, varying), "UNSTABLE")
        check("11c same report each time", (lib, marker, 'panic!("always");'), "CAUGHT", "confirmed in a fresh run")
        # 12: tests that noticed a fault before run first, and are confirmed.
        fault = (lib, "x * 2", "x * 3")
        bench.history = {run.key(fault): ["lib src/lib.rs: tests::doubles"]}
        check("12 earlier tests first", fault, "CAUGHT", "earlier tests, confirmed in a fresh run: lib src/lib.rs: tests::doubles")
        bench.history = {run.key(fault): ["lib src/lib.rs: tests::marker"]}
        check("12b earlier tests pass: the whole suite runs", fault, "CAUGHT", "suite, confirmed in a fresh run")
        bench.history = {}

        # 10: a directory that cannot be removed retires its worker.
        remove = shutil.rmtree
        target_of = os.path.join(list(bench.free.queue)[0], "target")

        def stuck(path, *a, **k):
            if path == target_of:
                return None
            return remove(path, *a, **k)
        run.shutil.rmtree = stuck
        try:
            # This experiment started clean; only its directory stays behind.
            check("10 directory left behind", None, "MISSED")
        finally:
            run.shutil.rmtree = remove
        check("10b worker stays retired", None, "INFRA", "retired")

        if digest(frozen) != before:
            print("FAIL 6 frozen sources changed")
            wrong.append("6")
        else:
            print("ok   6 frozen sources unchanged")

        # 7: a test that fails on unchanged sources.
        broken = os.path.join(scratch, "broken")
        tree(broken)
        with open(os.path.join(broken, "crates/app/src/lib.rs"), "w") as f:
            f.write(APP.replace("), 4)", "), 5)"))
        os.utime(os.path.join(broken, "crates/app/src/lib.rs"), (1_600_000_000, 1_600_000_000))
        other = run.Bench(os.path.join(scratch, "b"), broken, 1, cold=False)
        os.makedirs(os.path.join(scratch, "b"))
        if other.seed(list(other.free.queue)[0]):
            wrong.append("7 seed")
        result = other.try_fault(None)
        ok = result[0] != "MISSED"
        print(f"{'ok  ' if ok else 'FAIL'} 7 a failing control is not in order: {result[0]} {result[1]}")
        if not ok:
            wrong.append("7")
        # 7b: a test that failed without the fault cannot notice the fault.
        result = other.try_fault(("crates/lib/src/lib.rs", "x * 2", "x * 2 + 0"))
        ok = result[0] == "UNSTABLE"
        print(f"{'ok  ' if ok else 'FAIL'} 7b a test that the control failed notices nothing: {result[0]} {result[1]}")
        if not ok:
            wrong.append("7b")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if wrong:
        sys.exit(f"FAIL: {wrong}")
    print("runner self-test: all hold")


if __name__ == "__main__":
    main()
