#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measures unsafe Rust per component, as docs/development/unsafe-policy.md defines.

  tools/unsafe-metrics.py COMPONENT=PATH[,PATH...] ...
  tools/unsafe-metrics.py                 the components of this repository

A component is a set of source files that will run with one privilege, for
example the probe's firmware interface, a future boot stage or monitor. Its
denominator is the code lines of exactly those files: never the workspace, so
that adding unprivileged code cannot lower a privileged component's share.

For each component it prints:
  lines          code lines: not blank, not only a comment
  unsafe-lines   code lines inside unsafe blocks and unsafe functions,
                 the opening line included
  share          unsafe-lines / lines, in percent
  blocks         `unsafe {` blocks
  items          named unsafe fn, unsafe impl, unsafe trait, unsafe extern
                 block, and global_asm! (assembly outside any function, counted
                 in full as unsafe lines); function
                 pointer types are not items
  safety         `// SAFETY:` comments; there must be one per block and item
  files-with-unsafe

  tools/unsafe-metrics.py --classes     sites per supplementary class:
                 allocator, abi-and-entry, hardware-access, assembly,
                 raw-memory, other (rules in CLASSES; a view only)

  tools/unsafe-metrics.py --check FILE  fails unless every component is within
                 the figures accepted in FILE (tools/unsafe-ceilings.txt)

  tools/unsafe-metrics.py --builds      per component, unsafe lines, blocks
                 and items that are default-only (under
                 cfg(not(feature = "emulation-experiments"))), shared (in both
                 builds) or experiment-only (under cfg(feature =
                 "emulation-experiments")); the default build is shared plus
                 default-only, the experimental build shared plus
                 experiment-only (a view only)

Strings, character literals and comments are skipped when braces are matched.
The measure is of text: it does not expand macros.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = {
    "probe-firmware-interface": ["crates/probe/src/firmware.rs"],
    "probe-all": ["crates/probe/src"],
    "native-model": ["crates/native-model/src"],
    # As declared in docs/development/unsafe-policy.md, section 2.
    "boot-stage-safe-logic": ["crates/boot-stage/src/lib.rs"],
    "boot-stage-firmware-interface": ["crates/boot-stage/src/firmware.rs"],
    "boot-stage-complete": ["crates/boot-stage/src/lib.rs", "crates/boot-stage/src/firmware.rs",
                     "crates/boot-stage/src/main.rs"],
    # As declared in docs/specifications/monitor.md, section 6.
    "monitor-safe-logic": ["crates/monitor/src/lib.rs"],
    "monitor-privileged-interface": ["crates/monitor/src/arch", "crates/monitor/src/main.rs"],
    "monitor-complete": ["crates/monitor/src"],
}


def files(paths):
    for p in paths:
        full = os.path.join(ROOT, p)
        if os.path.isdir(full):
            for d, _, names in sorted(os.walk(full)):
                for n in sorted(names):
                    if n.endswith(".rs"):
                        yield os.path.join(d, n)
        else:
            yield full


def strip(text, mark=False):
    """The text with comments, strings and character literals blanked, lines kept.

    Raw strings (r"..", r#".."#, br#".."#) end only at their own closing
    quote and hashes. With MARK, the inside of a string is filled
    with "x" instead of blanks, so that a line holding only part of a string
    that spans lines still counts as a code line."""
    out, i, n = [], 0, len(text)
    fill = (lambda ch: ch if ch == "\n" else "x") if mark else (lambda ch: ch if ch == "\n" else " ")
    while i < n:
        c = text[i]
        raw = re.match(r'b?r(#*)"', text[i:i + 260]) if c in "br" else None
        if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            close = '"' + raw.group(1)
            j = text.find(close, i + raw.end())
            j = n if j < 0 else j + len(close)
            out.append("".join(fill(ch) for ch in text[i:j]))
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append("".join(fill(ch) for ch in text[i:j]))
            i = j
        elif c == "'" and re.match(r"'(\\.|[^\\'])'", text[i:i + 4]):
            m = re.match(r"'(\\.|[^\\'])'", text[i:i + 4])
            out.append(" " * len(m.group(0)))
            i += len(m.group(0))
        else:
            out.append(c)
            i += 1
    return "".join(out)


def measure(path):
    return measure_text(open(path, encoding="utf-8").read())


def sites(text):
    """Each unsafe block or item: (kind, enclosing function, first line, text)."""
    code = strip(text)
    out = []
    pattern = (r"\bunsafe\s*\{|\bunsafe\s+(?:extern\s+)?fn\s+[A-Za-z_]"
               r"|\bunsafe\s+(?:impl|trait)\b|\bunsafe\s+extern\s*\{|\bglobal_asm!\s*\(")
    for m in re.finditer(pattern, code):
        kind = "block" if m.group(0).rstrip().endswith("{") and "extern" not in m.group(0) else "item"
        if m.group(0).startswith("global_asm"):
            # Assembly outside a function: up to its closing parenthesis; its
            # first label names it.
            end = m.end() - 1
            depth = 0
            while end < len(code):
                depth += {"(": 1, ")": -1}.get(code[end], 0)
                if depth == 0:
                    break
                end += 1
            label = re.search(r'"\.?([A-Za-z_][A-Za-z0-9_]*):"', text[m.start():end])
            out.append(("item", "asm " + (label.group(1) if label else "-"),
                        code.count("\n", 0, m.start()) + 1, " ".join(text[m.start():end + 1].split())))
            continue
        brace = code.find("{", m.start())
        semi = code.find(";", m.start())
        end = semi + 1 if kind == "item" and 0 <= semi < brace else None
        if end is None:
            depth, j = 0, brace
            while j < len(code):
                depth += {"{": 1, "}": -1}.get(code[j], 0)
                if depth == 0:
                    break
                j += 1
            end = j + 1
        fns = list(re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", code[:m.start() + 30]))
        owner = fns[-1].group(1) if fns else "-"
        line = code.count("\n", 0, m.start()) + 1
        body = " ".join(text[m.start():end].split())
        out.append((kind, owner, line, body))
    return out


def unexplained(text):
    """Sites without an explanation of their own:
    a `// SAFETY` comment on the site's line, in the comment lines directly
    above it (attributes may stand between), or on the first line inside it;
    for an `unsafe fn` or `unsafe trait`, a `/// # Safety` section above it
    also counts, as the policy allows a documented contract. Returns
    (kind, owner, line) of each."""
    lines = text.split("\n")
    missing = []
    for kind, owner, line, body in sites(text):
        k = line - 1
        ok = "SAFETY" in lines[k].split("//", 1)[-1] and "//" in lines[k]
        if not ok and k + 1 < len(lines):
            ok = bool(re.match(r"\s*//\s*SAFETY\b", lines[k + 1]))
        j = k - 1
        while not ok and j >= 0:
            above = lines[j].strip()
            if above.startswith("//"):
                ok = bool(re.match(r"//\s*SAFETY\b|///\s*#\s*Safety\b", above))
            elif above.startswith("#["):
                pass
            # The start of the statement the site continues (`let x =`).
            elif not above or above.endswith((";", "{", "}")):
                break
            j -= 1
        if not ok:
            missing.append((kind, owner, line))
    return missing


# What the counts do not see. A view only, never checked against
# the accepted figures: it names privileged surface that a text measure of
# `unsafe` misses, so that a reviewer can find it.
SURFACE = [
    # Strings are blanked before matching, so `extern "C"` reads `extern   `.
    ("foreign-block", r"^\s*extern\s*\{"),
    ("exported-entry", r"#\[no_mangle\]|#\[(?:unsafe\()?export_name"),
    ("extern-fn-definition", r"^\s*(?:pub\s+)?extern\s+fn\s+[A-Za-z_]"),
    ("link-attribute", r"#\[link_section|#\[used\]|#\[link\("),
    ("runtime-hook", r"#\[global_allocator\]|#\[panic_handler\]|#\[alloc_error_handler\]"),
    ("asm-symbol", r"\bsym\s+[A-Za-z_]"),
    ("fn-pointer-type", r"\bunsafe\s+extern\s+fn\s*\("),
    ("macro-definition", r"\bmacro_rules!"),
]


def surface(text):
    """{class: count} of SURFACE in the code (comments and strings blanked)."""
    code = strip(text)
    return {name: len(re.findall(pattern, code, re.M)) for name, pattern in SURFACE}


SELF_TESTS = [
    # (text, measure, expected): raw strings, multi-line assembly, items.
    ('const S: &str = r#"a " b"#;\nfn f() { unsafe { g() } }\n', "blocks", 1),
    ('const S: &str = r#"a " b"#;\nfn f() { unsafe { g() } }\n', "unsafe-lines", 1),
    ('global_asm!(\n    "nop\n     nop\n     nop",\n);\n', "unsafe-lines", 5),
    ('fn f() {\n    // SAFETY: x\n    unsafe { g() }\n}\n', "unexplained", 0),
    ('fn f() {\n    // SAFETY: x\n    unsafe { g() }\n    unsafe { h() }\n}\n', "unexplained", 1),
    ('/// # Safety\n/// the caller\nunsafe fn f() {}\n', "unexplained", 0),
    ('extern "C" {\n    static S: u8;\n}\n', "foreign-block", 1),
    ('extern "C" {\n    static S: u8;\n}\n', "items", 0),
    ('let s = "unsafe { x }";\n', "blocks", 0),
    ('extern "C" fn entry(v: u64) -> ! { loop {} }\n', "extern-fn-definition", 1),
    ('type F = unsafe extern "efiapi" fn(u64) -> u64;\n', "fn-pointer-type", 1),
    ('fn f() {\n    // SAFETY: x\n    let v =\n        unsafe { g() };\n}\n', "unexplained", 0),
    ("let c = '{'; fn f() { unsafe { g() } }\n", "blocks", 1),
]


def self_test():
    bad = 0
    for text, measure, want in SELF_TESTS:
        if measure == "unexplained":
            got = len(unexplained(text))
        elif measure in dict(SURFACE):
            got = surface(text)[measure]
        else:
            got = measure_text(text)[measure]
        if got != want:
            bad += 1
            print(f"unsafe-metrics self-test: {measure} {got}, wanted {want}, for {text!r}")
    # An accepted line without every column fails the check.
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("probe-all 51 35\n")
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        if check(f.name) != 1:
            bad += 1
            print("unsafe-metrics self-test: an accepted line without items passed")
    os.unlink(f.name)
    print(f"unsafe-metrics self-test: {len(SELF_TESTS) + 1 - bad} of {len(SELF_TESTS) + 1} cases right")
    return 1 if bad else 0


def measure_lines(text):
    """For each line: inside unsafe code and a code line."""
    return measure_text(text, lines_only=True)


def measure_text(text, lines_only=False):
    code = strip(text)
    lines = code.split("\n")
    # A line inside a string that spans lines is code too.
    is_code = [bool(line.strip()) for line in strip(text, mark=True).split("\n")]
    inside = [False] * len(lines)
    blocks = len(re.findall(r"\bunsafe\s*\{", code))
    # Definitions only: a named unsafe function, an unsafe impl or trait, an
    # unsafe extern block. A function pointer type (`unsafe extern "C" fn(`)
    # is not an item and is not counted.
    items = len(re.findall(r"\bunsafe\s+(?:extern\s+)?fn\s+[A-Za-z_]|\bunsafe\s+(?:impl|trait)\b|\bunsafe\s+extern\s*\{", code))
    # global_asm! is unsafe code without the word: all of it counts.
    for m in re.finditer(r"\bglobal_asm!\s*\(", code):
        items += 1
        depth, j = 0, m.end() - 1
        while j < len(code):
            depth += {"(": 1, ")": -1}.get(code[j], 0)
            if depth == 0:
                break
            j += 1
        for k in range(code.count("\n", 0, m.start()), code.count("\n", 0, j) + 1):
            inside[k] = True
    for m in re.finditer(r"\bunsafe\s*(\{|fn\b[^{;]*\{|impl\b[^{;]*\{)", code):
        start = m.end() - 1
        depth, j = 0, start
        while j < len(code):
            if code[j] == "{":
                depth += 1
            elif code[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        first, last = code.count("\n", 0, m.start()), code.count("\n", 0, j)
        for k in range(first, last + 1):
            inside[k] = True
    if lines_only:
        return [inside[k] and is_code[k] for k in range(len(lines))]
    safety = len(re.findall(r"//\s*SAFETY\b", text))
    return {
        "lines": sum(is_code),
        "unsafe-lines": sum(1 for k in range(len(lines)) if inside[k] and is_code[k]),
        "blocks": blocks,
        "items": items,
        "safety": safety,
        "files-with-unsafe": 1 if blocks or items else 0,
    }


EXPERIMENT = re.compile(r'#\[cfg\(\s*feature\s*=\s*"emulation-experiments"\s*\)\]')
DEFAULT_ONLY = re.compile(r'#\[cfg\(\s*not\(\s*feature\s*=\s*"emulation-experiments"\s*\)\s*\)\]')


def cfg_spans(text):
    """(start, end, build) of the code each build attribute governs: the next
    item, statement, expression or arm after the attribute (and any further
    attributes), up to a ';' or ',' at its own depth, or the end of its
    braced body. Attributes are found in the text; the matching is done on
    the stripped code, so braces in strings and comments do not count."""
    code = strip(text)
    spans = []
    for pattern, build in ((EXPERIMENT, "experiment-only"), (DEFAULT_ONLY, "default-only")):
        for m in pattern.finditer(text):
            j = m.end()
            while True:
                while j < len(code) and code[j].isspace():
                    j += 1
                if code.startswith("#[", j):
                    depth = 0
                    while j < len(code):
                        depth += {"[": 1, "]": -1}.get(code[j], 0)
                        j += 1
                        if depth == 0:
                            break
                    continue
                break
            depth, k = 0, j
            while k < len(code):
                c = code[k]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                    if depth < 0:
                        break
                    if depth == 0 and c == "}":
                        rest = code[k + 1:].lstrip()
                        k += 1
                        if rest.startswith((";", ",")):
                            k = code.index(rest[0], k) + 1
                        elif rest.startswith(("else", ".")):
                            continue
                        break
                elif c in ";," and depth == 0:
                    k += 1
                    break
                k += 1
            spans.append((m.start(), k, build))
    return spans


def build_of(spans, position):
    for start, end, build in spans:
        if start <= position < end:
            return build
    return "shared"


def builds(text):
    """Unsafe lines, blocks and items by build, as measure_text counts them."""
    code = strip(text)
    spans = cfg_spans(text)
    out = {b: {"unsafe-lines": 0, "blocks": 0, "items": 0}
           for b in ("default-only", "shared", "experiment-only")}
    for kind, owner, line, body in sites(text):
        start = sum(len(l) + 1 for l in code.split("\n")[:line - 1])
        out[build_of(spans, start)]["blocks" if kind == "block" else "items"] += 1
    lines = code.split("\n")
    marks = measure_lines(text)
    offset = 0
    for k, line in enumerate(lines):
        if marks[k]:
            first = offset + (len(line) - len(line.lstrip()))
            out[build_of(spans, first)]["unsafe-lines"] += 1
        offset += len(line) + 1
    return out


# Supplementary classification (a view): each site's class,
# by what its text contains, the first rule that matches. It adds a view; the
# absolute measures above and the declared boundaries are unchanged.
CLASSES = [
    ("allocator", r"\bGlobalAlloc\b|\bfn (alloc|dealloc)\b"),
    ("abi-and-entry", r"\)\(|&\*table|&\*table\.boot|\bisr_table\b|\bsym\b"),
    ("hardware-access", r'in\("dx"\)|\b(rdmsr|wrmsr|cpuid|rdtsc|rdseed)\b|__cpuid|_rdtsc|write_volatile\(high_reg|read_volatile\(low_reg|"in al|"out dx'),
    ("assembly", r"\bglobal_asm!|\basm!"),
    ("raw-memory", r"copy_nonoverlapping|write_unaligned|write_bytes|from_raw_parts|read_volatile|write_volatile|ptr::read|&\*"),
    ("other", r""),
]


def classify(body):
    for name, pattern in CLASSES:
        if re.search(pattern, body):
            return name
    return "other"


def totals(paths):
    keys = ["lines", "unsafe-lines", "blocks", "items", "safety", "files-with-unsafe"]
    total = dict.fromkeys(keys, 0)
    for f in files(paths):
        for k, v in measure(f).items():
            total[k] += v
    return total


def check(path):
    """Measured against accepted: 0 if every component is within its figures."""
    accepted = {}
    bad = []
    for line in open(path):
        words = line.split()
        if words and not words[0].startswith("#"):
            # Every column, or the line checks nothing.
            if len(words) < 4 or not all(w.isdigit() for w in words[1:4]):
                bad.append(f"{words[0]}: an accepted line needs unsafe-lines, blocks and items")
                continue
            accepted[words[0]] = dict(zip(("unsafe-lines", "blocks", "items"), map(int, words[1:4])))
    for name, paths in DEFAULT.items():
        if name not in accepted:
            bad.append(f"{name}: no accepted figures in {path}")
            continue
        got = totals(paths)
        for k, limit in accepted[name].items():
            if got[k] > limit:
                bad.append(f"{name}: {k} {got[k]} exceeds the accepted {limit}")
    for b in bad:
        print("unsafe-check:", b)
    print(f"unsafe-check: {len(DEFAULT)} components, {'all within' if not bad else str(len(bad)) + ' over'} the accepted figures")
    return 1 if bad else 0


PRIVILEGED = ("probe-firmware-interface", "boot-stage-firmware-interface", "monitor-privileged-interface")


def main():
    if sys.argv[1:2] == ["--check"]:
        sys.exit(check(sys.argv[2]))
    if sys.argv[1:2] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:2] == ["--explained"]:
        bad = 0
        for name in PRIVILEGED:
            for f in files(DEFAULT[name]):
                for kind, owner, line in unexplained(open(f, encoding="utf-8").read()):
                    bad += 1
                    print(f"unsafe-explained: {os.path.relpath(f, ROOT)}:{line} {kind} in {owner} has no SAFETY explanation of its own")
        print(f"unsafe-explained: {'every site explained' if not bad else str(bad) + ' without'}")
        sys.exit(1 if bad else 0)
    if sys.argv[1:2] == ["--surface"]:
        print("component " + " ".join(n for n, _ in SURFACE))
        for name in PRIVILEGED:
            total = dict.fromkeys((n for n, _ in SURFACE), 0)
            for f in files(DEFAULT[name]):
                for k, v in surface(open(f, encoding="utf-8").read()).items():
                    total[k] += v
            print(name, " ".join(str(total[n]) for n, _ in SURFACE))
        return
    if sys.argv[1:2] == ["--builds"]:
        print("component build unsafe-lines blocks items")
        for name, paths in DEFAULT.items():
            if name in ("probe-all", "native-model"):
                continue
            total = {}
            for f in files(paths):
                for b, v in builds(open(f, encoding="utf-8").read()).items():
                    for k, n in v.items():
                        total.setdefault(b, {}).setdefault(k, 0)
                        total[b][k] += n
            for b in ("default-only", "shared", "experiment-only"):
                t = total.get(b, {"unsafe-lines": 0, "blocks": 0, "items": 0})
                print(name, b, t["unsafe-lines"], t["blocks"], t["items"])
        return
    if sys.argv[1:2] == ["--classes"]:
        print("component class sites")
        for name, paths in DEFAULT.items():
            if name in ("probe-all", "native-model"):
                continue
            counts = {c: 0 for c, _ in CLASSES}
            for f in files(paths):
                for kind, owner, line, body in sites(open(f, encoding="utf-8").read()):
                    counts[classify(body)] += 1
            print(name, " ".join(f"{c}={n}" for c, n in counts.items()))
        return
    comps = DEFAULT
    if sys.argv[1:]:
        comps = {}
        for arg in sys.argv[1:]:
            name, _, paths = arg.partition("=")
            comps[name] = paths.split(",")
    keys = ["lines", "unsafe-lines", "blocks", "items", "safety", "files-with-unsafe"]
    print("component " + " ".join(keys) + " share")
    for name, paths in comps.items():
        total = dict.fromkeys(keys, 0)
        for f in files(paths):
            for k, v in measure(f).items():
                total[k] += v
        share = 100.0 * total["unsafe-lines"] / total["lines"] if total["lines"] else 0.0
        print(name, " ".join(str(total[k]) for k in keys), f"{share:.2f}%")


if __name__ == "__main__":
    main()
