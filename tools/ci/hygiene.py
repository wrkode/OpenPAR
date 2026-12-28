#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks that the tracked files hold nothing that does not belong in a public
source repository.

  tools/ci/hygiene.py              checks every file that Git tracks
  tools/ci/hygiene.py --self-test  checks the rules on made-up files

It fails on:

  - build output, caches, editor backups and operating-system metadata;
  - directories meant for captures and evidence of real machines;
  - key material, credentials and environment files, by name or by content;
  - absolute paths into somebody's home directory;
  - hardware (MAC) addresses outside the range reserved for documentation;
  - binary files, unless ALLOWED_BINARY names them;
  - files larger than LARGEST bytes;
  - symbolic links, and executable files without an interpreter line;
  - source files and scripts without a license identifier.

The patterns are generic. A pass does not show that a file is safe to publish:
whoever adds one still has to look at it. Findings name the file, the line and
the rule, and never print what was found.
"""
import os
import re
import stat
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LARGEST = 512 * 1024
ALLOWED_BINARY = {
    "crates/native-model/tests/artifacts/bootstrap/handover.bin",
    "crates/native-model/tests/artifacts/bootstrap/monitor.inert",
}
LICENSE = "SPDX-License-Identifier" + ": Apache-2.0"
LICENSED = (".rs", ".py", ".sh", ".ld", ".toml", ".yml")
# Forms and lists that a tool defines or generates.
UNLICENSED = re.compile(r"^\.github/ISSUE_TEMPLATE/")

NAMES = [
    ("build output or cache", re.compile(r"(^|/)(target|__pycache__|node_modules)/|\.(pyc|o|a|so|dylib|efi|elf|exe)$")),
    ("editor or system file", re.compile(r"(^|/)(\.DS_Store|Thumbs\.db|\.idea|\.vscode)(/|$)|~$|\.(swp|orig|rej|bak)$")),
    ("capture or evidence of a machine", re.compile(r"^(lab|evidence|captures)/|\.(pcap|core|dump)$")),
    ("key or credential file", re.compile(r"(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|known_hosts|\.netrc|\.npmrc)$|\.(pem|key|p12|pfx|kdbx)$")),
    ("archive", re.compile(r"\.(zip|tar|gz|tgz|xz|bz2|7z|iso|img|qcow2)$")),
]
# Written in pieces, so that this file does not match its own rules.
CONTENT = [
    ("private key", re.compile("-----BEGIN [A-Z ]*PRIVATE" + " KEY-----")),
    ("access token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|A(KI|SI)A[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{24,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("credentials in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@\"'<>]+:[^\s/@\"'<>]+@")),
    ("authorization header", re.compile(r"(?i)\bauthorization:\s*(basic|bearer)\s+[A-Za-z0-9+/=._-]{8,}")),
    ("assigned secret", re.compile(r"(?i)\b(password|passwd|secret|api_?key|access_?token)\b\s*[:=]\s*[\"'][^\"'\s$]{8,}[\"']")),
    ("home directory", re.compile("/" + r"(Users|home)/(?!runner\b|user\b|USER\b|\$|<|\{)[A-Za-z0-9._-]+")),
]
MAC = re.compile(r"(?<![0-9A-Fa-f:.])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:])")


def rules(path, data, mode):
    """Every (line, rule) that FILE with DATA and MODE breaks."""
    out = [(0, rule) for rule, pattern in NAMES if pattern.search(path)]
    if stat.S_ISLNK(mode):
        return out + [(0, "symbolic link")]
    if len(data) > LARGEST:
        out.append((0, "file too large"))
    if b"\0" in data:
        return out + ([] if path in ALLOWED_BINARY else [(0, "binary file")])
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return out + [(0, "not UTF-8 text")]
    if mode & 0o111 and not text.startswith("#!"):
        out.append((0, "executable without an interpreter line"))
    if path.endswith(LICENSED) and not UNLICENSED.search(path) and LICENSE not in "\n".join(text.split("\n")[:3]):
        out.append((1, "no license identifier"))
    for number, line in enumerate(text.split("\n"), 1):
        out += [(number, rule) for rule, pattern in CONTENT if pattern.search(line)]
        for found in MAC.findall(line):
            # 00:00:5e:00:53:xx is reserved for documentation (RFC 7042).
            if not found.lower().startswith(("00:00:5e:00:53:", "00:00:00:00:00:", "ff:ff:ff:ff:ff:")):
                out.append((number, "hardware address"))
    return out


def self_test():
    head = "# " + LICENSE + "\n"
    cases = [
        ("a.py", head + "x = 1\n", 0o644, None),
        ("a.py", "x = 1\n", 0o644, "no license identifier"),
        ("run.txt", "text\n", 0o755, "executable without an interpreter line"),
        ("target/debug/x", "text\n", 0o644, "build output or cache"),
        ("docs/.DS_Store", "x", 0o644, "editor or system file"),
        ("lab/host/facts", "x\n", 0o644, "capture or evidence of a machine"),
        ("deploy.pem", "x\n", 0o644, "key or credential file"),
        ("a.txt", "-----BEGIN PRIVATE" + " KEY-----\n", 0o644, "private key"),
        ("a.txt", "gh" + "p_" + "a" * 36 + "\n", 0o644, "access token"),
        ("a.txt", "https://me:" + "word@example.org/\n", 0o644, "credentials in a URL"),
        ("a.txt", "see /" + "Users/somebody/file\n", 0o644, "home directory"),
        ("a.txt", "on a runner: /" + "home/runner/work\n", 0o644, None),
        ("a.txt", "address 52:54:00" + ":12:34:56\n", 0o644, "hardware address"),
        ("a.txt", "address 00:00:5e:00:53:01\n", 0o644, None),
        ("a.txt", "0000:00:1c.0 and 12:34:56\n", 0o644, None),
        ("a.dat", "a\0b", 0o644, "binary file"),
        ("a.txt", "x" * (LARGEST + 1), 0o644, "file too large"),
        ("a", "b", stat.S_IFLNK | 0o755, "symbolic link"),
    ]
    wrong = 0
    for path, text, mode, want in cases:
        got = {rule for _, rule in rules(path, text.encode(), mode)}
        if got != ({want} if want else set()):
            wrong += 1
            print(f"FAIL {path}: wanted {want}, got {sorted(got)}")
    print(f"hygiene self-test: {len(cases) - wrong} of {len(cases)} cases right")
    return 1 if wrong else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    listed = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], check=True, capture_output=True)
    files = [f for f in listed.stdout.decode().split("\0") if f]
    if not files:
        print("FAIL: Git tracks no file here", file=sys.stderr)
        return 1
    found = 0
    for f in files:
        full = os.path.join(ROOT, f)
        mode = os.lstat(full).st_mode
        data = b"" if stat.S_ISLNK(mode) else open(full, "rb").read()
        for line, rule in rules(f, data, mode):
            found += 1
            print(f"{f}:{line}: {rule}", file=sys.stderr)
    if found:
        print(f"FAIL: {found} findings", file=sys.stderr)
        return 1
    print(f"hygiene: {len(files)} files, nothing found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
