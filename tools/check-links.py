#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks that every relative link in the tracked Markdown files leads to a
tracked file or directory. Links to the web and to anchors in the same page are
not checked. Exit 1 lists each broken link.

  tools/check-links.py
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tracked = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], check=True,
                         capture_output=True).stdout.decode().split("\0")
files = set(filter(None, tracked))
folders = {os.path.dirname(f) for f in files}
while True:
    more = {os.path.dirname(f) for f in folders} - folders
    if not more:
        break
    folders |= more
broken = []
for page in sorted(f for f in files if f.endswith(".md")):
    with open(os.path.join(ROOT, page)) as f:
        text = re.sub(r"```.*?```", "", f.read(), flags=re.S)
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if re.match(r"^[a-z]+:", target) or target.startswith("#"):
            continue
        path = os.path.normpath(os.path.join(os.path.dirname(page), target.split("#")[0]))
        if path not in files and path not in folders:
            broken.append(f"{page}: {target}")
if broken:
    print("FAIL: broken links:", *broken, sep="\n  ", file=sys.stderr)
    sys.exit(1)
print(f"links: every relative link of {sum(f.endswith('.md') for f in files)} pages leads somewhere")
