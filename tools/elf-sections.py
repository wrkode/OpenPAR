#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prints the name, size and SHA-256 (first 16 hex digits) of every section of
a 64-bit little-endian ELF file, to locate a difference between two builds.

  tools/elf-sections.py FILE
"""
import hashlib
import struct
import sys


def main():
    d = open(sys.argv[1], "rb").read()
    shoff, = struct.unpack_from("<Q", d, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
    names = secs[shstrndx][4]
    for s in secs:
        name = d[names + s[0]:d.index(b"\0", names + s[0])].decode() or "-"
        body = d[s[4]:s[4] + s[5]] if s[1] != 8 else b""
        print(f"section {name} {s[5]} {hashlib.sha256(body).hexdigest()[:16]}")


if __name__ == "__main__":
    main()
