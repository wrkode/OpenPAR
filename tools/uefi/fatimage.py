#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A disposable FAT16 evidence volume for the UEFI probe, and reading it back.

  fatimage.py create IMAGE        16 MiB, holding only the marker OPENPAR.EVI
  fatimage.py list IMAGE          the files in its root directory
  fatimage.py read IMAGE NAME     one file of the root directory, to stdout

The probe writes FACTS.TXT only to a volume that holds the marker, and only if
that file does not exist yet. The image is a plain file: nothing is mounted,
and no disk of the host is touched. Only the root directory is read, and only
8.3 names, which is all the probe writes.
"""
import struct
import sys

SECTOR = 512
SECTORS = 32768            # 16 MiB
PER_CLUSTER = 4
RESERVED = 1
FATS = 2
ROOT_ENTRIES = 512
FAT_SECTORS = 33
MARKER = b"openpar evidence volume\n"


def create(path):
    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"OPENPAR "
    struct.pack_into("<HBHBHHBHHHII", boot, 11, SECTOR, PER_CLUSTER, RESERVED, FATS,
                     ROOT_ENTRIES, SECTORS, 0xF8, FAT_SECTORS, 32, 64, 0, 0)
    struct.pack_into("<BBBI11s8s", boot, 36, 0x80, 0, 0x29, 0x4F50454E,
                     b"OPENPAR EVI", b"FAT16   ")
    boot[510:512] = b"\x55\xaa"
    image = bytearray(SECTORS * SECTOR)
    image[0:SECTOR] = boot
    fat = bytearray(FAT_SECTORS * SECTOR)
    struct.pack_into("<HHH", fat, 0, 0xFFF8, 0xFFFF, 0xFFFF)  # cluster 2: the marker
    for n in range(FATS):
        at = (RESERVED + n * FAT_SECTORS) * SECTOR
        image[at:at + len(fat)] = fat
    root = (RESERVED + FATS * FAT_SECTORS) * SECTOR
    entry = bytearray(32)
    entry[0:11] = b"OPENPAR EVI"
    entry[11] = 0x01  # read only
    struct.pack_into("<HI", entry, 26, 2, len(MARKER))
    image[root:root + 32] = entry
    data = root + ROOT_ENTRIES * 32
    image[data:data + len(MARKER)] = MARKER
    with open(path, "wb") as f:
        f.write(image)


def layout(image):
    sector, per_cluster, reserved, fats, entries = struct.unpack_from("<HBHBH", image, 11)
    fat_sectors = struct.unpack_from("<H", image, 22)[0]
    root = (reserved + fats * fat_sectors) * sector
    data = root + entries * 32
    return sector * per_cluster, reserved * sector, root, entries, data


def files(image):
    cluster, _, root, entries, _ = layout(image)
    found = []
    for i in range(entries):
        e = image[root + 32 * i: root + 32 * (i + 1)]
        if e[0] == 0:
            break
        if e[0] == 0xE5 or e[11] == 0x0F or e[11] & 0x08:
            continue
        name = e[0:8].decode("ascii", "replace").rstrip() + "." + e[8:11].decode("ascii", "replace").rstrip()
        first, size = struct.unpack_from("<HI", e, 26)
        found.append((name.rstrip("."), first, size))
    return found


def read(image, wanted):
    cluster, fat, _, _, data = layout(image)
    for name, first, size in files(image):
        if name == wanted:
            out, at, seen = bytearray(), first, 0
            while 2 <= at < 0xFFF8 and len(out) < size and seen < 1 << 16:
                start = data + (at - 2) * cluster
                out += image[start:start + cluster]
                at = struct.unpack_from("<H", image, fat + 2 * at)[0]
                seen += 1
            if len(out) < size:
                raise SystemExit(f"FAIL: {wanted} is shorter than its directory entry says")
            return bytes(out[:size])
    raise SystemExit(f"FAIL: no {wanted}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "create":
        create(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "list":
        image = open(sys.argv[2], "rb").read()
        for name, _, size in files(image):
            print(f"{name} {size}")
    elif len(sys.argv) == 4 and sys.argv[1] == "read":
        image = open(sys.argv[2], "rb").read()
        sys.stdout.buffer.write(read(image, sys.argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
