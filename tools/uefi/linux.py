#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boots Linux on the same virtual machine as the UEFI probe and runs the
established discovery script, tools/discover.sh.

  tools/uefi/linux.py KERNEL INITRD OUTDIR CONFIG

KERNEL and INITRD are taken unchanged from a distribution's installation
image (for example casper/vmlinuz and casper/initrd of Ubuntu 24.04), which the
user provides; nothing is downloaded. From INITRD only its own userland is
used, without kernel modules and firmware: busybox and its libraries. Its
/init is replaced by a short script that mounts /proc, /sys and /dev, runs
tools/discover.sh, and writes the capture to the serial port as a base64
tar between two marker lines. Then it waits; the harness ends the machine.

The virtual hardware is that of CONFIG in tools/uefi/run.py, with the same
two virtio disks, so that the PCI devices are the same. Only the boot path
differs: OVMF starts the kernel through QEMU's firmware configuration
interface instead of from the boot disk. No disk is written by Linux.

OUTDIR/CONFIG-linux/ gets serial.log, the capture directory as Linux wrote
it, and run.txt.
"""
import base64
import hashlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fatimage  # noqa: E402
import run  # noqa: E402

INIT = """#!/bin/sh
export PATH=/openpar/bin:/usr/bin:/usr/sbin:/bin:/sbin
mkdir -p /proc /sys /dev /tmp
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
cd /tmp
OPENPAR_REVISION=@REVISION@ sh /openpar/discover.sh /tmp/capture >/tmp/discover.log 2>&1
status=$?
echo "OPENPAR-CAPTURE-BEGIN status=$status"
openpar-export /tmp/capture
echo "OPENPAR-CAPTURE-END"
while :; do sleep 3600; done
"""


def newc(entries):
    """A cpio archive in the newc format, from (name, mode, data) tuples."""
    out = io.BytesIO()
    for i, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")]):
        encoded = name.encode() + b"\0"
        header = "070701" + "".join(f"{v:08x}" for v in [
            i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0])
        out.write(header.encode() + encoded)
        out.write(b"\0" * ((4 - (110 + len(encoded)) % 4) % 4))
        out.write(data)
        out.write(b"\0" * ((4 - len(data) % 4) % 4))
    return out.getvalue()


def userland(initrd):
    """The last, compressed archive of the initrd, unpacked to a directory."""
    data = open(initrd, "rb").read()
    at = 0
    while data[at:at + 6] == b"070701":
        while True:
            namesize = int(data[at + 94:at + 102], 16)
            size = int(data[at + 54:at + 62], 16)
            name = data[at + 110:at + 110 + namesize - 1]
            at = (at + 110 + namesize + 3) & ~3
            at = (at + size + 3) & ~3
            if name == b"TRAILER!!!":
                break
        while at < len(data) and data[at] == 0:
            at += 1
    work = tempfile.mkdtemp(prefix="openpar-initrd-")
    raw = subprocess.run(["zstd", "-dc"], input=data[at:], capture_output=True, check=True).stdout
    subprocess.run(["cpio", "-idm", "--quiet"], input=raw, cwd=work, check=True,
                   stderr=subprocess.DEVNULL)
    return work


def guest_helper(work):
    """tools/uefi/guest.rs, built for the guest: static, x86-64 Linux."""
    out = os.path.join(work, "openpar-guest")
    subprocess.run(["rustc", "--edition", "2021", "-O", "--target", "x86_64-unknown-linux-musl",
                    "-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld", "-C", "panic=abort",
                    "-C", "strip=symbols", os.path.join(HERE, "guest.rs"), "-o", out], check=True)
    return open(out, "rb").read()


def decode(text, into):
    """Reads what openpar-export wrote. Paths stay below `into`."""
    lines = text.split(b"\n")
    i = 0
    while i < len(lines):
        row = lines[i].rstrip(b"\r").decode("ascii")
        i += 1
        if not row:
            continue
        kind, rest = row[0], row[2:]
        parts = rest.split(" ")
        path = parts[0]
        if path.startswith("/") or ".." in path.split("/"):
            raise SystemExit(f"FAIL: unexpected path {path}")
        full = os.path.join(into, path)
        if kind == "D":
            os.makedirs(full, exist_ok=True)
        elif kind == "L":
            pass  # links are not needed by extract, and not followed
        elif kind == "F":
            size = int(parts[-1])
            path = rest[: rest.rindex(" ")]
            full = os.path.join(into, path)
            chunk = []
            while i < len(lines) and lines[i].rstrip(b"\r"):
                chunk.append(lines[i].rstrip(b"\r"))
                i += 1
            data = base64.b64decode(b"".join(chunk))
            if len(data) != size:
                raise SystemExit(f"FAIL: {path} has {len(data)} bytes, not {size}")
            os.makedirs(os.path.dirname(full), exist_ok=True)
            open(full, "wb").write(data)
        else:
            raise SystemExit(f"FAIL: unexpected row {row[:40]}")


def initramfs(initrd, revision, helper):
    root = userland(initrd)
    try:
        entries = []
        skip = ("usr/lib/modules", "lib/modules", "usr/lib/firmware", "lib/firmware", "init")
        for path, dirs, files in os.walk(root):
            dirs.sort()
            rel_dir = os.path.relpath(path, root)
            for name in sorted(dirs + files):
                full = os.path.join(path, name)
                rel = os.path.normpath(os.path.join(rel_dir, name))
                if rel.startswith(skip):
                    continue
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    entries.append((rel, 0o120777, os.readlink(full).encode()))
                elif stat.S_ISDIR(st.st_mode):
                    entries.append((rel, 0o040755, b""))
                elif stat.S_ISREG(st.st_mode):
                    entries.append((rel, 0o100000 | (st.st_mode & 0o777), open(full, "rb").read()))
        script = open(os.path.join(HERE, "..", "discover.sh"), "rb").read()
        entries += [("openpar", 0o040755, b""),
                    ("openpar/bin", 0o040755, b""),
                    ("openpar/bin/openpar-guest", 0o100755, helper),
                    ("openpar/bin/cksum", 0o120777, b"openpar-guest"),
                    ("openpar/bin/od", 0o120777, b"openpar-guest"),
                    ("openpar/bin/openpar-export", 0o120777, b"openpar-guest"),
                    ("openpar/discover.sh", 0o100755, script),
                    ("init", 0o100755, INIT.replace("@REVISION@", revision).encode())]
        return newc(entries)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    kernel, initrd, outdir, config = sys.argv[1:]
    revision = os.environ.get("OPENPAR_REVISION", "unknown")
    share = os.path.join(os.path.dirname(shutil.which("qemu-system-x86_64")), "..", "share", "qemu")
    code = os.environ.get("OVMF_CODE", os.path.join(share, "edk2-x86_64-code.fd"))
    store = os.environ.get("OVMF_VARS", os.path.join(share, "edk2-i386-vars.fd"))
    out = os.path.join(outdir, f"{config}-linux")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    work = tempfile.mkdtemp(prefix="openpar-linux-")
    try:
        ramfs = os.path.join(work, "initramfs.cpio")
        open(ramfs, "wb").write(initramfs(initrd, revision, guest_helper(work)))
        esp = os.path.join(work, "esp")
        os.makedirs(os.path.join(esp, "EFI", "BOOT"))
        vars_copy = os.path.join(work, "vars.fd")
        shutil.copy(store, vars_copy)
        os.chmod(vars_copy, 0o600)
        evidence = os.path.join(work, "evidence.img")
        fatimage.create(evidence)
        before = open(evidence, "rb").read()
        serial = os.path.join(out, "serial.log")
        args = run.qemu_args(config, serial, esp, evidence, code, vars_copy)
        # The kernel takes the first boot place; the disks stay, without one,
        # so that the PCI devices are those of the probe's run.
        args = [a.replace(",bootindex=0", "").replace(",bootindex=1", "") for a in args]
        args += ["-kernel", kernel, "-initrd", ramfs,
                 "-append", "console=ttyS0 quiet loglevel=0 intel_iommu=on"]
        began = time.time()
        machine = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        reason = None
        while True:
            time.sleep(2)
            text = open(serial, "rb").read() if os.path.exists(serial) else b""
            if b"OPENPAR-CAPTURE-END" in text:
                break
            if machine.poll() is not None:
                reason = f"QEMU ended early, status {machine.returncode}"
                break
            if time.time() - began > int(os.environ.get("LINUX_TIMEOUT", "900")):
                reason = "no capture in time"
                break
        if machine.poll() is None:
            machine.terminate()
            try:
                machine.wait(10)
            except subprocess.TimeoutExpired:
                machine.kill()
        took = time.time() - began
        text = open(serial, "rb").read()
        status = None
        if reason is None:
            begin = text.index(b"OPENPAR-CAPTURE-BEGIN")
            line_end = text.index(b"\n", begin)
            status = text[begin:line_end].decode().split("status=")[1].strip()
            body = text[line_end + 1:text.index(b"OPENPAR-CAPTURE-END")]
            decode(body, out)
            if open(evidence, "rb").read() != before:
                reason = "Linux wrote to the evidence disk"
        digest = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
        with open(os.path.join(out, "run.txt"), "w") as f:
            f.write(f"config {config}: {run.CONFIGS[config]['note']}\n")
            f.write(f"result {'VALID' if reason is None else 'INVALID: ' + reason}\n")
            f.write(f"discover-exit {status}\n")
            f.write(f"seconds {took:.1f}\n")
            f.write(f"kernel sha256:{digest(kernel)}\n")
            f.write(f"initrd sha256:{digest(initrd)} (userland only, modules and firmware left out)\n")
            f.write(f"ovmf-code sha256:{digest(code)}\n")
            err = machine.stderr.read().decode("utf-8", "replace") if machine.stderr else ""
            if err.strip():
                f.write("qemu-stderr " + " | ".join(err.strip().splitlines()[:5]) + "\n")
            f.write("command " + " ".join(a.replace(work, "WORK") for a in args) + "\n")
        print(f"{config}-linux: {'VALID' if reason is None else 'INVALID (' + reason + ')'} in {took:.0f} s, discover exit {status}")
        sys.exit(0 if reason is None else 1)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
