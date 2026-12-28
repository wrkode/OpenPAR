#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the UEFI probe's native discovery under QEMU and OVMF.

  tools/uefi/run.py PROBE.efi OUTDIR CONFIG [--repeat N]
  tools/uefi/run.py --list

Software emulation only, TCG, no network, no host disk. Each run gets:

- a read-only boot volume (QEMU's vvfat of a fresh directory holding the probe
  as EFI/BOOT/BOOTX64.EFI);
- a fresh copy of the OVMF variable store, thrown away afterwards;
- a disposable 16 MiB FAT evidence image with the marker OPENPAR.EVI, the only
  place where the probe may write, and only FACTS.TXT.

The run is valid only if the serial log has the probe's verdict line, QEMU did
not reset or end early, it ended within the time limit, the evidence image
holds the marker and FACTS.TXT and nothing else, and the facts say they are
complete or name their problems, never cut. Otherwise it is INVALID, and its
files are kept for a look.

OUTDIR/CONFIG[-N]/ gets serial.log, FACTS.TXT as written, artifact.facts with the
artifact digest that this harness established added, and run.txt: the
configuration, the QEMU command, versions, digests, times and the verdict.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fatimage  # noqa: E402

LIMIT = int(os.environ.get("UEFI_TIMEOUT", "300"))

# What the configurations cover: docs/verification/emulation.md.
CONFIGS = {
    "minimal": dict(smp="1", memory="256M", note="one core, 256 MiB"),
    "two-cores": dict(smp="2", memory="2G", note="two cores, 2 GiB"),
    "smt": dict(smp="4,sockets=1,cores=2,threads=2", memory="4G",
                      note="two cores, two threads each, 4 GiB"),
    "eight-cores": dict(smp="8,sockets=1,cores=8,threads=1", memory="8G",
                              note="eight cores, 8 GiB, memory above 4 GiB"),
    "numa": dict(smp="4,sockets=2,cores=2,threads=1", memory="8G",
                       numa=[("0-1", "4G"), ("2-3", "4G")],
                       note="two sockets, two NUMA nodes, 8 GiB, memory above 4 GiB"),
    "iommu": dict(smp="4,sockets=1,cores=4,threads=1", memory="2G", iommu=True,
                        note="four cores, emulated Intel IOMMU"),
    "no-iommu": dict(smp="4,sockets=1,cores=4,threads=1", memory="2G",
                           note="as iommu, without an IOMMU"),
    "pcie": dict(smp="2", memory="2G", pcie=True,
                       note="PCIe root ports, a PCIe-to-PCI bridge, devices below them"),
    # Dies, and identifiers with gaps.
    "dies": dict(smp="8,sockets=2,dies=2,cores=1,threads=2", memory="4G",
                       cpu="max,vendor=GenuineIntel",
                       note="two sockets of two dies of one core with two threads; "
                            "CPUID leaf 0x1F"),
    "sparse": dict(smp="6,sockets=2,cores=3,threads=1", memory="2G",
                         note="two sockets of three cores: APIC identifiers with gaps"),
    # One virtual machine for both discovery environments.
    "reference": dict(smp="4,sockets=2,cores=1,threads=2", memory="6G", cpu="max,vendor=GenuineIntel",
                         numa=[("0-1", "3G"), ("2-3", "3G")], iommu=True, pcie=True,
                         note="two sockets of one core with two threads, two NUMA "
                              "nodes, 6 GiB, Intel IOMMU, PCIe root ports and a bridge"),
    "reference-dies": dict(smp="8,sockets=2,dies=2,cores=1,threads=2", memory="6G",
                    cpu="max,vendor=GenuineIntel", numa=[("0-3", "3G"), ("4-7", "3G")],
                    iommu=True,
                    note="with dies: two sockets of two dies of one core with two "
                         "threads, two NUMA nodes, 6 GiB, Intel IOMMU"),
}


def qemu_args(config, serial, esp, evidence, code, vars_copy):
    c = CONFIGS[config]
    machine = "q35"
    args = ["qemu-system-x86_64", "-accel", "tcg", "-machine", machine, "-cpu", c.get("cpu", "max"),
            "-smp", c["smp"], "-m", c["memory"], "-display", "none", "-monitor", "none",
            "-serial", f"file:{serial}", "-nic", "none", "-no-reboot",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
            "-drive", f"format=raw,file=fat:{esp},readonly=on,if=none,id=boot",
            "-device", "virtio-blk-pci,drive=boot,bootindex=0",
            "-drive", f"format=raw,file={evidence},if=none,id=evidence",
            # A boot index makes firmware connect the disk by its own policy; the
            # probe never connects a driver itself. Booting it fails harmlessly.
            "-device", "virtio-blk-pci,drive=evidence,bootindex=1"]
    if c.get("iommu"):
        args[4] = "q35,kernel-irqchip=split"
        args += ["-device", "intel-iommu,intremap=on"]
    for n, (cpus, size) in enumerate(c.get("numa", [])):
        args += ["-object", f"memory-backend-ram,id=m{n},size={size}",
                 "-numa", f"node,nodeid={n},cpus={cpus},memdev=m{n}"]
    if c.get("pcie"):
        args += ["-device", "pcie-root-port,id=rp1,bus=pcie.0,chassis=1,slot=1",
                 "-device", "pcie-root-port,id=rp2,bus=pcie.0,chassis=2,slot=2",
                 "-device", "pci-testdev,bus=rp1",
                 "-device", "pcie-pci-bridge,id=br1,bus=rp2",
                 "-device", "pci-testdev,bus=br1,addr=1.0",
                 "-device", "pci-testdev,bus=br1,addr=2.0"]
    return args


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def one(probe, outdir, config, name):
    share = os.path.join(os.path.dirname(shutil.which("qemu-system-x86_64")), "..", "share", "qemu")
    code = os.environ.get("OVMF_CODE", os.path.join(share, "edk2-x86_64-code.fd"))
    store = os.environ.get("OVMF_VARS", os.path.join(share, "edk2-i386-vars.fd"))
    out = os.path.join(outdir, name)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    work = tempfile.mkdtemp(prefix="openpar-uefi-")
    try:
        esp = os.path.join(work, "esp")
        os.makedirs(os.path.join(esp, "EFI", "BOOT"))
        shutil.copy(probe, os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"))
        vars_copy = os.path.join(work, "vars.fd")
        shutil.copy(store, vars_copy)
        os.chmod(vars_copy, 0o600)
        evidence = os.path.join(work, "evidence.img")
        fatimage.create(evidence)
        serial = os.path.join(out, "serial.log")
        args = qemu_args(config, serial, esp, evidence, code, vars_copy)
        began = time.time()
        machine = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        verdict, reason = None, None
        while True:
            time.sleep(1)
            text = open(serial, "rb").read().decode("ascii", "replace") if os.path.exists(serial) else ""
            if "OPENPAR PROBE RESULT" in text:
                # The probe returned to firmware. Give the write a moment, then
                # end the machine from outside: the probe never resets it.
                time.sleep(2)
                verdict = "returned"
                break
            if machine.poll() is not None:
                reason = f"QEMU ended early, status {machine.returncode}: reset or failure"
                break
            if time.time() - began > LIMIT:
                reason = f"no verdict after {LIMIT} s"
                break
        if machine.poll() is None:
            machine.terminate()
            try:
                machine.wait(10)
            except subprocess.TimeoutExpired:
                machine.kill()
        took = time.time() - began
        stderr = machine.stderr.read().decode("utf-8", "replace") if machine.stderr else ""
        text = open(serial, "rb").read().decode("ascii", "replace") if os.path.exists(serial) else ""
        image = open(evidence, "rb").read()
        listed = sorted(n for n, _, _ in fatimage.files(image))
        facts = None
        if reason is None:
            if listed != ["FACTS.TXT", "OPENPAR.EVI"]:
                reason = f"the evidence volume holds {listed}, not exactly the marker and FACTS.TXT"
            else:
                facts = fatimage.read(image, "FACTS.TXT")
                stated = [l for l in facts.split(b"\n") if l.startswith(b"length bytes=")]
                if b"discovery setting=completeness value=truncated" in facts:
                    reason = "the facts were cut short"
                elif stated != [b"length bytes=%d" % len(facts)]:
                    reason = "the facts are not as long as they say"
                elif fatimage.read(image, "OPENPAR.EVI") != fatimage.MARKER:
                    reason = "the marker was changed"
        artifact = digest(probe)
        if facts is not None:
            open(os.path.join(out, "FACTS.TXT"), "wb").write(facts)
            extra = (f"discovery setting=artifact value=sha256-{artifact}\n"
                     "x-artifact established by tools/uefi/run.py from the file it booted\n")
            # Not facts.txt: on a file system that ignores case, that is FACTS.TXT.
            open(os.path.join(out, "artifact.facts"), "wb").write(facts + extra.encode())
        result = "VALID" if reason is None else "INVALID"
        summary = [l for l in text.splitlines() if l.startswith(("discovery ", "budget ", "export ", "OPENPAR PROBE RESULT", "pci-io-handles"))]
        with open(os.path.join(out, "run.txt"), "w") as f:
            f.write(f"config {config}: {CONFIGS[config]['note']}\n")
            f.write(f"result {result}{'' if reason is None else ': ' + reason}\n")
            f.write(f"seconds {took:.1f}\n")
            f.write(f"artifact sha256:{artifact} (established by this harness)\n")
            f.write(f"ovmf-code sha256:{digest(code)}\n")
            f.write("qemu " + subprocess.run(["qemu-system-x86_64", "--version"], capture_output=True, text=True).stdout.splitlines()[0] + "\n")
            f.write("command " + " ".join(a.replace(work, "WORK") for a in args) + "\n")
            f.write(f"evidence-volume {listed}\n")
            for line in summary:
                f.write(f"serial {line}\n")
            if stderr.strip():
                f.write("qemu-stderr " + " | ".join(stderr.strip().splitlines()[:5]) + "\n")
        print(f"{name}: {result}{'' if reason is None else ' (' + reason + ')'} in {took:.0f} s")
        return reason is None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    if sys.argv[1:] == ["--list"]:
        for k, c in CONFIGS.items():
            print(f"{k}: {c['note']}")
        return
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    probe, outdir, config = sys.argv[1:4]
    repeat = int(sys.argv[5]) if len(sys.argv) == 6 and sys.argv[4] == "--repeat" else 1
    if config not in CONFIGS:
        sys.exit(f"unknown configuration {config}; --list shows them")
    ok = True
    for n in range(repeat):
        ok &= one(probe, outdir, config, config if repeat == 1 else f"{config}-{n + 1}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
