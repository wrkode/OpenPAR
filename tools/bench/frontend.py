#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Time, memory and stack of the operations that are not metered.

    tools/bench/frontend.py OPENPARCTL SCRATCH [RUNS]

Generates inputs at the limits of the command line, runs each command RUNS
times (default 11) and prints median, minimum, maximum and, from 20 runs, the
95th percentile of wall-clock time, the largest resident memory and the
smallest stack, in KiB, with which the command still gives the same output.
Inputs are generated, not random. Compare numbers only with runs on the same
machine. Nothing here says anything about a runtime or about hardware.
"""
import os
import platform
import resource
import statistics
import subprocess
import sys
import time


def endpoint_domains(address, kinds=("dma", "interrupt", "reset")):
    return [f"domain {k} device:{address} device:{address} reported" for k in kinds]


def head(lines, cpus=4):
    lines += ["openpar-inventory 2", "platform bench", "granule 4096", "smt off", "node 0"]
    lines += [f"cpu {n} core {n} socket 0 node 0 kind uniform" for n in range(cpus)]
    lines += ["memory 0x0 0x80000000 node 0", "pci complete"]


def deep_chain():
    """A bridge chain 255 deep with 3,840 endpoints below it, each with its own
    boundaries, and one endpoint at the root without a DMA boundary, so that
    neighbors have to be looked at."""
    lines = []
    head(lines)
    parent = "root"
    for bus in range(255):
        at = f"0000:{bus:02x}:00.0"
        lines.append(f"bridge {at} secondary {bus + 1} subordinate 255 class 060400 "
                     f"parent {parent} firmware-dma no remapped yes")
        parent = at
    bridge_of = lambda bus: f"0000:{bus - 1:02x}:00.0"
    count = 0
    for bus in range(240, 256):
        for dev in range(1, 32):
            for fn in range(8):
                if count == 3_840:
                    break
                a = f"0000:{bus:02x}:{dev:02x}.{fn}"
                lines.append(f"device {a} class 020000 parent {bridge_of(bus)} "
                             f"firmware-dma no remapped yes")
                lines += endpoint_domains(a)
                count += 1
    lines.append("device 0000:00:1f.0 class 020000 parent root firmware-dma no remapped yes")
    return lines


def deep_chain_claims():
    """Every endpoint below the chain of deep_chain claimed by one partition:
    an expensive input, where device validation looks
    for the neighbors of every claimed endpoint."""
    lines = ["openpar-intent 2", "target runtime model revision 1 configuration bench",
             "monitor dedicated", "claim monitor cores 0", "claim monitor locality any",
             "claim monitor memory 0x0 0x1000000", "claim partition:1 cores 1",
             "claim partition:1 locality any", "claim partition:1 memory 0x1000000 0x2000000"]
    count = 0
    for bus in range(240, 256):
        for dev in range(1, 32):
            for fn in range(8):
                if count == 3_840:
                    break
                lines.append(f"claim partition:1 device 0000:{bus:02x}:{dev:02x}.{fn}")
                count += 1
    return lines


def virtual_functions():
    """Sixteen physical functions with 255 virtual ones each: 4,096 endpoints."""
    lines = []
    head(lines)
    for p in range(16):
        bus = p + 1
        pf = f"0000:{bus:02x}:00.0"
        lines.append(f"device {pf} class 020000 parent root firmware-dma no remapped yes "
                     f"virtual-functions 255")
        lines += endpoint_domains(pf)
        for v in range(1, 256):
            a = f"0000:{bus:02x}:{v >> 3:02x}.{v & 7}"
            lines.append(f"device {a} class 020000 parent root firmware-dma no remapped yes "
                         f"virtual-of {pf}")
            lines += endpoint_domains(a)
    return lines


def wide_machine():
    """65,536 processors on 1,024 nodes, 4,096 extents and 4,096 reservations."""
    lines = ["openpar-inventory 2", "platform bench", "granule 4096", "smt on"]
    lines += [f"node {n}" for n in range(1_024)]
    for n in range(65_536):
        lines.append(f"cpu {n} core {n // 2} socket {n // 4_096} node {n // 64} kind uniform")
    gib = 1 << 30
    for e in range(4_096):
        lines.append(f"memory {e * 2 * gib:#x} {(e * 2 + 1) * gib:#x} node {e // 4}")
        lines.append(f"reserved {e * 2 * gib:#x} {e * 2 * gib + 0x200000:#x} firmware")
    lines.append("pci complete")
    return lines


def many_partitions():
    """1,023 partitions of 32 cores each on the wide machine. The search is
    metered. Accounting of what nobody got, and the output, are not."""
    lines = ["openpar-intent 2", "target runtime model revision 1 configuration bench",
             "monitor resident", "claim monitor memory-size 0x1000000", "claim monitor locality any"]
    for p in range(1, 1_024):
        lines += [f"claim partition:{p} core-count 32", f"claim partition:{p} memory-size 0x100000",
                  f"claim partition:{p} locality any"]
    return lines


CASES = [
    ("assess, deep bridge chain", deep_chain, ["assess"], None),
    ("simulate, deep bridge chain, 3,840 endpoints claimed", deep_chain, ["simulate"],
     deep_chain_claims),
    ("assess, 4,096 virtual functions", virtual_functions, ["assess"], None),
    ("assess, 65,536 processors", wide_machine, ["assess"], None),
    ("canonical, 65,536 processors", wide_machine, ["canonical"], None),
    ("resolve, 1,023 partitions on 65,536 processors", wide_machine, ["resolve"], many_partitions),
]


def written(scratch, make):
    path = os.path.join(scratch, make.__name__ + ".inv")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write("\n".join(make()) + "\n")
    return path


def run(command, stack_kib=None):
    def limit():
        if stack_kib:
            hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
            resource.setrlimit(resource.RLIMIT_STACK, (stack_kib * 1024, hard))
    started = time.perf_counter()
    p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       preexec_fn=limit)
    return p.returncode, p.stdout, time.perf_counter() - started


def peak_kib(command):
    """Largest resident memory of one run. Run in a process of its own, since
    the operating system keeps only the largest value of all children."""
    script = ("import resource,subprocess,sys;"
              "subprocess.run(sys.argv[1:],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
              "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)")
    peak = int(subprocess.run([sys.executable, "-c", script, *command],
                              capture_output=True, text=True).stdout)
    # Bytes on macOS, KiB on Linux.
    return peak // 1024 if platform.system() == "Darwin" else peak


def smallest_stack(command, expected):
    low, high = 16, 8_192
    if run(command, high)[1] != expected:
        return None
    while low < high:
        middle = (low + high) // 2
        code, out, _ = run(command, middle)
        if out == expected and code == run(command)[0]:
            high = middle
        else:
            low = middle + 1
    return low


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    ctl, scratch = os.path.abspath(sys.argv[1]), sys.argv[2]
    runs = int(sys.argv[3]) if len(sys.argv) > 3 else 11
    os.makedirs(scratch, exist_ok=True)
    print(f"# {platform.system()} {platform.machine()}, {runs} runs")
    print("case | input bytes | median s | min s | max s | p95 s | peak KiB | stack KiB")
    for name, make, args, second in CASES:
        path = written(scratch, make)
        command = [ctl, *args, path] + ([written(scratch, second)] if second else [])
        code, expected, _ = run(command)
        times = sorted(run(command)[2] for _ in range(runs))
        p95 = statistics.quantiles(times, n=20)[-1] if runs >= 20 else None
        stack = smallest_stack(command, expected)
        print(f"{name} | {os.path.getsize(path)} | {statistics.median(times):.3f} | "
              f"{times[0]:.3f} | {times[-1]:.3f} | "
              f"{'-' if p95 is None else f'{p95:.3f}'} | {peak_kib(command)} | {stack} (exit {code})",
              flush=True)


if __name__ == "__main__":
    main()
