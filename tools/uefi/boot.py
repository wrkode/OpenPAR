#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the boot stage's experiments, and the monitor entry experiments (C1 to C5,
boot stage and monitor), under QEMU and OVMF.

  tools/uefi/boot.py BOOTSTAGE.efi INPUTS OUTDIR [NAME ...] [--repeat N]

INPUTS holds one directory per experiment, as written by
`cargo run -p openpar-boot-stage --example boot-inputs -- INPUTS`: the input
files and EXPECTED.TXT (the outcome required, and the machine). Everything runs
in software emulation only (TCG), disposable machines, a fresh
copy of the OVMF variable store per run, a read-only virtual boot volume with
the inputs, no network, no host disk, no other device, bounded time.

Each run is observed from outside: the serial console while the boot stage
prints, then QEMU's monitor (QMP) after it stops, where a halted processor and
the terminal code in RAX are read. Outcomes:

  SUCCESS       expected a halt ("halt exited" or "halt exit-failed"), and
                the processor was seen halted twice, two seconds apart, with
                that terminal code in RAX, after the boot stage printed
                ready-for-exit and a handover block equal to the host's;
                and, where EXPECTED.TXT names them, with the exit record in
                RDI, RSI, RDX: attempts made and the status ExitBootServices
                returned to each (0 = success, 0x8000000000000002 = invalid
                parameter, the stale-key status)
  REFUSED       expected refusal, and the boot stage printed exactly that
                refusal and returned to the boot manager
  EXPECTED-FAILURE  (monitor runs) the expected terminal
                failure: bring-up failed with the expected kind, APIC ID and
                every processor's state, or the expected processor exception
  FAILED        another verdict, another terminal code or exit record, a reset, QEMU ending

For a monitor run (EXPECTED.TXT says "monitor ..."), SUCCESS needs every
mandatory piece of evidence: the bootstrap processor's halt and record, the
accounting line, and every processor's state (`monitor_outcome`); REFUSED
covers refusals by the monitor too. See docs/specifications/processor-initialization.md, 5.
  INCONCLUSIVE  no verdict within the limit, no serial log, QMP unreachable

A timeout or missing output is never a success. OUTDIR/NAME[-N]/ gets
serial.log and run.txt; OUTDIR/results.txt one line per run.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

LIMIT = int(os.environ.get("BOOT_TIMEOUT", "120"))
TERMINAL = {"exited": 0x4E31B00000000001, "exit-failed": 0x4E31B00000000002,
            "map-changed": 0x4E31B00000000003, "panic": 0x4E31B000000000FF}
# The monitor's terminal codes (crates/monitor/src/lib.rs, Terminal).
MONITOR = {"verified": 0x4E31C10000000001, "refused": 0x4E31C10000000002,
           "initialized": 0x4E31C10000000003, "bringup-failed": 0x4E31C10000000004,
           "parked": 0x4E31C100000000A0,
           "exception": 0x4E31C100000000FE, "panic": 0x4E31C100000000FF}


def field(lines, prefix, key):
    """The value of KEY=... on the first line starting with PREFIX."""
    for l in lines:
        if l.startswith(prefix):
            for w in l.split():
                if w.startswith(key + "="):
                    return w.split("=", 1)[1]
    return None


def rss_kib(pid):
    """The resident set of process PID in KiB, 0 if it cannot be read."""
    try:
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True,
                             text=True, timeout=5).stdout.strip()
        return int(out) if out else 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return 0


def expected_class(want, extra):
    """The outcome class a run is expected to end in: its "class" line, or
    from what it expects: a refusal REFUSED; a failed bring-up or a monitor
    exception EXPECTED-FAILURE; everything else SUCCESS (the boot stage's halts
    included, as they were classified then)."""
    if "class" in extra:
        return extra["class"]
    if want.startswith("refused") or want.startswith("monitor refused"):
        return "REFUSED"
    if want.startswith(("monitor bringup-failed", "monitor exception")):
        return "EXPECTED-FAILURE"
    return "SUCCESS"


def all_cpus(sock):
    """Every virtual processor's halt state, RIP, RAX, RDI, in index order
    (QEMU monitor `info registers -a`)."""
    text = qmp(sock, "info registers -a")
    cpus, cur = [], None
    for line in text.splitlines():
        if line.startswith("CPU#"):
            cur = {"halted": False}
            cpus.append(cur)
        if cur is None:
            continue
        for w in line.split():
            # 64-bit names in long mode; 32-bit ones (EAX, EIP...) for a
            # processor in real or protected mode, such as one held by INIT.
            if w[:4] in ("RAX=", "RDI=", "RIP=", "RSI=", "EAX=", "EDI=", "EIP=", "ESI="):
                cur["R" + w[1:3]] = int(w.split("=")[1], 16)
        if "HLT=1" in line:
            cur["halted"] = True
    return cpus


def cpu_states(cpus, want, apics, bsp_code):
    """Checks each processor against its expected state: `bsp` (halted with
    the bootstrap processor's terminal code), `parked` (halted by the monitor,
    RDI its own APIC ID), `reset` (never started: not parked, at the reset
    vector). Returns None or the first difference."""
    if len(cpus) != len(want):
        return f"incomplete observation: {len(cpus)} processors observed, {len(want)} expected"
    for i, (cpu, state) in enumerate(zip(cpus, want)):
        if state == "bsp" and not (cpu["halted"] and cpu.get("RAX") == bsp_code):
            return f"processor {i}: not the halted bootstrap processor: {cpu}"
        if state == "parked" and not (cpu["halted"] and cpu.get("RAX") == MONITOR["parked"]
                                      and cpu.get("RDI") == apics[i]):
            return f"processor {i}: not parked with APIC ID {apics[i]}: {cpu}"
        if state == "reset" and (cpu.get("RAX") == MONITOR["parked"] or cpu.get("RIP") != 0xfff0):
            return f"processor {i}: was started: {cpu}"
        if state == "exception" and not (cpu["halted"] and cpu.get("RAX") == MONITOR["exception"]):
            return f"processor {i}: not halted by an exception: {cpu}"
    return None


def monitor_outcome(want, lines, sock, extra, fault=None, early=None):
    """Judges a run in which the boot stage transferred to the monitor.
    Returns (outcome, reason, observed). Forms of WANT: "monitor verified",
    "monitor initialized", "monitor bringup-failed KIND APIC",
    "monitor refused CODE", "monitor exception VECTOR". EXTRA holds the
    expected accounting line ("account ..."), the processors' states ("cpus
    ...") and their APIC IDs ("apics ...") for bring-up.

    Classes: SUCCESS (the expected success: verified or initialized, with all
    mandatory evidence); REFUSED (the expected refusal); EXPECTED-FAILURE (the
    expected terminal failure: bring-up failed, a processor exception);
    FAILED (anything else). INCONCLUSIVE when the evidence itself is
    incomplete: the two samples disagree, a processor is missing from the
    observation (observer faults, FAULT, are injected here for the
    experiments of docs/specifications/processor-initialization.md).

    FAULT: None, "delayed" (observe 5 s later), "stale" (take the first
    sample from EARLY, taken at the transfer), "contradictory" (alter the
    second sample), "missing" (drop a processor), "failure" (the observer
    fails)."""
    if fault == "failure":
        raise OSError("observer failure injected")
    if fault == "delayed":
        time.sleep(5)
    first = early if fault == "stale" and early else halted_with(sock)
    time.sleep(2)
    second = halted_with(sock)
    if fault == "contradictory":
        second = (second[0], (second[1] or 0) ^ 1, second[2])
    observed = second
    words = want.split()
    kind = words[1]
    halted, rax, (rdi, rsi, rdx) = second
    if first != second:
        return "INCONCLUSIVE", f"observations disagree: {first} then {second}", observed
    if not halted:
        return "FAILED", f"not halted: {second}", observed
    if rax != MONITOR[kind]:
        return "FAILED", f"RAX {rax:#x}, wanted {kind} {MONITOR[kind]:#x}", observed
    issued = field(lines, "step identity", "boot-instance")
    plan = field(lines, "step identity", "plan")
    if kind in ("verified", "initialized"):
        seen = field(lines, "monitor identity boot-instance", "boot-instance")
        sent = field(lines, "step handover ok", "digest")
        got = field(lines, "monitor block", "digest")
        if not issued or issued != seen:
            return "FAILED", f"boot instance: stage {issued}, monitor {seen}", observed
        if int(issued, 16) != rsi:
            return "FAILED", f"boot instance: stage {issued}, RSI {rsi:#x}", observed
        if not sent or sent != got:
            return "FAILED", f"block digest: stage {sent}, monitor {got}", observed
        if not plan or int(plan, 16) != rdx:
            return "FAILED", f"plan identity: stage {plan}, RDX {rdx:#x}", observed
    if kind in ("initialized", "bringup-failed"):
        account = next((l[len("monitor processors "):] for l in lines
                        if l.startswith("monitor processors expected=")), None)
        if "account" not in extra or account != extra["account"]:
            return "FAILED", f"accounting {account!r}, wanted {extra.get('account')!r}", observed
        cpus = all_cpus(sock)
        if fault == "missing":
            cpus = cpus[:-1]
        observed = (observed, cpus)
        wrong = cpu_states(cpus, extra.get("cpus", []), extra.get("apics", []), MONITOR[kind])
        if wrong:
            return ("INCONCLUSIVE" if wrong.startswith("incomplete observation") else "FAILED"), wrong, observed
        # Every bring-up ends within its bound.
        times = next((l for l in lines if l.startswith("monitor bring-up elapsed-ms=")), None)
        if times:
            elapsed, bound = (int(w.split("=")[1]) for w in times.split()[2:4])
            if elapsed > bound:
                return "FAILED", f"bring-up took {elapsed} ms, bound {bound}", observed
    if kind == "initialized":
        if rdi != int(extra["account"].split("observed=")[1].split()[0]):
            return "FAILED", f"RDI {rdi}, not the observed count", observed
        return "SUCCESS", "", observed
    if kind == "verified":
        return "SUCCESS", "", observed
    if kind == "bringup-failed":
        failures = {"contradictory": 1, "duplicate": 2, "missing": 3, "interference": 4,
                    "incomplete": 5}
        if (rdi, rsi) != (failures[words[2]], int(words[3])) or not issued or rdx != int(issued, 16):
            return "FAILED", f"record RDI {rdi} RSI {rsi} RDX {rdx:#x}, wanted {words[2:]}", observed
        return "EXPECTED-FAILURE", "", observed
    if rdi != int(words[2], 0):
        return "FAILED", f"RDI {rdi:#x}, wanted {words[2]}", observed
    if kind == "refused":
        # The terminal record: RSI the boot instance handed over, RDX 0
        # (docs/specifications/monitor.md, section 5). The harness knows the issued one;
        # an injection may have changed what was handed over (bit 0).
        if rdx != 0 or not issued or rsi not in (int(issued, 16), int(issued, 16) ^ 1):
            return "FAILED", f"refusal record RSI {rsi:#x} RDX {rdx:#x}", observed
        return "REFUSED", "", observed
    if rsi != 0 or rdx != 0:
        return "FAILED", f"exception record RSI {rsi:#x} RDX {rdx:#x}", observed
    return "EXPECTED-FAILURE", "", observed


INPUTS = ["MANIFEST.TXT", "INVENT.BIN", "PLAN.BIN", "MONITOR.BIN", "INJECT.TXT"]


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


# Evidence that an injection actually happened, which
# its control cannot give. EXPECTED.TXT may say `injection WHAT`:
#   concurrent / sequential   the order of the monitor's confirmation records
#   heap-scrubbed / heap-intact   the boot stage's 8 MiB heap, read from
#                             outside after the halt (QMP pmemsave)
HEAP_BYTES = 8 << 20
PAGE = 4096


def confirmation_order(lines):
    """`out-of-order` if the monitor logged confirmations in another order
    than the one it signals in (ascending APIC identifier, the block's
    order), which only signalling every processor at once can produce;
    `in-order` otherwise; `none` without records."""
    targets = [int(field([l], "monitor confirmation", "target"))
               for l in lines if l.startswith("monitor confirmation target=")]
    if not targets:
        return "none"
    return "in-order" if targets == sorted(targets) else "out-of-order"


def scrubbed_runs(path):
    """(start, bytes) of every page-aligned run of at least HEAP_BYTES bytes
    of 0xa5 in a dump of guest memory from address 0."""
    runs, start, at = [], None, 0
    filled = b"\xa5" * PAGE
    with open(path, "rb") as f:
        while True:
            page = f.read(PAGE)
            if not page:
                break
            if page == filled:
                start = at if start is None else start
            else:
                if start is not None and at - start >= HEAP_BYTES:
                    runs.append((start, at - start))
                start = None
            at += len(page)
    if start is not None and at - start >= HEAP_BYTES:
        runs.append((start, at - start))
    return runs


def injection_seen(want, lines, sock, work, memory):
    """What the run shows about its injection, and whether that is what
    EXPECTED.TXT asked for."""
    if want in ("concurrent", "sequential"):
        order = confirmation_order(lines)
        return f"order {order}", order == {"concurrent": "out-of-order", "sequential": "in-order"}[want]
    dump = os.path.join(work, "memory.bin")
    size = int(memory.rstrip("GM")) << (30 if memory.endswith("G") else 20)
    qmp(sock, f'pmemsave 0 {size:#x} "{dump}"')
    for _ in range(60):
        if os.path.exists(dump) and os.path.getsize(dump) == size:
            break
        time.sleep(1)
    runs = scrubbed_runs(dump) if os.path.exists(dump) else None
    if os.path.exists(dump):
        os.unlink(dump)
    if runs is None:
        return "heap dump-failed", False
    text = " ".join(f"{a:#x}+{n:#x}" for a, n in runs) or "none"
    return f"heap a5-runs {text}", bool(runs) == (want == "heap-scrubbed")


def qmp(path, command):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    f = s.makefile("rwb")
    f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n')
    f.flush()
    f.readline()
    f.write(json.dumps({"execute": "human-monitor-command",
                        "arguments": {"command-line": command}}).encode() + b"\n")
    f.flush()
    while True:
        reply = json.loads(f.readline())
        if "return" in reply or "error" in reply:
            s.close()
            return reply.get("return", "")


def halted_with(sock):
    """The bootstrap processor's halt state, RAX (terminal code) and the exit
    record in RDI, RSI, RDX (attempts made, status of each), from outside."""
    text = qmp(sock, "info registers")
    regs = {w.split("=")[0]: int(w.split("=")[1], 16) for line in text.splitlines()
            for w in line.split() if w[:4] in ("RAX=", "RDI=", "RSI=", "RDX=")}
    record = (regs.get("RDI"), regs.get("RSI"), regs.get("RDX"))
    return "HLT=1" in text, regs.get("RAX"), record


def one(stage, inputs, outdir, name, run):
    expected = open(os.path.join(inputs, name, "EXPECTED.TXT")).read().splitlines()
    want, machine = expected[0], dict(kv.split("=", 1) for kv in expected[1].split()[1:])
    extra = {}
    for line in expected[2:]:
        key, _, rest = line.partition(" ")
        if key == "account":
            extra["account"] = rest
        elif key == "cpus":
            extra["cpus"] = rest.split()
        elif key == "apics":
            extra["apics"] = [int(a) for a in rest.split()]
        elif key == "class":
            extra["class"] = rest.strip()
        elif key == "injection":
            extra["injection"] = rest.strip()
    injection = "not observed"
    share = os.path.join(os.path.dirname(shutil.which("qemu-system-x86_64")), "..", "share", "qemu")
    code = os.environ.get("OVMF_CODE", os.path.join(share, "edk2-x86_64-code.fd"))
    store = os.environ.get("OVMF_VARS", os.path.join(share, "edk2-i386-vars.fd"))
    out = os.path.join(outdir, run)
    # Evidence is never overwritten. A run directory that exists
    # already is refused (FileExistsError); the caller chooses a new name.
    os.makedirs(out)
    work = tempfile.mkdtemp(prefix="openpar-boot-")
    try:
        esp = os.path.join(work, "esp")
        os.makedirs(os.path.join(esp, "EFI", "BOOT"))
        shutil.copy(stage, os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"))
        present = []
        for f in INPUTS:
            src = os.path.join(inputs, name, f)
            if os.path.exists(src):
                shutil.copy(src, os.path.join(esp, f))
                present.append(f"{f} sha256:{digest(src)}")
        vars_copy = os.path.join(work, "vars.fd")
        shutil.copy(store, vars_copy)
        os.chmod(vars_copy, 0o600)
        serial = os.path.join(out, "serial.log")
        sock = os.path.join(work, "qmp")
        args = ["qemu-system-x86_64", "-accel", "tcg", "-machine", "q35",
                "-cpu", machine.get("cpu", "max"), "-smp", machine["smp"], "-m", machine["memory"],
                "-display", "none", "-monitor", "none", "-qmp", f"unix:{sock},server=on,wait=off",
                "-serial", f"file:{serial}", "-nic", "none", "-no-reboot", "-nodefaults",
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
                "-drive", f"format=raw,file=fat:{esp},readonly=on,if=none,id=boot",
                "-device", "virtio-blk-pci,drive=boot,bootindex=0"]
        began = time.time()
        vm = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        outcome, reason, verdict, observed = None, "", None, None
        fault_file = os.path.join(inputs, name, "OBSERVER.TXT")
        fault = open(fault_file).read().strip() if os.path.exists(fault_file) else None
        early, interrupted = None, False
        peak_rss = 0
        while outcome is None:
            time.sleep(1)
            # The emulator's resident memory on the host, sampled once a
            # second (an observation of the emulation, not of the guest).
            peak_rss = max(peak_rss, rss_kib(vm.pid))
            text = open(serial, "rb").read().decode("ascii", "replace") if os.path.exists(serial) else ""
            lines = [l.strip() for l in text.splitlines()]
            verdicts = [l for l in lines if l.startswith("verdict ")]
            if verdicts:
                verdict = verdicts[0]
                # "monitor verdict verified" is the block's verdict,
                # printed before bring-up; the run ends with one of these.
                ends = ("monitor verdict initialized", "monitor verdict bringup-failed",
                        "monitor verdict refused", "monitor panic")
                # A processor exception ends the run only when it is the
                # expected outcome (C5); an application processor's exception
                # is followed by the bootstrap processor's verdict.
                if want.startswith("monitor exception"):
                    ends += ("monitor exception",)
                if want == "monitor verified":
                    ends += ("monitor verdict verified",)
                if verdict == "verdict ready-for-transfer" and want.startswith("monitor"):
                    if early is None and fault == "stale":
                        try:
                            early = halted_with(sock)
                        except OSError:
                            early = ()
                    if fault == "interrupt" and not interrupted:
                        try:
                            qmp(sock, "system_reset")
                        except OSError:
                            pass
                        interrupted = True
                    if not any(l.startswith(ends) for l in lines):
                        if vm.poll() is not None and interrupted:
                            outcome, reason = "INCONCLUSIVE", "interrupted by the observer before a verdict"
                        elif vm.poll() is not None:
                            outcome, reason = "FAILED", f"QEMU ended, status {vm.returncode}"
                        elif time.time() - began > LIMIT:
                            outcome, reason = "INCONCLUSIVE", "no monitor verdict within the limit"
                        continue
                    time.sleep(2)
                    try:
                        outcome, reason, observed = monitor_outcome(want, lines, sock, extra, fault, early)
                    except OSError as e:
                        outcome, reason = "INCONCLUSIVE", f"QMP unreachable: {e}"
                    if "injection" in extra and outcome not in ("INCONCLUSIVE", "FAILED"):
                        try:
                            injection, shown = injection_seen(extra["injection"], lines, sock, work,
                                                              machine.get("memory", "1G"))
                        except OSError as e:
                            injection, shown = f"unobserved: {e}", False
                        if not shown:
                            # Not what was asked: a missing sign is never
                            # read as the injection, nor a sign in a control
                            # as its absence.
                            outcome = "INCONCLUSIVE"
                            reason = f"injection {extra['injection']} not shown: {injection}"
                elif verdict in ("verdict ready-for-exit", "verdict ready-for-transfer") and want.startswith("halt"):
                    # After the exit attempt nothing prints; observe the halt.
                    time.sleep(3)
                    try:
                        first = halted_with(sock)
                        time.sleep(2)
                        second = halted_with(sock)
                    except OSError as e:
                        outcome, reason = "INCONCLUSIVE", f"QMP unreachable: {e}"
                        break
                    observed = second
                    terminal = TERMINAL[want.split()[1]]
                    fields = dict(w.split("=", 1) for w in want.split()[2:])
                    record = tuple(int(fields[k], 0) for k in ("attempts", "first", "second")) \
                        if fields else None
                    printed = "".join(l.split(" ", 1)[1] for l in lines if l.startswith("handover-hex "))
                    block = os.path.join(inputs, name, "BLOCK.HEX")
                    same = os.path.exists(block) and open(block).read().strip() == printed
                    seen = second[:2]
                    if first == second and seen == (True, terminal) and len(verdicts) == 1 and same \
                            and (record is None or second[2] == record):
                        outcome = "SUCCESS"
                    elif record is not None and second[2] != record and seen == (True, terminal):
                        outcome, reason = "FAILED", f"exit record {second[2]}, wanted {record}"
                    elif not same:
                        outcome, reason = "FAILED", "the printed handover block differs from the host's"
                    else:
                        outcome, reason = "FAILED", f"halt state {first} then {second}, wanted RAX {terminal:#x}"
                elif want.startswith("refused") and verdict == "verdict " + want or (
                        want.startswith("refused") and verdict.startswith("verdict " + want + " ")):
                    time.sleep(1)
                    outcome = "REFUSED"
                else:
                    outcome, reason = "FAILED", f"verdict {verdict!r}, wanted {want!r}"
            elif vm.poll() is not None:
                outcome, reason = "FAILED", f"QEMU ended, status {vm.returncode}"
            elif time.time() - began > LIMIT:
                outcome, reason = "INCONCLUSIVE", f"no verdict after {LIMIT} s"
        if vm.poll() is None:
            vm.terminate()
            try:
                vm.wait(10)
            except subprocess.TimeoutExpired:
                vm.kill()
        took = time.time() - began
        text = open(serial, "rb").read().decode("ascii", "replace") if os.path.exists(serial) else ""
        if outcome != "INCONCLUSIVE" and not text:
            outcome, reason = "INCONCLUSIVE", "no serial output"
        with open(os.path.join(out, "run.txt"), "w") as f:
            f.write(f"experiment {name}\nexpected {want}\nmachine {expected[1]}\n")
            f.write(f"outcome {outcome}{': ' + reason if reason else ''}\nverdict {verdict}\n")
            f.write(f"observed-halt {observed}\nseconds {took:.1f}\n")
            # The run's evidence, dimension by dimension.
            clean = [l.strip() for l in text.splitlines()]
            wanted = expected_class(want, extra)
            account = next((l[len("monitor processors "):] for l in clean
                            if l.startswith("monitor processors expected=")), None)
            final = next((l for l in clean if l.startswith(("monitor verdict initialized",
                                                            "monitor verdict bringup-failed"))), None)
            f.write(f"expected-class {wanted}\nas-expected {'yes' if outcome == wanted else 'no'}\n")
            f.write(f"dimension functional {'as-expected' if outcome == wanted else 'not-as-expected'}\n")
            f.write("dimension accounting " + ("n/a" if "account" not in extra else
                                               "match" if account == extra["account"] else "mismatch") + "\n")
            f.write("dimension completion " + ("n/a" if not final else
                                               "initialized" if "initialized" in final else "failed") + "\n")
            f.write(f"dimension uncertainty {sum('state=containment-unknown' in l for l in clean)}\n")
            f.write(f"dimension observation {'incomplete' if outcome == 'INCONCLUSIVE' else 'complete'}\n")
            f.write(f"dimension classification {outcome}\n")
            if fault:
                f.write(f"observer-fault {fault}\n")
            if "injection" in extra:
                f.write(f"injection-expected {extra['injection']}\n")
                f.write(f"injection-observed {injection}\n")
            for key, prefix in (("accounting-normal", "monitor accounting-normal"),):
                value = field(clean, prefix, "digest")
                if value:
                    f.write(f"{key} {value}\n")
            times = next((l for l in clean if l.startswith("monitor bring-up elapsed-ms=")), None)
            if times:
                f.write("bring-up " + " ".join(times.split()[2:4]) + "\n")
            f.write(f"artifact sha256:{digest(stage)}\n")
            # Resources, where the console or the host reports them.
            f.write(f"host-peak-rss-kib {peak_rss}\n")
            owns = next((l for l in clean if l.startswith("monitor owns ")), None)
            if owns:
                f.write("monitor-owns " + owns[len("monitor owns "):] + "\n")
            memory = next((l for l in clean if l.startswith("monitor memory total=")), None)
            if memory:
                f.write("monitor-memory " + memory[len("monitor memory "):] + "\n")
            if account:
                f.write(f"processor-account {account}\n")
            f.write(f"log-records {sum(l.startswith('monitor confirmation ') for l in clean)}\n")
            for key, prefix in (("plan", "step identity"), ("boot-instance", "step identity")):
                value = field([l.strip() for l in text.splitlines()], prefix, key)
                if value:
                    f.write(f"identity-{key} {value}\n")
            for p in present:
                f.write(f"input {p}\n")
            f.write(f"ovmf-code sha256:{digest(code)}\novmf-vars sha256:{digest(store)}\n")
            f.write("qemu " + subprocess.run(["qemu-system-x86_64", "--version"], capture_output=True,
                                             text=True).stdout.splitlines()[0] + "\n")
            f.write("command " + " ".join(a if "/" not in a else a.split("/")[-1] for a in args) + "\n")
        return outcome, reason, took
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    a = sys.argv[1:]
    repeat = 1
    if "--repeat" in a:
        i = a.index("--repeat")
        repeat = int(a[i + 1])
        del a[i:i + 2]
    stage, inputs, outdir, names = a[0], a[1], a[2], a[3:]
    names = names or sorted(os.listdir(inputs))
    os.makedirs(outdir, exist_ok=True)
    counts, expected_ok = {}, []
    with open(os.path.join(outdir, "results.txt"), "a") as results:
        for name in names:
            for n in range(repeat):
                run = name if repeat == 1 else f"{name}-{n + 1}"
                outcome, reason, took = one(stage, inputs, outdir, name, run)
                counts[outcome] = counts.get(outcome, 0) + 1
                ran = open(os.path.join(outdir, run, "run.txt")).read()
                fine = "as-expected yes" in ran
                expected_ok.append(fine)
                line = f"{outcome:12} {run} {took:.0f}s {'' if fine else 'NOT AS EXPECTED '}{reason}"
                print(line, flush=True)
                results.write(line + "\n")
    print("total", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print(f"as expected {sum(expected_ok)} of {len(expected_ok)}")
    sys.exit(0 if all(expected_ok) else 1)


if __name__ == "__main__":
    main()
