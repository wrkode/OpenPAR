#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sends or observes numbered UDP heartbeats.

The observer runs on a machine that is not under test and judges with its own
monotonic clock. Every packet says how many its sender will send, so loss at
the start and at the end of a stream is counted too.

The window lasts --seconds. Silence after the last packet is a gap, also if the
stream was complete, because nobody then watched the rest. For trials of
unknown length use --until-complete, which ends the window with the stream and
demands a minimum length. The part that was watched is printed as covered_s.

Exit 0 means that the window was clean: every stream complete, nothing damaged,
foreign or late, no gap at or above the limit, one sender at a time, no stall of
the observer itself, and exactly the stated number of restarts and reboots.
Anything else exits 1. A stream that was cut off has lost packets, so a window
with a restart is clean only if the sender finished its stream first.

The silence while one sender takes over from another has a limit of its own,
--switch-ms, so that a slow reboot does not call for a generous --gap-ms. It is
printed as longest_switch_ms. A sender whose whole stream was lost in between
cannot be seen. It only makes the switch longer.

Limits: a packet with a bad UDP checksum is dropped by the network stack and
shows as loss, so collect checksum counters as well. Timestamps are taken in
user space. A stall of the observer for half the limit or more is noticed. A
shorter one can hide up to half the limit, and two senders may overlap for less
than the limit, so only silence of one and a half
times the limit is certain to be reported. Run a second stream over a path that
the trial does not touch, and discard a window in which both show the same gap.
This is an outage detector, not a latency instrument. On Linux a suspended
observer is noticed. One in a virtual machine that its host pauses may not be, so
use a physical one.

  heartbeat.py send HOST PORT --interval-ms 10 --count 1000
  heartbeat.py observe PORT --bind ADDRESS --peer ADDRESS --seconds 60 --until-complete 9 --csv gaps.csv
"""
import argparse
import math
import os
import socket
import struct
import sys
import time
import zlib

# magic, boot identifier, sender identifier, sequence, packets to be sent
LAYOUT = struct.Struct("!4s16s8sQQ")
MAGIC = b"OPB2"
MAX_COUNT = 1 << 32


def boot_identifier():
    """Differs after a reboot, unlike after a restart of this program."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return bytes.fromhex(f.read().strip().replace("-", ""))
    except (OSError, ValueError):
        return bytes(16)


def asleep():
    """Seconds that this machine was suspended, where the system can tell."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return 0.0 if clock is None else time.clock_gettime(clock) - time.monotonic()


def send(args):
    boot, sender = boot_identifier(), os.urandom(8)
    failed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        due = time.monotonic()
        for sequence in range(args.count):
            body = LAYOUT.pack(MAGIC, boot, sender, sequence, args.count)
            try:
                s.sendto(body + struct.pack("!I", zlib.crc32(body)), (args.host, args.port))
            except OSError:
                failed += 1  # for example no link: keep the schedule
            due += args.interval_ms / 1000
            time.sleep(max(0, due - time.monotonic()))
    print(f"sent={args.count - failed} failed={failed}")
    return 1 if failed else 0


class Stream:
    """Received sequence numbers of one sender, kept as merged ranges."""

    def __init__(self, boot, count):
        self.boot, self.count = boot, count
        # Sorted, disjoint [first, last, since when what is below is overdue].
        self.ranges = []
        self.reordered = self.duplicates = 0
        self.latest = 0.0  # longest time that a packet came after a newer one

    def add(self, n, now):
        """Returns whether this is the newest packet so far."""
        newest = not self.ranges or n > self.ranges[-1][1]
        if newest:
            if self.ranges and self.ranges[-1][1] == n - 1:
                self.ranges[-1][1] = n
            else:
                self.ranges.append([n, n, now])
            return True
        for i, (first, last, since) in enumerate(self.ranges):
            if first <= n <= last:
                self.duplicates += 1
                return False
            if n < first:
                self.reordered += 1
                self.latest = max(self.latest, now - since)
                self.ranges.insert(i, [n, n, since])
                break
        merged = []
        for first, last, since in self.ranges:
            if merged and merged[-1][1] == first - 1:
                merged[-1][1] = last
            else:
                merged.append([first, last, since])
        self.ranges = merged
        return False

    def seen(self):
        return sum(last - first + 1 for first, last, _ in self.ranges)

    def missing(self):
        return self.count - self.seen()

    def ended(self):
        """Whether the last packet that was announced has arrived."""
        return self.ranges[-1][1] + 1 == self.count


def parse(data):
    body, crc = data[:-4], data[-4:]
    if len(body) != LAYOUT.size or crc != struct.pack("!I", zlib.crc32(body)):
        return None
    magic, boot, sender, sequence, count = LAYOUT.unpack(body)
    if magic != MAGIC or not sequence < count <= MAX_COUNT:
        return None
    return boot, sender, sequence, count


def observe(args, clock=time.monotonic, suspended=None, sockets=None):
    """Judges one window. clock, suspended and sockets stand for the monotonic
    clock, the suspend counter and the socket module. Tests give their own, so
    that the accounting can be checked in virtual time, without depending on
    how this machine schedules processes."""
    suspended = suspended or asleep
    sockets = sockets or socket
    streams, order = {}, []
    damaged = foreign = stalls = overlap = 0
    limit, longest, gaps = args.gap_ms / 1000, 0.0, 0
    switch, slowest = (args.switch_ms or args.gap_ms) / 1000, 0.0
    out = open(args.csv, "x") if args.csv else None
    if out:
        out.write(f"# window starts at unix time {time.time():.3f}\nstart_s,gap_ms,kind\n")

    def gap(since, until, kind):
        nonlocal longest, gaps, slowest
        if kind == "switch":
            slowest = max(slowest, until - since)
        else:
            longest = max(longest, until - since)
        if until - since >= (switch if kind == "switch" else limit):
            gaps += 1
            if out:
                out.write(f"{since - start:.6f},{(until - since) * 1000:.3f},{kind}\n")
                out.flush()

    with sockets.socket(sockets.AF_INET, sockets.SOCK_DGRAM) as s:
        s.bind((args.bind, args.port))
        start = last_new = clock()
        end = start + args.seconds
        tick, seen_at = limit / 4, start
        begun = None  # when the first packet came
        slept = suspended()
        current = None  # the sender of the newest packet
        replaced = None  # when the newest sender took over
        while (left := end - clock()) > 0:
            # Waking up often shows when this program itself was not running.
            s.settimeout(min(left, tick))
            try:
                data, address = s.recvfrom(2048)
            except sockets.timeout:
                data = None
            now = clock()
            stalls += now - seen_at >= limit / 2 or suspended() - slept >= limit / 2
            slept = suspended()
            seen_at = now
            if data is None:
                continue
            if args.peer and address[0] != args.peer:
                foreign += 1
                continue
            packet = parse(data)
            if packet is None:
                damaged += 1
                continue
            boot, sender, sequence, count = packet
            if sender not in streams:
                streams[sender] = Stream(boot, count)
                order.append(sender)
                replaced = now
            stream = streams[sender]
            if (stream.boot, stream.count) != (boot, count):
                damaged += 1
                continue
            # A few packets can be overtaken by those of a new sender. Later
            # ones mean that both are running.
            overlap += sender != order[-1] and now - replaced >= limit
            # Old and repeated packets must not hide that new ones stopped.
            if stream.add(sequence, now) and sender == order[-1]:
                if begun is None:
                    begun = now
                else:
                    gap(last_new, now, "between" if sender == current else "switch")
                last_new, current = now, sender
            whole = stream.ended() and not stream.missing()
            if args.until_complete is not None and sender == order[-1] and whole:
                if len(order) > args.expect_restarts + args.expect_reboots:
                    break
        else:
            gap(last_new, clock(), "until-end")
        covered = last_new - (begun or last_new)
    if out:
        out.close()
    all_streams = [streams[k] for k in order]
    lost = sum(s.missing() for s in all_streams)
    changes = list(zip(all_streams, all_streams[1:]))
    boots = sum(a.boot != b.boot for a, b in changes)
    restarts = len(changes) - boots
    # Without an identifier a reboot cannot be told from a restart.
    nameless = any(s.boot == bytes(16) for s in all_streams)
    unsure = bool(changes) and nameless
    late = sum(s.latest >= limit for s in all_streams)
    waited = (begun or clock()) - start
    short = args.until_complete is not None and covered < args.until_complete
    duplicates = sum(s.duplicates for s in all_streams)
    print(
        f"seen={sum(s.seen() for s in all_streams)} missing={lost} duplicates={duplicates} "
        f"reordered={sum(s.reordered for s in all_streams)} damaged={damaged} foreign={foreign} "
        f"senders={len(all_streams)} restarts={'unknown' if unsure else restarts} "
        f"reboots={'unknown' if unsure else boots} overlapping={overlap} late={late} gaps={gaps} "
        f"longest_gap_ms={longest * 1000:.3f} longest_switch_ms={slowest * 1000:.3f} observer_stalls={stalls} "
        f"started_after_s={waited:.3f} covered_s={covered:.3f}"
    )
    clean = (
        bool(all_streams)
        and not (lost or duplicates or damaged or foreign or gaps)
        and not (late or overlap or stalls or unsure or short)
        and waited <= args.start_within
        and (restarts, boots) == (args.expect_restarts, args.expect_reboots)
    )
    print("CLEAN" if clean else "NOT CLEAN")
    return 0 if clean else 1


def parser():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="role", required=True)
    a = sub.add_parser("send")
    a.add_argument("host")
    a.add_argument("port", type=int)
    a.add_argument("--interval-ms", type=float, default=10)
    a.add_argument("--count", type=int, default=1000)
    a.set_defaults(run=send)
    a = sub.add_parser("observe")
    a.add_argument("port", type=int)
    a.add_argument("--bind", default="127.0.0.1", help="listen address (default: loopback only)")
    a.add_argument("--peer", help="accept packets from this address only")
    a.add_argument("--seconds", type=float, default=60)
    a.add_argument("--gap-ms", type=float, default=100, help="shortest gap that counts")
    a.add_argument("--switch-ms", type=float, help="shortest silence between two senders that "
                   "counts (default: as --gap-ms)")
    a.add_argument("--start-within", type=float, default=5, help="seconds until the first packet")
    a.add_argument("--until-complete", type=float, metavar="MINIMUM",
                   help="end with the stream, and demand this many seconds")
    a.add_argument("--expect-restarts", type=int, default=0, help="new senders, same boot")
    a.add_argument("--expect-reboots", type=int, default=0, help="new senders, other boot")
    a.add_argument("--csv", help="new file")
    a.set_defaults(run=observe)
    return p


def check(p, args):
    """Refuses arguments that make no sense, as main does."""
    if args.role == "send" and not 0 < args.count <= MAX_COUNT:
        p.error(f"--count must be from 1 to {MAX_COUNT}")
    if args.role == "send" and not (math.isfinite(args.interval_ms) and args.interval_ms > 0):
        p.error("--interval-ms must be a positive number")
    if args.role == "observe":
        times = [args.seconds, args.gap_ms, args.start_within, args.until_complete or 0,
                 args.switch_ms or 0]
        if not all(math.isfinite(t) and t >= 0 for t in times) or not args.gap_ms:
            p.error("times must be positive numbers")
        if args.gap_ms / 1000 >= args.seconds:
            p.error("--gap-ms must be shorter than --seconds")
        if not args.peer and args.bind != "127.0.0.1":
            p.error("--peer is needed unless the observer listens on loopback only")
    return args


def main():
    p = parser()
    args = check(p, p.parse_args())
    sys.exit(args.run(args))


if __name__ == "__main__":
    main()
