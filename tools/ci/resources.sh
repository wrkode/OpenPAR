#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Resources of a hosted runner, for .github/workflows/kani-resources.yml.
#
#   resources.sh offer            what the runner offers and the limits on it
#   resources.sh sample FILE      every 10 s, one line of memory use, until killed
#   resources.sh after FILE       the highest samples, peaks and any sign of
#                                 memory running out
#
# Reads only. Meant for a hosted runner.
set -u
mode=${1:-}

cgroup() {
  # cgroup v2: the group of this shell, under the unified hierarchy.
  rel=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  echo "/sys/fs/cgroup${rel}"
}

show() {
  for f in "$@"; do
    if [ -r "$f" ]; then printf '%s: %s\n' "$f" "$(tr '\n' ' ' < "$f")"; else printf '%s: unreadable\n' "$f"; fi
  done
}

# The limits that apply are those of the group and of every group above it.
limits() {
  dir=$(cgroup)
  while [ "$dir" != "/sys/fs" ] && [ -n "$dir" ]; do
    show "$dir/memory.max" "$dir/memory.high" "$dir/memory.swap.max" "$dir/cpu.max"
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=$(dirname "$dir")
  done
}

case "$mode" in
offer)
  echo "processors: $(nproc)"
  grep -m1 "model name" /proc/cpuinfo || true
  grep -E "^(MemTotal|MemAvailable|SwapTotal|SwapFree|CommitLimit):" /proc/meminfo
  free -m
  echo "cgroup: $(cgroup)"
  limits
  echo "process limits:"
  ulimit -a
  echo "disk:"
  df -h / "${RUNNER_TEMP:-/tmp}" "$HOME" 2>/dev/null
  echo "kernel: $(uname -r)"
  systemctl is-active systemd-oomd 2>/dev/null | sed 's/^/systemd-oomd: /' || true
  systemd-detect-virt 2>/dev/null || true
  ;;
sample)
  out=$2
  dir=$(cgroup)
  echo "seconds available-kB swap-used-kB group-current-bytes cbmc-rss-kB all-rss-kB" > "$out"
  start=$(date +%s)
  while :; do
    avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
    swap=$(awk '/^SwapTotal:/ {t=$2} /^SwapFree:/ {f=$2} END {print t-f}' /proc/meminfo)
    current=$(cat "$dir/memory.current" 2>/dev/null || echo unknown)
    cbmc=$(ps -C cbmc -o rss= 2>/dev/null | awk '{s+=$1} END {print s+0}')
    all=$(ps -e -o rss= | awk '{s+=$1} END {print s+0}')
    line="$(( $(date +%s) - start )) $avail $swap $current $cbmc $all"
    echo "$line" >> "$out"
    # Also into the log, which keeps it even if the job is ended early.
    echo "sample $line"
    sleep 10
  done
  ;;
after)
  file=$2
  dir=$(cgroup)
  if [ -s "$file" ]; then
    echo "samples: $(($(wc -l < "$file") - 1))"
    awk 'NR > 1 {
           if (min == "" || $2 < min) min = $2
           if ($3 > swap) swap = $3
           if ($5 > cbmc) cbmc = $5
           if ($6 > all) all = $6
         }
         END {
           printf "lowest available memory: %d MiB\n", min / 1024
           printf "most swap used: %d MiB\n", swap / 1024
           printf "highest CBMC resident memory: %d MiB\n", cbmc / 1024
           printf "highest resident memory of all processes: %d MiB\n", all / 1024
         }' "$file"
    echo "last samples:"
    tail -n 5 "$file"
  fi
  show "$dir/memory.peak" "$dir/memory.events" "$dir/memory.swap.events"
  echo "out-of-memory messages of the kernel and of systemd-oomd:"
  sudo -n dmesg 2>/dev/null | grep -iE "out of memory|oom-kill|killed process" | tail -n 10 || echo "kernel log unreadable"
  sudo -n journalctl -b --no-pager 2>/dev/null | grep -iE "oomd|out of memory|oom-kill|memory pressure" | tail -n 10 || echo "journal unreadable"
  df -h / "${RUNNER_TEMP:-/tmp}" 2>/dev/null
  ;;
*)
  echo "usage: resources.sh offer | sample FILE | after FILE" >&2
  exit 2
  ;;
esac
