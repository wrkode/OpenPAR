#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Captures facts about a Linux machine by reading a fixed list of files.
#
# It opens nothing for writing outside OUTPUT, loads no module and changes no
# setting. The machine is not untouched all the same: booting Linux binds
# drivers and programs remapping hardware, and reading PCI configuration can
# wake a sleeping function. See docs/specifications/capture-format.md for the two boots.
#
# THE RESULT IDENTIFIES THE MACHINE. PCI configuration can hold a device serial
# number, which often reveals a MAC address, and firmware tables can name the
# vendor and model. Keep it outside every working copy. Never publish it or
# anything cut from it: write a synthetic fixture instead.
#
# Reading all of PCI configuration as root can hang a defective device. Run this
# before any workload matters, on a machine that may be power-cycled.
#
# Exit 0: none of the checks at the end found a problem. missing.txt can still
# list files that were absent. Exit 3: captured, but problems.txt lists reasons
# not to use it for admission.
#
# provenance.txt says which script and revision made the capture, when, on
# which kernel, and with which exit status. The boot identifier goes to
# protected/boot-id, which extraction never prints. See docs/specifications/capture-format.md.
#
# usage: tools/discover.sh OUTPUT [ROOT]
#   OUTPUT  new directory
#   ROOT    for tests, a directory that looks like / (default: the real one).
#           Its file dmesg.txt then stands for the kernel log.
#   OPENPAR_REVISION  the source revision, stated by the operator, when this
#           script is not in a Git working copy
set -eu
[ $# -ge 1 ] && [ $# -le 2 ] || { sed -n '3,/^[^#]/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
out=$1 root=${2:-}
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }
if [ -z "$root" ] && [ "$(uname -s)" != Linux ]; then
    echo "needs Linux, or a ROOT directory for a test" >&2
    exit 2
fi
# Without these some checks below would pass because they did not run.
for tool in awk cat cksum cut date find grep od readlink sed sort tr wc; do
    command -v "$tool" >/dev/null || { echo "needs $tool" >&2; exit 2; }
done
umask 077
parent=$(cd "$(dirname "$out")" && pwd -P) || exit 2
out=$parent/$(basename "$out")
case "$out" in /sys/* | /proc/* | /dev/*) echo "refusing to write to $out" >&2; exit 2 ;; esac
mkdir "$out"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "openpar-linux-capture 2" >"$out/format.txt"
: >"$out/missing.txt"
# Stays if this script is interrupted. Taken out as its last judgment.
echo "capture did not finish" >"$out/problems.txt"
: >"$out/links.txt"

problem() { echo "$1" >>"$out/problems.txt"; }

# Copies readable files. Anything else is recorded, never assumed absent.
take() {
    for path in "$root"$1; do
        rel=${path#"$root"}
        # Reading these can have side effects or disclose identity.
        case "$rel" in
        */vpd | */rom | */reset | */remove | */rescan | */power/* | */resource[0-9]* | *serial* | *uuid* | */ppin)
            echo "refused $rel" >>"$out/missing.txt"
            continue ;;
        esac
        if [ -f "$path" ] && mkdir -p "$out/files${rel%/*}" &&
            cat "$path" >"$out/files$rel" 2>/dev/null; then
            :
        else
            rm -f "$out/files$rel"
            echo "unreadable $rel" >>"$out/missing.txt"
            # Attributes may refuse to be read. A table or list that is there
            # and cannot be copied means that something went wrong.
            case "$rel" in
            /proc/* | /sys/firmware/* | */cpulist | */topology/*)
                [ ! -e "$path" ] || problem "a file exists but could not be copied" ;;
            esac
        fi
    done
}
# Records where links point, for example which IOMMU group holds a device.
links() {
    for path in "$root"$1; do
        target=
        [ ! -L "$path" ] || target=$(readlink "$path") || target=
        if [ -n "$target" ]; then
            echo "${path#"$root"} $target"
        elif [ -L "$path" ]; then
            problem "a link could not be read"
        else
            echo "no-link ${path#"$root"}" >>"$out/missing.txt"
        fi
    done >>"$out/links.txt"
}
# Shortens interface names that are made from a hardware address.
anonymize() {
    for f in "$@"; do
        [ -f "$f" ] || continue
        sed 's/\([a-z][a-z]x\)[0-9a-fA-F]\{12\}/\1-withheld/g' "$f" >"$out/clean"
        cat "$out/clean" >"$f"
        rm "$out/clean"
    done
}

# Platform, firmware and kernel.
# Kernel options can hold addresses, identifiers and secrets. Only those that
# matter here are kept. Others leave nothing but a mark, since even the part
# before "=" can be a secret. With quotes in the line nothing can be told apart,
# so nothing is kept.
mkdir -p "$out/files/proc"
if [ -r "$root/proc/cmdline" ] && grep -q "[\"']" "$root/proc/cmdline"; then
    echo 'withheld:(quoted)' >"$out/files/proc/cmdline"
elif [ -r "$root/proc/cmdline" ]; then
    tr -s '[:space:]' '\n' <"$root/proc/cmdline" | while read -r option; do
        # The kernel reads - and _ in a name as the same.
        case "$option" in pcie[-_]acs[-_]override*) option=pcie_acs_override=withheld ;; esac
        case "$option" in
        '') ;;
        iommu=* | intel_iommu=* | intremap=* | iommu.* | pci=* | pcie_acs_override* | \
            nosmt | nosmt=force | nosmp | maxcpus=* | nr_cpus=* | possible_cpus=* | mem=* | memmap=* | efi=* | \
            numa=* | isolcpus=* | nohz_full=* | mitigations=* | tsc=* | clocksource=*)
            echo "$option" ;;
        # What follows is for the first program and not for the kernel.
        --) break ;;
        *) echo 'withheld' ;;
        esac
    done >"$out/files/proc/cmdline"
else
    echo "unreadable /proc/cmdline" >>"$out/missing.txt"
fi
take '/proc/sys/kernel/osrelease'
for f in board_vendor board_name board_version bios_vendor bios_version bios_date bios_release; do
    take "/sys/class/dmi/id/$f"
done
# Processors. cpuinfo carries the firmware's APIC identifiers and microcode.
take '/proc/cpuinfo'
take '/sys/devices/system/cpu/smt/control'
take '/sys/devices/system/cpu/smt/active'
take '/sys/devices/system/cpu/online'
for f in present possible offline; do take "/sys/devices/system/cpu/$f"; done
# Listed one by one: the directory also has ppin, a processor serial number.
for f in physical_package_id die_id cluster_id core_id thread_siblings_list \
    core_cpus_list cluster_cpus_list die_cpus_list package_cpus_list; do
    take "/sys/devices/system/cpu/cpu[0-9]*/topology/$f"
done
for f in level type size shared_cpu_list; do
    take "/sys/devices/system/cpu/cpu[0-9]*/cache/index[0-9]*/$f"
done
# Present only on processors with two kinds of core.
for f in cpu_core cpu_atom; do take "/sys/devices/$f/cpus"; done
take '/sys/devices/system/cpu/vulnerabilities/*'
# Memory. Without root, iomem shows zeros instead of addresses.
take '/proc/iomem'
take '/proc/meminfo'
take '/sys/devices/system/node/node[0-9]*/cpulist'
take '/sys/devices/system/node/node[0-9]*/meminfo'
take '/sys/devices/system/node/node[0-9]*/distance'
take '/sys/devices/system/memory/block_size_bytes'
links '/sys/devices/system/node/node[0-9]*/memory[0-9]*'
take '/sys/firmware/memmap/[0-9]*/*'
# Remapping units, topology and segments, as firmware describes them.
for t in DMAR APIC SRAT SLIT HMAT MCFG HPET FACP DSDT 'SSDT*'; do take "/sys/firmware/acpi/tables/$t"; done
for f in type phys_addr num_pages attribute; do
    take "/sys/firmware/efi/runtime-map/[0-9]*/$f"
done
take '/sys/class/iommu/*/intel-iommu/*'
take '/sys/kernel/iommu_groups/[0-9]*/type'
take '/sys/kernel/iommu_groups/[0-9]*/reserved_regions'
links '/sys/kernel/iommu_groups/[0-9]*/devices/*'
take '/proc/interrupts'
# What the kernel said about remapping units, for example that it ignores one.
# The log is read, never cleared. Only lines about remapping are kept.
pattern='DMAR|IOMMU|iommu|[Rr]emapping|x2apic|GFX'
if [ -n "$root" ]; then
    [ -f "$root/dmesg.txt" ] && grep -E "$pattern" "$root/dmesg.txt" >"$out/kernel-iommu.txt" || true
elif command -v dmesg >/dev/null && dmesg >"$out/dmesg" 2>/dev/null; then
    grep -E "$pattern" "$out/dmesg" >"$out/kernel-iommu.txt" || true
fi
rm -f "$out/dmesg"
[ -f "$out/kernel-iommu.txt" ] || echo "unreadable kernel log" >>"$out/missing.txt"
# Protected: identifies this boot. Compared between captures, never printed.
mkdir "$out/protected"
take_boot() { cat "$root/proc/sys/kernel/random/boot_id" 2>/dev/null; }
take_boot >"$out/protected/boot-id" || rm -f "$out/protected/boot-id"
# PCI functions. The config file shows everything only to root.
for f in config class vendor device subsystem_vendor subsystem_device revision \
    numa_node irq resource reset_method ari_enabled sriov_totalvfs sriov_numvfs \
    current_link_speed current_link_width; do
    take "/sys/bus/pci/devices/*/$f"
done
links '/sys/bus/pci/devices/*'
links '/sys/bus/pci/devices/*/iommu_group'
links '/sys/bus/pci/devices/*/driver'
# Only virtual functions have this one, so its absence is no news.
for path in "$root"/sys/bus/pci/devices/*/physfn; do
    [ ! -L "$path" ] || links "${path#"$root"}"
done
links '/sys/class/net/*'
anonymize "$out/links.txt" "$out/missing.txt" "$out/files/proc/interrupts"

# Judge the content, not the user: permissions can be reduced for root too.
f=$out/files
if ! grep -q 'System RAM' "$f/proc/iomem" 2>/dev/null; then
    problem "no memory map"
elif ! grep 'System RAM' "$f/proc/iomem" | grep -qv '^ *0*-0* '; then
    problem "memory addresses are hidden"
fi
for t in DMAR APIC MCFG; do
    [ -s "$f/sys/firmware/acpi/tables/$t" ] || problem "no $t table"
done
[ -s "$f/sys/devices/system/cpu/smt/control" ] || problem "SMT state is unknown"
if [ ! -f "$f/sys/devices/system/cpu/offline" ]; then
    problem "it is unknown whether processors are offline"
elif [ ! -s "$f/sys/devices/system/cpu/present" ]; then
    problem "it is unknown which processors exist"
elif grep -Eq '^(nr_cpus|possible_cpus|maxcpus|nosmp)' "$f/proc/cmdline" 2>/dev/null; then
    problem "a kernel option can hide processors"
elif cat "$f/sys/devices/system/cpu/present" "$f/sys/devices/system/cpu/offline" | awk '
    # The offline list also has places for processors that were never there.
    { n = split($0, part, ",")
      for (i = 1; i <= n; i++) {
          split(part[i], end, "-")
          for (c = end[1] + 0; part[i] != "" && c <= (end[2] == "" ? end[1] : end[2]) + 0; c++)
              if (NR == 1) there[c] = 1; else if (c in there) found = 1
      } }
    END { exit found ? 0 : 9 }'; then
    problem "some processors are offline, so their place is unknown"
elif [ $? != 9 ]; then
    problem "the list of offline processors could not be judged"
fi
[ -s "$f/proc/cpuinfo" ] || problem "no processor list"
for cpu in "$root"/sys/devices/system/cpu/cpu[0-9]*; do
    [ -s "$f/sys/devices/system/cpu/${cpu##*/}/topology/core_id" ] ||
        { problem "the core of a processor is unknown"; break; }
done
if [ ! -s "$f/proc/cmdline" ]; then
    problem "kernel options are unknown"
elif grep -q '^withheld:(quoted)' "$f/proc/cmdline"; then
    problem "kernel options are quoted, so they were not read"
fi
grep -Eq '^(pcie_acs_override|pci=.*(config_acs|disable_acs_redir))' "$f/proc/cmdline" 2>/dev/null &&
    problem "kernel options override Access Control Services"
# Judges one configuration space. Functions with a PCI Express capability have
# 4096 bytes, and Access Control Services are described after the first 256.
space() {
    [ -s "$1" ] || { echo "PCI configuration of a function is unreadable"; return; }
    od -An -v -tu1 "$1" | awk '
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        END {
            if (n < 256) { print "PCI configuration is cut short"; exit }
            # Virtual functions have no identifier here, but everything else.
            for (i = 0; i < 16 && b[i] == 255; i++);
            if (i == 16) { print "a PCI function does not answer"; exit }
            if (int(b[6] / 16) % 2 == 0) exit
            at = b[52]
            for (hops = 0; at >= 64 && hops < 48; hops++) {
                at -= at % 4
                if (b[at] == 16) {
                    if (n < 4096) print "extended PCI configuration is hidden"
                    exit
                }
                at = b[at + 1]
            }
        }' || echo "PCI configuration could not be judged"
}
grouped=
if grep -q '^/sys/kernel/iommu_groups/' "$out/links.txt"; then
    grouped=yes
else
    problem "no IOMMU groups, which is expected only in the first boot"
fi
for device in "$root"/sys/bus/pci/devices/*; do
    [ -d "$device" ] || { problem "no PCI functions"; break; }
    rel=${device#"$root"}
    case "${device##*/}" in ????:??:??.?) ;; *) echo "a PCI address has an unusual form" ;; esac
    space "$f$rel/config"
    [ -z "$grouped" ] || grep -q "^$rel/iommu_group " "$out/links.txt" ||
        echo "a PCI function has no IOMMU group"
done | LC_ALL=C sort -u >>"$out/problems.txt"
grep -vx "capture did not finish" "$out/problems.txt" >"$out/judged" || true
mv "$out/judged" "$out/problems.txt"
# Provenance. Written last, before the manifest, so that it covers the result.
here=$(cd "$(dirname "$0")" && pwd -P)
if command -v sha256sum >/dev/null; then
    script="sha256=$(sha256sum "$0" | cut -d' ' -f1)"
else
    script="cksum=$(cksum <"$0" | tr ' ' '-')"
fi
revision=unknown basis=unknown
if command -v git >/dev/null && head=$(git -C "$here" rev-parse --verify -q HEAD 2>/dev/null); then
    revision=$head basis=observed
    [ -z "$(git -C "$here" status --porcelain 2>/dev/null)" ] || basis=observed-modified
elif [ -n "${OPENPAR_REVISION:-}" ]; then
    case "$OPENPAR_REVISION" in
    *[!0-9a-f]* | '') ;;
    *) revision=$OPENPAR_REVISION basis=stated ;;
    esac
fi
release=$(tr -cd 'A-Za-z0-9._+-' <"$out/files/proc/sys/kernel/osrelease" 2>/dev/null) || release=
if [ -s "$out/problems.txt" ]; then status=3 complete=problems; else status=0 complete=complete; fi
if [ -s "$out/protected/boot-id" ]; then boot=recorded; else boot=unavailable; fi
{
    echo "openpar-capture-provenance 1"
    echo "schema 2"
    echo "discovery-version 2"
    echo "discovery-script $script"
    echo "openpar-revision $revision $basis"
    echo "kernel-release ${release:-unknown}"
    echo "started $started"
    echo "finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "exit-status $status"
    echo "completeness $complete"
    echo "boot-id $boot"
} >"$out/provenance.txt"
(cd "$out" && find format.txt files links.txt missing.txt problems.txt provenance.txt protected \
    kernel-iommu.txt -type f 2>/dev/null | LC_ALL=C sort |
    while read -r f; do cksum "$f"; done >manifest.txt)
echo "captured $(find "$out/files" -type f | wc -l | tr -d ' ') files, $(wc -l <"$out/missing.txt" | tr -d ' ') notes in missing.txt"
if [ "$status" = 3 ]; then
    sed 's/^/PROBLEM: /' "$out/problems.txt" >&2
    exit 3
fi
