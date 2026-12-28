#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Tests the host tools without a machine to inspect: fake machine trees and loopback only.
# usage: tools/test.sh OPENPARCTL
set -eu
[ $# = 1 ] && [ -x "$1" ] || { echo "usage: tools/test.sh OPENPARCTL" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
ctl=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

# --- discover.sh ---
r=$work/root pci=sys/bus/pci/devices cpu=sys/devices/system/cpu
d=$r/sys/devices/pci0/0000:01:00.0
mkdir -p "$r/proc/sys/kernel" "$r/sys/class/dmi/id" "$r/$cpu/cpu0/topology" "$r/$cpu/smt" \
    "$d/power" "$r/$pci" "$r/sys/kernel/iommu_groups/3/devices" "$r/sys/class/net" \
    "$r/sys/firmware/acpi/tables"
printf 'root=UUID=SECRET1\tip=10.9.8.7 intel_iommu=on password=SECRET2 SECRET6= nosmtSECRET7 -- --token SECRET8=\n' >"$r/proc/cmdline"
echo 'processor : 0' >"$r/proc/cpuinfo"
echo ' 24: 0 PCI-MSI enp1s0-rx-0, wlx0123456789ab-TxRx-0' >"$r/proc/interrupts"
echo 'built by SECRET3@host' >"$r/proc/version"
echo '00100000-7fffffff : System RAM' >"$r/proc/iomem"
echo SECRET4 >"$r/sys/class/dmi/id/board_serial"
echo X >"$r/sys/class/dmi/id/board_name"
echo 0 >"$r/$cpu/cpu0/topology/core_id"
echo SECRET5 >"$r/$cpu/cpu0/topology/ppin"
echo off >"$r/$cpu/smt/control"
mkdir -p "$r/proc/sys/kernel/random"
echo b0071d00-0000-4000-8000-000000000001 >"$r/proc/sys/kernel/random/boot_id"
printf '[0.1] DMAR: Disabling IOMMU for graphics on this chipset\n[0.2] eth0: up, owner SECRET9\n' >"$r/dmesg.txt"
echo 1-3 >"$r/$cpu/offline"
echo 0 >"$r/$cpu/present"
for t in DMAR APIC MCFG; do echo table >"$r/sys/firmware/acpi/tables/$t"; done
for f in class vpd rom reset remove resource0 resource power/control; do echo x >"$d/$f"; done
head -c 4096 /dev/zero >"$d/config"
ln -s ../../../devices/pci0/0000:01:00.0 "$r/$pci/0000:01:00.0"
ln -s ../../../kernel/iommu_groups/3 "$d/iommu_group"
ln -s ../../../../devices/pci0/0000:01:00.0 "$r/sys/kernel/iommu_groups/3/devices/0000:01:00.0"
ln -s ../../devices/pci0/0000:01:00.0 "$r/sys/class/net/enx0123456789ab"
: >"$r/sys/class/net/wlx0123456789ab"
state() { (cd "$r" && find . -type f -exec cksum {} + | LC_ALL=C sort); }
before=$(state)
"$here/discover.sh" "$work/out" "$r" >/dev/null 2>"$work/err" || fail "good tree refused: $(cat "$work/err")"
[ "$before" = "$(state)" ] || fail "capture changed its source"
[ -f "$work/out/files/$pci/0000:01:00.0/config" ] || fail "config not captured"
grep -q 'iommu_group ../../../kernel/iommu_groups/3' "$work/out/links.txt" || fail "group link missing"
grep -q '^no-link .*/driver$' "$work/out/missing.txt" || fail "absent link not recorded"
grep -q 'unreadable /proc/meminfo' "$work/out/missing.txt" || fail "missing file not recorded"
grep -qx 'intel_iommu=on' "$work/out/files/proc/cmdline" || fail "relevant option lost"
grep -qx 'withheld' "$work/out/files/proc/cmdline" || fail "option not withheld"
grep -q 'wlx-withheld-TxRx-0' "$work/out/files/proc/interrupts" || fail "interrupts not captured"
! grep -rqE 'SECRET|10\.9\.8\.7|0123456789ab' "$work/out" || fail "captured an identity or secret"
# Format 2: provenance that agrees with the result, and the boot kept apart.
grep -qx 'openpar-linux-capture 2' "$work/out/format.txt" || fail "format 2"
for want in 'openpar-capture-provenance 1' 'schema 2' 'discovery-version 2' 'exit-status 0' \
    'completeness complete' 'boot-id recorded' 'kernel-release unknown'; do
    grep -qx "$want" "$work/out/provenance.txt" || fail "provenance lacks: $want"
done
grep -Eq '^discovery-script (sha256=[0-9a-f]{64}|cksum=[0-9]+-[0-9]+)$' "$work/out/provenance.txt" || fail "script identity"
grep -Eq '^openpar-revision ([0-9a-f]{40} observed(-modified)?|unknown unknown)$' "$work/out/provenance.txt" || fail "revision"
grep -Eq '^started [0-9-]{10}T[0-9:]{8}Z$' "$work/out/provenance.txt" || fail "start time"
[ "$(cat "$work/out/protected/boot-id")" = b0071d00-0000-4000-8000-000000000001 ] || fail "boot not kept"
! grep -rq b0071d00 "$work/out/files" "$work/out/provenance.txt" || fail "boot outside protected/"
grep -q 'Disabling IOMMU for graphics' "$work/out/kernel-iommu.txt" || fail "kernel log not kept"
! grep -q eth0 "$work/out/kernel-iommu.txt" || fail "unrelated kernel log kept"
grep -q ' provenance.txt$' "$work/out/manifest.txt" && grep -q ' protected/boot-id$' "$work/out/manifest.txt" ||
    fail "provenance not sealed"
OPENPAR_REVISION=0123abcd sh -c 'cp "$1" "$2/d.sh" && "$2/d.sh" "$2/stated" "$3"' _ "$here/discover.sh" "$work" "$r" >/dev/null 2>&1 ||
    fail "copy of the script refused"
grep -qx 'openpar-revision 0123abcd stated' "$work/stated/provenance.txt" || fail "stated revision: $(grep revision "$work/stated/provenance.txt")"
[ -z "$(find "$work/out" -type f -perm -004)" ] || fail "capture is readable by others"
# The refusal itself, not only the list of files that are asked for.
sed "s|^take '/proc/meminfo'|take '/$pci/*/vpd'; take '/$pci/*/rom'; take '/$pci/*/reset'; take '/$pci/*/resource0'; take '/$pci/*/power/control'; take '/$cpu/cpu0/topology/ppin'; take '/sys/class/dmi/id/board_serial'|" \
    "$here/discover.sh" >"$work/greedy.sh"
sh "$work/greedy.sh" "$work/greedy" "$r" >/dev/null 2>&1 || true
[ "$(grep -c '^refused ' "$work/greedy/missing.txt")" = 7 ] || fail "dangerous files not refused"
! grep -rq SECRET "$work/greedy" || fail "refused file was captured"
! "$here/discover.sh" "$work/out" "$r" 2>/dev/null || fail "overwrote a capture"
ln -s /dev "$work/sneaky"
! "$here/discover.sh" "$work/sneaky/shm-x" "$r" 2>/dev/null || fail "wrote through a link into /dev"
bad() {
    cp -R "$r" "$work/bad"
    eval "$2"
    code=0
    "$here/discover.sh" "$work/bad-out" "$work/bad" >/dev/null 2>"$work/err" || code=$?
    [ "$code" = 3 ] && grep -q "$1" "$work/err" || fail "not reported: $1 ($code)"
    grep -qx 'exit-status 3' "$work/bad-out/provenance.txt" &&
        grep -qx 'completeness problems' "$work/bad-out/provenance.txt" || fail "provenance of: $1"
    ! grep -rq SECRET "$work/bad-out" || fail "secret captured: $1"
    rm -rf "${work:?}/bad" "${work:?}/bad-out"
}
b=$work/bad
bad "addresses are hidden" 'echo "00000000-00000000 : System RAM" >"$b/proc/iomem"'
bad "cut short" 'echo x >"$b/sys/devices/pci0/0000:01:00.0/config"'
bad "override Access Control" 'echo pcie_acs_override=downstream >"$b/proc/cmdline"'
bad "no DMAR table" 'rm "$b/sys/firmware/acpi/tables/DMAR"'
bad "are offline" 'echo 0-1,4-7 >"$b/$cpu/present"'
bad "which processors exist" 'rm "$b/$cpu/present"'
bad "unusual form" 'cp -R "$b/sys/devices/pci0/0000:01:00.0" "$b/$pci/10000:e1:00.0"'
bad "PCI configuration of a function is unreadable" 'rm "$b/sys/devices/pci0/0000:01:00.0/config"'
bad "does not answer" 'head -c 4096 /dev/zero | tr "\000" "\377" >"$b/sys/devices/pci0/0000:01:00.0/config"'
bad "extended PCI configuration is hidden" 'python3 -c "
c = bytearray(256); c[6] = 16; c[52] = 64; c[64] = 1; c[65] = 80; c[80] = 16
open(\"$b/sys/devices/pci0/0000:01:00.0/config\", \"wb\").write(c)"'
bad "no IOMMU groups" 'rm -r "$b/sys/kernel/iommu_groups"'
bad "has no IOMMU group" 'rm "$b/sys/devices/pci0/0000:01:00.0/iommu_group"'
bad "no PCI functions" 'rm "$b/$pci/0000:01:00.0"'
bad "no memory map" 'rm "$b/proc/iomem"'
bad "kernel options are unknown" 'rm "$b/proc/cmdline"'
bad "kernel options are quoted" "echo 'key=\"a SECRET7\" \"pci=config_acs=1\"' >\"\$b/proc/cmdline\""
bad "override Access Control" 'echo pcie-acs-override=downstream,multifunction >"$b/proc/cmdline"'
bad "override Access Control" 'echo pci=config_acs=1 >"$b/proc/cmdline"'
bad "no processor list" 'rm "$b/proc/cpuinfo"'
bad "core of a processor is unknown" 'rm "$b/$cpu/cpu0/topology/core_id"'
bad "unknown whether processors are offline" 'rm "$b/$cpu/offline"'
bad "can hide processors" 'echo nr_cpus=1 >"$b/proc/cmdline"'
bad "can hide processors" 'echo nosmp >"$b/proc/cmdline"'
bad "could not be copied" 'chmod 000 "$b/proc/interrupts"'
# Every tool that it depends on. Without one the checks would pass unseen.
mkdir "$work/few"
for tool in awk basename cat chmod cksum cut date dirname find grep head mkdir mv od readlink rm sed sort tr uname wc; do
    ln -s "$(command -v "$tool")" "$work/few/$tool"
done
for tool in awk od readlink; do
    rm "$work/few/$tool"
    code=0
    PATH=$work/few /bin/sh "$here/discover.sh" "$work/few-out" "$r" >/dev/null 2>"$work/err" || code=$?
    [ "$code" = 2 ] && grep -q "needs $tool" "$work/err" || fail "missing $tool not noticed ($code)"
    printf '#!/bin/sh\nexit 127\n' >"$work/few/$tool"
    chmod +x "$work/few/$tool"
    code=0
    PATH=$work/few /bin/sh "$here/discover.sh" "$work/few-out" "$r" >/dev/null 2>"$work/err" || code=$?
    [ "$code" = 3 ] || fail "broken $tool not noticed ($code)"
    [ "$tool" != awk ] || grep -q "PCI configuration could not be judged" "$work/err" || fail "PCI judged without awk"
    rm -rf "${work:?}/few-out" "$work/few/$tool"
    ln -s "$(command -v "$tool")" "$work/few/$tool"
done
bad "SMT state is unknown" 'rm "$b/$cpu/smt/control"'

# --- from a capture to an admission ---
# A server with two network cards on ports of their own.
m=$work/machine p=$m/sys/devices/pci0000:00
mkdir -p "$m/proc" "$m/$cpu/smt" "$m/$pci" "$m/sys/firmware/acpi/tables" \
    "$m/sys/devices/system/node/node0"
echo on >"$m/$cpu/smt/control"
echo 8-15 >"$m/$cpu/offline"
echo 0-7 >"$m/$cpu/present"
echo 0-7 >"$m/sys/devices/system/node/node0/cpulist"
echo 'root=/dev/sda' >"$m/proc/cmdline"
for n in 0 1 2 3 4 5 6 7; do
    mkdir -p "$m/$cpu/cpu$n/topology"
    echo 0 | tee "$m/$cpu/cpu$n/topology/physical_package_id" >"$m/$cpu/cpu$n/topology/die_id"
    echo $((n / 2)) >"$m/$cpu/cpu$n/topology/core_id"
    printf 'processor\t: %s\napicid\t\t: %s\nflags\t\t: vmx\nvmx flags\t: ept\n\n' $n $n
done >"$m/proc/cpuinfo"
cat >"$m/proc/iomem" <<'EOF'
00000000-00000fff : Reserved
00001000-0009ffff : System RAM
00100000-7fffffff : System RAM
  01000000-01ffffff : Kernel code
100000000-27fffffff : System RAM
EOF
group=1
for f in 0000:00:01.0 0000:00:02.0 0000:01:00.0 0000:02:00.0; do
    case $f in
    0000:01*) at=$p/0000:00:01.0/$f class=0x020000 ;;
    0000:02*) at=$p/0000:00:02.0/$f class=0x020000 ;;
    *) at=$p/$f class=0x060400 ;;
    esac
    mkdir -p "$at" "$m/sys/kernel/iommu_groups/$group/devices"
    echo $class >"$at/class"
    echo flr bus >"$at/reset_method"
    # Header type 1 and the buses behind it, for the two ports.
    python3 -c 'import sys
c = bytearray(4096)
if sys.argv[1].startswith("0000:00:"): c[0x0e] = 1; c[0x19] = c[0x1a] = int(sys.argv[1][8:10])
open(sys.argv[2], "wb").write(c)' $f "$at/config"
    ln -s "../../../devices/${at#"$m/sys/devices/"}" "$m/$pci/$f"
    ln -s "../../../kernel/iommu_groups/$group" "$at/iommu_group"
    ln -s "x/$f" "$m/sys/kernel/iommu_groups/$group/devices/$f"
    group=$((group + 1))
done
# One remapping unit for everything, and interrupt remapping.
python3 -c 'import struct, sys
unit = struct.pack("<HHBBHQ", 0, 16, 1, 0, 0, 0xfed90000)
table = b"DMAR" + struct.pack("<I", 48 + len(unit)) + bytes(28) + bytes([46, 1]) + bytes(10) + unit
table = table[:9] + bytes([-sum(table) % 256]) + table[10:]
open(sys.argv[1] + "/DMAR", "wb").write(table)' "$m/sys/firmware/acpi/tables"
mkdir -p "$m/sys/class/iommu/dmar0/intel-iommu"
echo fed90000 >"$m/sys/class/iommu/dmar0/intel-iommu/address"
echo f050da >"$m/sys/class/iommu/dmar0/intel-iommu/ecap"
# The tables and the map that repeat what Linux says, for the comparison.
python3 -c 'import struct, sys
def table(name, body):
    t = name + struct.pack("<I", 44 + len(body)) + bytes(36) + body
    return t[:9] + bytes([-sum(t) % 256]) + t[10:]
cpus = b"".join(struct.pack("<BBBBI", 0, 8, n, n, 1) for n in range(8))
open(sys.argv[1] + "/APIC", "wb").write(table(b"APIC", cpus))
open(sys.argv[1] + "/MCFG", "wb").write(table(b"MCFG", struct.pack("<QHBBI", 0xe0000000, 0, 0, 255, 0)))
' "$m/sys/firmware/acpi/tables"
entry=0
for range in "0x0 0x9ffff" "0x100000 0x7fffffff" "0x100000000 0x27fffffff"; do
    mkdir -p "$m/sys/firmware/memmap/$entry"
    echo "${range% *}" >"$m/sys/firmware/memmap/$entry/start"
    echo "${range#* }" >"$m/sys/firmware/memmap/$entry/end"
    echo "System RAM" >"$m/sys/firmware/memmap/$entry/type"
    entry=$((entry + 1))
done
for n in 0 1 2 3 4 5 6 7; do
    mkdir -p "$m/$cpu/cpu$n/cache/index3"
    echo 3 >"$m/$cpu/cpu$n/cache/index3/level"
    echo Unified >"$m/$cpu/cpu$n/cache/index3/type"
    echo 8192K >"$m/$cpu/cpu$n/cache/index3/size"
    echo 0-7 >"$m/$cpu/cpu$n/cache/index3/shared_cpu_list"
done
"$here/discover.sh" "$work/server" "$m" >/dev/null 2>"$work/err" || fail "server refused: $(cat "$work/err")"
"$ctl" extract "$work/server" >"$work/server.facts" || fail "extract"
# Two captures of one boot, and a legacy one that is read only when asked.
"$here/discover.sh" "$work/server-2" "$m" >/dev/null 2>&1 || fail "second capture"
"$ctl" provenance "$work/server" "$work/server-2" >"$work/prov" || fail "provenance"
grep -qx 'same-boot unknown' "$work/prov" && grep -qx 'same-discovery-script yes' "$work/prov" || fail "provenance: $(cat "$work/prov")"
grep -qx 'exit-status 0' "$work/prov" || fail "provenance exit"
"$ctl" extract "$work/server-2" | cmp -s - "$work/server.facts" || fail "two captures of one boot differ"

# A test that changes a capture has to seal it again, as the script does.
seal() {
    (cd "$1" && rm -f manifest.txt && find . -type f ! -name manifest.txt | sed 's|^\./||' |
        while read -r f; do cksum "$f"; done >"$work/sums" && mv "$work/sums" manifest.txt)
}
echo >>"$work/server/links.txt"
! "$ctl" extract "$work/server" >/dev/null 2>"$work/err" || fail "damaged capture accepted"
grep -q E_CAPTURE_DAMAGED "$work/err" || fail "damage not named"
seal "$work/server"
"$ctl" extract "$work/server" >"$work/again.facts" && cmp -s "$work/server.facts" "$work/again.facts" || fail "sealed again"
cp -R "$work/server" "$work/legacy"
rm "$work/legacy/provenance.txt"
echo "openpar-linux-capture 1" >"$work/legacy/format.txt"
seal "$work/legacy"
! "$ctl" extract "$work/legacy" >/dev/null 2>"$work/err" && grep -q E_CAPTURE_LEGACY "$work/err" || fail "legacy read silently"
"$ctl" extract --legacy-capture "$work/legacy" >"$work/legacy.facts" || fail "legacy refused"
grep -qx 'x-provenance schema=1 legacy=yes recorded=nothing' "$work/legacy.facts" || fail "legacy not marked"
"$ctl" provenance "$work/legacy" | grep -q '^schema 1: legacy capture' || fail "legacy provenance"
"$ctl" import "$work/server.facts" synthetic-server >"$work/server.inv" || fail "import"
[ "$(grep -c '^check .* result=agrees$' "$work/server.facts")" = 3 ] || fail "not compared: $(grep '^check' "$work/server.facts")"
fixtures=$here/../fixtures
sed 's/0000:03:00.0/0000:01:00.0/; s/0000:04:00.0/0000:02:00.0/' "$fixtures/plan/two-nics.plan" >"$work/nics.plan"
"$ctl" admit "$work/server.inv" "$work/nics.plan" "$fixtures/profile/model-server.profile" >"$work/admitted" ||
    fail "admission: $(cat "$work/admitted")"
grep -q '^Admitted for simulation only' "$work/admitted" || fail "no admission"
grep -q '^shared cache level=3 .*by=partition:1,partition:2$' "$work/admitted" || fail "shared cache not shown"
"$ctl" resolve "$work/server.inv" "$work/nics.plan" >"$work/server.resolved" || fail "resolve"
"$ctl" verify "$work/server.inv" "$work/server.resolved" "$work/nics.plan" >/dev/null || fail "verify"
! "$ctl" --work 20 verify "$work/server.inv" "$work/server.resolved" >"$work/tired" 2>&1 || fail "passed without work"
grep -q '^Rejected: E_BUDGET_EXHAUSTED' "$work/tired" || fail "no word about the budget"
# At no budget may a good plan be called altered.
for steps in 100 300 1000 3000 10000 30000; do
    "$ctl" --work $steps verify "$work/server.inv" "$work/server.resolved" "$work/nics.plan" >"$work/tired" 2>&1 || true
    ! grep -q E_PLAN_ALTERED "$work/tired" || fail "blamed the plan at $steps steps"
done
# Real cards have an interrupt pin. Where it leads is not in these files, so
# somebody has to state that the cards share no line.
for f in 0000:01:00.0 0000:02:00.0; do
    printf '\001' | dd of="$work/server/files/$pci/$f/config" bs=1 seek=61 conv=notrunc 2>/dev/null
done
seal "$work/server"
"$ctl" extract "$work/server" >"$work/pin.facts" && "$ctl" import "$work/pin.facts" synthetic-server >"$work/pin.inv"
admit_pin() { "$ctl" admit "$work/pin.inv" "$work/nics.plan" "$fixtures/profile/model-server.profile" >"$work/pin" 2>&1; }
! admit_pin || fail "unknown line admitted"
grep -q 'E_DOMAIN_UNKNOWN.*kind=interrupt' "$work/pin" || fail "pin: $(cat "$work/pin")"
for f in 0000:01:00.0 0000:02:00.0; do
    echo "domain kind=interrupt name=own-$f member=device:$f basis=reported" >>"$work/pin.facts"
done
"$ctl" import "$work/pin.facts" synthetic-server >"$work/pin.inv"
admit_pin || fail "stated lines: $(cat "$work/pin")"
for f in 0000:01:00.0 0000:02:00.0; do
    printf '\000' | dd of="$work/server/files/$pci/$f/config" bs=1 seek=61 conv=notrunc 2>/dev/null
done
# An interrupted capture must not look finished.
sed 's/^# Judge the content.*/kill -9 $$/' "$here/discover.sh" >"$work/cut.sh"
sh "$work/cut.sh" "$work/cut" "$m" >/dev/null 2>&1 || true
! "$ctl" extract "$work/cut" >/dev/null 2>&1 || fail "interrupted capture looks complete"
grep -q "did not finish" "$work/cut/problems.txt" || fail "interruption not noted"
# The next boot numbers its groups differently, which is not drift. Then the
# two cards fall into one group, which is.
sed 's/iommu_groups\/\([0-9]\)$/iommu_groups\/1\1/' "$work/server/links.txt" >"$work/links"
! cmp -s "$work/links" "$work/server/links.txt" || fail "groups not renumbered"
cp "$work/links" "$work/server/links.txt"
seal "$work/server"
"$ctl" extract "$work/server" >"$work/b.facts" && "$ctl" import "$work/b.facts" synthetic-server >"$work/b.inv"
cmp -s "$work/server.inv" "$work/b.inv" || fail "group numbers show in the inventory"
sed 's/iommu_groups\/14$/iommu_groups\/13/' "$work/links" >"$work/server/links.txt"
seal "$work/server"
"$ctl" extract "$work/server" >"$work/c.facts" && "$ctl" import "$work/c.facts" synthetic-server >"$work/c.inv"
! "$ctl" verify "$work/c.inv" "$work/server.resolved" >"$work/drift" 2>&1 || fail "drift accepted"
grep -q E_INVENTORY_DRIFT "$work/drift" && grep -q 'E_DOMAIN_SPLIT.*kind=dma' "$work/drift" || fail "drift: $(cat "$work/drift")"
! "$ctl" extract "$work/out" >/dev/null 2>&1 || fail "extracted from a broken table"

# --- verification tooling ---
pick() { python3 -I "$here/ci/affected.py" --files "$@" | tr '\n' ' '; }
case "$(pick docs/architecture/overview.md README.md)" in "scope docs packages none faults none kani no ") ;; *) fail "docs only: $(pick docs/architecture/overview.md)" ;; esac
case "$(pick Cargo.toml)" in "scope all packages all faults all kani yes ") ;; *) fail "unknown impact must select all" ;; esac
case "$(pick some/new/file.txt)" in "scope all "*) ;; *) fail "an unclassified file must select all" ;; esac
case "$(pick docs/specifications/resource-model.md)" in *"faults all"*) ;; *) fail "resource-model.md is read by tests" ;; esac
case "$(pick crates/core/src/extent.rs)" in *"openparctl"*"crates/core/src/plan.rs"*"kani yes ") ;; *) fail "core change: $(pick crates/core/src/extent.rs)" ;; esac
case "$(pick tools/discover.sh)" in *"faults tools/discover.sh tools/heartbeat.py "*) ;; *) fail "tool change: $(pick tools/discover.sh)" ;; esac
python3 -I "$here/ci/kani-parts.py" --check >/dev/null || fail "kani parts"
mkdir -p "$work/kp/tools/ci" "$work/kp/crates/core/verify"
cp "$here/ci/kani-parts.py" "$work/kp/tools/ci/"
cp "$here"/../crates/core/verify/*.rs "$work/kp/crates/core/verify/"
grep -v 'verify_extent::half_open' "$here/../crates/core/verify/parts.txt" >"$work/kp/crates/core/verify/parts.txt"
! python3 -I "$work/kp/tools/ci/kani-parts.py" --check 2>/dev/null || fail "a harness in no part was accepted"
cat "$here/../crates/core/verify/parts.txt" >"$work/kp/crates/core/verify/parts.txt"
echo verify_extent::half_open >>"$work/kp/crates/core/verify/parts.txt"
! python3 -I "$work/kp/tools/ci/kani-parts.py" --check 2>/dev/null || fail "a harness in two parts was accepted"
python3 - "$here" <<'PY' || fail "fault parts"
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "faults"))
sys.dont_write_bytecode = True
import importlib.util
spec = importlib.util.spec_from_file_location("run", os.path.join(sys.argv[1], "faults", "run.py"))
run = importlib.util.module_from_spec(spec); spec.loader.exec_module(run)
chosen = list(enumerate(run.FAULTS, 1))
times = os.path.join(sys.argv[1], "faults", "times.txt")
for path in (None, times):
    a, b = run.balance(chosen, 10, path), run.balance(chosen, 10, path)
    assert a == b, "the cut depends on nothing else"
    assert sorted(a) == [n for n, _ in chosen] and set(a.values()) <= set(range(10)), "each fault once"
PY

# --- heartbeat.py ---
# The accounting is checked in virtual time: a scripted socket and clock, so
# that how busy this machine is cannot change a result. A few checks after
# that use the real clock and loopback. They first measure how late this
# machine wakes a sleeping process; if it is too late for their limits, they
# stop with exit 4, INCONCLUSIVE, which tools/faults/run.py never counts as a
# fault being noticed.
busy() {
    python3 -c 'import time
worst = 0
for _ in range(20):
    t = time.monotonic(); time.sleep(0.01); worst = max(worst, time.monotonic() - t - 0.01)
raise SystemExit(worst > 0.1)' || { echo "INCONCLUSIVE: this machine wakes processes too late for real-clock checks" >&2; exit 4; }
}
heartbeat() {
    [ "$1" != 4 ] || { echo "INCONCLUSIVE: this machine wakes processes too late for real-clock checks" >&2; exit 4; }
    fail "heartbeat accounting"
}
python3 - "$here" <<'PY' || heartbeat $?
import os, socket, struct, subprocess, sys, time, zlib
sys.path.insert(0, sys.argv[1])
sys.dont_write_bytecode = True
import heartbeat as h
tool = os.path.join(sys.argv[1], "heartbeat.py")

def packet(sender, n, count, boot=b"b" * 16):
    body = h.LAYOUT.pack(h.MAGIC, boot, sender, n, count)
    return body + struct.pack("!I", zlib.crc32(body))

class Virtual:
    """A monotonic clock and a socket module in virtual time. Packets arrive
    when the script says; a receive that would wait past the next one returns
    it at its time, otherwise it times out after exactly its timeout."""
    timeout = socket.timeout
    AF_INET, SOCK_DGRAM = socket.AF_INET, socket.SOCK_DGRAM

    def __init__(self, script):
        self.now, self.script, self.wait = 1000.0, list(script), None

    def clock(self):
        return self.now

    def socket(self, *_):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def bind(self, _):
        pass

    def settimeout(self, seconds):
        self.wait = seconds

    def recvfrom(self, _):
        if self.script and self.script[0][0] <= self.now + self.wait:
            at, data = self.script.pop(0)
            self.now = max(self.now, at)
            return data, ("127.0.0.1", 1)
        self.now += self.wait
        raise socket.timeout()


def run(packets, *options, seconds=0.9):
    """As if the observer started, and 0.45 s later the packets came, 0.5 ms
    apart; a number is a pause of that many seconds."""
    start = 1000.0
    at, script = start + 0.45, []
    for data in packets:
        if isinstance(data, float):
            at += data
            continue
        script.append((at, data))
        at += 0.0005
    world = Virtual(script)
    p = h.parser()
    args = h.check(p, p.parse_args(["observe", "1", "--seconds", str(seconds), "--gap-ms", "600",
                                    *options]))
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = h.observe(args, clock=world.clock, suspended=lambda: 0.0, sockets=world)
    return code, dict(w.split("=") for w in text.getvalue().split() if "=" in w)

done = ["--seconds", "5", "--until-complete", "0"]
A, B = b"A" * 8, b"B" * 8
def stream(sender, numbers, count, **k): return [packet(sender, n, count, **k) for n in numbers]
def check(name, packets, code, options=(), **want):
    got_code, got = run(packets, *options)
    bad = {k: (got.get(k), str(v)) for k, v in want.items() if got.get(k) != str(v)}
    if got_code != code or bad:
        sys.exit(f"{name}: exit {got_code}, wrong {bad}, all {got}")

check("clean", stream(A, range(50), 50), 0, seen=50, missing=0, senders=1)
check("head lost", stream(A, range(10, 50), 50), 1, missing=10)
check("tail lost", stream(A, range(50), 100), 1, missing=50)
check("middle lost", stream(A, [0, 1, 4, 5], 6), 1, missing=2)
check("reordered first", stream(A, [1, 0, 2], 3), 0, missing=0, duplicates=0, reordered=1)
check("duplicate", stream(A, [0, 1, 1, 2], 3), 1, duplicates=1)
two = stream(A, range(20), 20) + stream(B, range(5, 20), 20)
once = ["--expect-restarts", "1"]
check("restart, head lost", two, 1, once, missing=5, senders=2)
late = stream(A, range(19), 20) + stream(B, range(10), 20) + stream(A, [19], 20) + stream(B, range(10, 20), 20)
check("late packet of old sender", late, 0, once, missing=0, senders=2, restarts=1, reboots=0)
check("unexpected restart", stream(A, range(5), 5) + stream(B, range(5), 5), 1, missing=0)
boots = stream(A, range(5), 5) + stream(B, range(5), 5, boot=b"c" * 16)
check("reboot", boots, 0, ["--expect-reboots", "1"], reboots=1)
check("reboot instead of a restart", boots, 1, once, reboots=1, restarts=0)
check("restart instead of a reboot", two, 1, ["--expect-reboots", "1"])
nameless = stream(A, range(5), 5, boot=bytes(16)) + stream(B, range(5), 5, boot=bytes(16))
check("no boot identifier", nameless, 1, once, reboots="unknown")
check("damage", stream(A, range(5), 5) + [b"x" * 48], 1, damaged=1)
flipped = bytearray(packet(A, 4, 5))
flipped[20] ^= 1  # in the name of the sender, which only the checksum protects
check("flipped bit", stream(A, range(5), 5) + [bytes(flipped)], 1, damaged=1, missing=0, senders=1)
check("huge jump", stream(A, [0, 2**31], 2**32), 1, seen=2)
check("wrong peer", stream(A, range(5), 5), 1, ["--peer", "192.0.2.1"], foreign=5, seen=0)
slow = stream(A, range(5), 5) + [0.5] + stream(B, range(5), 5, boot=b"c" * 16)
reboot = ["--expect-reboots", "1", "--gap-ms", "250", "--switch-ms", "2000", *done]
check("slow reboot", slow, 0, reboot, reboots=1, gaps=0)
check("too slow", slow, 1, ["--expect-reboots", "1", "--gap-ms", "250", *done], gaps=1)
stuck = stream(A, range(5), 5) + stream(B, range(3), 6, boot=b"c" * 16) + [0.5] + stream(B, range(3, 6), 6, boot=b"c" * 16)
check("stall after a reboot", stuck, 1, reboot, reboots=1, gaps=1)
check("silence", [], 1, seen=0, gaps=1)
# A number sends a pause of that many seconds.
check("finished early", stream(A, range(5), 5), 1, ["--gap-ms", "200"], missing=0, gaps=1)
check("until complete", stream(A, range(5), 5) + [0.4], 0, ["--gap-ms", "200", *done], gaps=0)
check("complete but short", stream(A, range(5), 5), 1, ["--until-complete", "0.5"], missing=0)
check("gap between", stream(A, range(5), 9) + [0.7] + stream(A, range(5, 9), 9), 1, done, missing=0, gaps=1)
check("very late packet", stream(A, [0, 2], 3) + [0.35] + stream(A, [1], 3), 1,
      ["--gap-ms", "250", *done], late=1, reordered=1)
both = stream(A, range(3), 6) + stream(B, range(3), 6) + [0.3] + stream(A, range(3, 6), 6) + stream(B, range(3, 6), 6)
check("two at once", both, 1, ["--gap-ms", "250", *once, *done], missing=0, overlapping=3)
# Two senders at once and nothing else wrong.
mixed = stream(A, range(2), 3) + stream(B, [0], 3) + [0.25] + stream(B, [1], 3) + [0.25] + stream(A, [2], 3) + stream(B, [2], 3)
check("only overlapping", mixed, 1, ["--gap-ms", "450", *once, *done], missing=0, overlapping=1,
      gaps=0, late=0, observer_stalls=0)
# A packet from elsewhere and nothing else wrong. Loopback has one address, so
# this one runs here with a socket that only pretends.
import contextlib, io, types
class Pretend:
    def __init__(self, *_): self.left = [(d, "127.0.0.1") for d in stream(A, range(5), 5)]
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def bind(self, _): pass
    def settimeout(self, seconds): pass
    def recvfrom(self, _):
        data, address = self.left.pop(0)
        return data, (address, 1)
class Mixed(Pretend):
    def __init__(self, *_):
        super().__init__()
        self.left.insert(2, (b"x", "192.0.2.1"))
for kind, code in (Pretend, 0), (Mixed, 1):
    h.socket = types.SimpleNamespace(socket=kind, AF_INET=0, SOCK_DGRAM=0, timeout=socket.timeout)
    asked = types.SimpleNamespace(seconds=5, gap_ms=600, switch_ms=None, csv=None, bind="", port=1,
        peer="127.0.0.1", until_complete=0, expect_restarts=0, expect_reboots=0, start_within=5)
    with contextlib.redirect_stdout(io.StringIO()) as text:
        got = h.observe(asked)
    if got != code or f"foreign={code} " not in text.getvalue():
        sys.exit(f"foreign packet: {got} {text.getvalue()}")
check("late start", [0.3] + stream(A, range(5), 5), 1, ["--start-within", "0.2", *done], missing=0)
for wrong in (["--gap-ms", "nan"], ["--gap-ms", "3000"], ["--gap-ms", "0"], ["--bind", "0.0.0.0"]):
    p = subprocess.run([sys.executable, tool, "observe", "1", "--seconds", "3", *wrong], capture_output=True)
    if p.returncode != 2:
        sys.exit(f"accepted {wrong}")
for wrong in ("nan", "-5", "0"):
    p = subprocess.run([sys.executable, tool, "send", "127.0.0.1", "1", "--interval-ms", wrong], capture_output=True)
    if p.returncode != 2:
        sys.exit(f"accepted interval {wrong}")
# From here on, the real clock: a stopped observer must notice that it was
# stopped. Only on a machine that wakes processes in time.
worst = 0
for _ in range(20):
    t = time.monotonic(); time.sleep(0.01); worst = max(worst, time.monotonic() - t - 0.01)
def busy():
    worst = 0
    for _ in range(20):
        t = time.monotonic(); time.sleep(0.01); worst = max(worst, time.monotonic() - t - 0.01)
    return worst > 0.1
if worst > 0.1 or busy():
    sys.exit(4)
# An observer that did not run for a while cannot vouch for the window.
import signal
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
# The stall (1.4 s) is well above the 1 s that counts as one and well below
# the 2 s that counts as a gap, so that it is the only thing wrong.
p = subprocess.Popen([sys.executable, tool, "observe", str(port), "--gap-ms", "2000", *done],
                     stdout=subprocess.PIPE, text=True)
time.sleep(0.5)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    for n in range(40):
        if n == 10:
            p.send_signal(signal.SIGSTOP)
            time.sleep(1.4)
            p.send_signal(signal.SIGCONT)
        s.sendto(packet(A, n, 40), ("127.0.0.1", port))
        time.sleep(0.02)
text = p.communicate()[0]
others = ("missing=0 ", "duplicates=0 ", "late=0 ", "gaps=0 ", "overlapping=0 ")
if p.returncode != 1 or "observer_stalls=1 " not in text or not all(o in text for o in others):
    # A machine that became busy meanwhile says nothing about the observer.
    sys.exit(4 if busy() else f"stalled observer: {text}")
PY
busy
# On a failure, first ask whether the machine was too busy to judge.
real() { busy; fail "$1"; }
port=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 "$here/heartbeat.py" observe $port --seconds 9 --gap-ms 1500 --until-complete 0.3 >"$work/seen" &
observer=$!
sleep 1
python3 "$here/heartbeat.py" send 127.0.0.1 $port --interval-ms 5 --count 100 >/dev/null
wait $observer || real "real sender: $(cat "$work/seen")"
# A sender that dies early must not look clean.
python3 "$here/heartbeat.py" observe $port --seconds 3 --gap-ms 1500 --csv "$work/gaps.csv" >"$work/seen" &
observer=$!
sleep 0.5
python3 "$here/heartbeat.py" send 127.0.0.1 $port --interval-ms 5 --count 100000 >/dev/null 2>&1 &
sender=$!
sleep 0.5
kill $sender
! wait $observer || real "a dead sender passed"
grep -q ',until-end$' "$work/gaps.csv" || real "final silence not in the CSV"
echo "tools: ok"
