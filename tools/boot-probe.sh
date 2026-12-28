#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Boots the UEFI probe under QEMU TCG with OVMF and checks its serial output
# and the facts that it wrote. Software emulation only. A pass says that the
# probe ran as a UEFI program, discovered, wrote its facts to the evidence
# volume and returned to firmware. It says nothing about VMX, VT-d, isolation
# or any physical machine.
#
# usage: tools/boot-probe.sh PROBE.efi LOGFILE
# LOGFILE gets the probe's part of the serial output, without the stack
# measurement, which firmware interrupts can change; LOGFILE.facts the facts.
# Set OVMF_CODE and OVMF_VARS if the firmware is not beside QEMU's other data.
# The run itself is tools/uefi/run.py, configuration minimal.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 PROBE.efi LOGFILE" >&2; exit 2; }
probe=$1 log=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
python3 -I "$here/uefi/run.py" "$probe" "$work" minimal
grep -qx 'result VALID' "$work/minimal/run.txt" || { echo "FAIL: the run was not valid" >&2; exit 1; }
# The firmware console adds control codes and carriage returns.
tr -d '\r' <"$work/minimal/serial.log" |
    sed -n '/^OPENPAR PROBE 2/,/^budget stack/p' | grep -v '^budget stack' >"$log"
cp "$work/minimal/FACTS.TXT" "$log.facts"
cat "$log"
grep -q '^OPENPAR PROBE RESULT PASS' "$log" || { echo "FAIL: no passing verdict in $log" >&2; exit 1; }
