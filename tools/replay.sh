#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Replays every synthetic capture through the command line and lists a hash of
# each output. The list has to be the same on every host, with every compiler
# and at every optimization level.
#
# usage: tools/replay.sh OPENPARCTL           compares with fixtures/golden/replay.txt
#        tools/replay.sh OPENPARCTL --write   prints the list, to be reviewed
set -eu
[ $# -ge 1 ] && [ -x "$1" ] || { sed -n '3,/^[^#]/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
ctl=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")/../fixtures"
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
# The order of names depends on the language of the system otherwise.
LC_ALL=C
export LC_ALL
hash() { "$ctl" identify "$1" | head -n 1 | cut -d' ' -f2; }
# Decisions name the policy, which has a digest of the sources, so they change
# with each of them. fixtures/golden/policy.txt pins that. Here those lines go.
steady() { grep -Ev 'identity (policy|admission) |(policy|decision) sha256:' || true; }
# Runs twice, because a result that changes between runs is worse than a wrong one.
step() {
    name=$1
    shift
    filter=cat
    case $name in verdict/* | decide/* | revalidate/*) filter=steady ;; esac
    for run in 1 2; do
        code=0
        "$ctl" --json "$@" >"$work/all" || code=$?
        $filter <"$work/all" >"$work/$run"
        echo "exit $code" >>"$work/$run"
    done
    cmp -s "$work/1" "$work/2" || { echo "FAIL: $name is not deterministic" >&2; exit 1; }
    echo "$name $(hash "$work/1")"
}
all() {
    for facts in capture/*.facts; do
        capture=$(basename "$facts" .facts)
        step "import/$capture" import "$facts" synthetic-server
        # Construction 3, as records that name it need it: the same bytes as
        # before construction 4, for the same facts.
        step "construction3/$capture" import --construction 3 "$facts" synthetic-server
        "$ctl" import "$facts" synthetic-server >"$work/inv" 2>/dev/null || continue
        step "identity/$capture" identify "$work/inv"
        # Format 2, as records of construction 2 need it, and compared with
        # format 3: never comparable, whatever the content.
        step "legacy/$capture" import --legacy-inventory "$facts" synthetic-server
        if "$ctl" import --legacy-inventory "$facts" synthetic-server >"$work/legacy" 2>/dev/null; then
            step "diff/$capture/legacy" diff "$work/legacy" "$work/inv"
        fi
        step "diff/$capture/same" diff "$work/inv" "$work/inv"
        step "assess/$capture" assess "$work/inv"
        # These captures state no completeness: what placement on them gave
        # before completeness was recorded is reproduced under legacy
        # completeness, asked for explicitly. Without it
        # placement is refused, which "strict" records.
        step "strict/$capture" simulate "$work/inv" plan/two-nics.plan
        legacy=--legacy-completeness
        for plan in plan/two-nics.plan plan/kinds.plan plan/numa.plan; do
            step "simulate/$capture/$(basename "$plan" .plan)" $legacy simulate "$work/inv" "$plan"
            step "resolve/$capture/$(basename "$plan" .plan)" $legacy resolve "$work/inv" "$plan"
        done
        step "verdict/$capture" $legacy admit "$work/inv" plan/two-nics.plan profile/model-server.profile
        step "canonical/$capture" canonical "$work/inv"
        step "rehearse/$capture" $legacy rehearse "$work/inv" plan/two-nics.plan
        "$ctl" $legacy resolve "$work/inv" plan/two-nics.plan >"$work/plan" 2>/dev/null || continue
        step "verify/$capture" $legacy verify "$work/inv" "$work/plan" plan/two-nics.plan
        step "decide/$capture" $legacy decide "$work/inv" plan/two-nics.plan profile/model-server.profile
        "$ctl" $legacy decide "$work/inv" plan/two-nics.plan profile/model-server.profile \
            >"$work/decision" 2>/dev/null || continue
        step "revalidate/$capture" $legacy revalidate "$work/decision" "$work/inv" plan/two-nics.plan \
            profile/model-server.profile
    done
    "$ctl" import capture/drift-before.facts synthetic-server >"$work/a"
    "$ctl" import capture/drift-after.facts synthetic-server >"$work/b"
    step "diff/drift" diff "$work/a" "$work/b"
}
all >"$work/list"
# Every command in the usage text is replayed here, or tested where named, so
# that a change in what users see cannot pass unnoticed.
elsewhere="extract provenance"  # need a capture directory, tools/test.sh
"$ctl" >/dev/null 2>"$work/usage" || true
for command in $(awk '/^    [a-z]+ [A-Z[]/ { print $1 }' "$work/usage"); do
    case $command in identify) seen=identity ;; admit) seen=verdict ;; *) seen=$command ;; esac
    case " $elsewhere " in *" $command "*) continue ;; esac
    grep -q "^$seen/" "$work/list" || { echo "FAIL: $command is not replayed" >&2; exit 1; }
done
if [ "${2:-}" = --write ]; then
    cat "$work/list"
elif diff golden/replay.txt "$work/list" >&2; then
    echo "replay: ok, $(wc -l <"$work/list" | tr -d ' ') results"
else
    echo "FAIL: results differ from fixtures/golden/replay.txt" >&2
    exit 1
fi
