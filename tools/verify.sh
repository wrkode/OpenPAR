#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Verification in four tiers. Each tier includes the one before it.
#
#   tools/verify.sh fast       while working: under 15 s
#   tools/verify.sh standard   before a pull request: what regular CI runs, without
#                              its emulated boots and the sign-off check
#   tools/verify.sh extended   when a feature is done
#   tools/verify.sh full       before a release or a merge that needs it
#   tools/verify.sh workstation the Kani proofs that do not fit a hosted runner
#
# fast      formatting, the static checks that take seconds (fault anchors, Kani
#           parts, links), Clippy, and the tests of the packages that changes
#           touch, with their dependents. Changes are counted against the merge
#           base with origin/main (or BASE=REV): commits since, staged,
#           unstaged and untracked files. No change: no tests, and it says so.
#           Unknown changes test everything. fast --all tests everything.
# standard  tools/pre-push.sh: a clean working copy; every test, the no_std and
#           UEFI builds, replay and the host tools, with stable and with 1.85.0;
#           an optimized replay.
# extended  standard, then the faults that the changes since the merge base
#           with origin/main can affect (tools/ci/affected.py decides, by fixed
#           rules; unknown impact selects all of them), and Kani for changes of
#           the core or the models if cargo kani is installed. Set BASE=REV to compare with
#           another revision.
# full      standard, then all faults, all Kani harnesses if cargo kani is
#           installed (the core's and the models'), the reproducible probe
#           built twice, and the benchmarks.
#           The authoritative full verification is .github/workflows/full.yml,
#           which also compares the probe across Linux and macOS.
# workstation
#           the Kani parts marked (workstation) in crates/*/verify/parts.txt,
#           one harness at a time, on a clean working copy. Needed when a crate
#           with such parts, its proofs, their assumptions or Kani change, and
#           for a full verification. Each result names the commit, the crate
#           and its tree, the digests of its proof files, Kani and CBMC, the
#           seconds and the peak memory. RECORD=FILE appends the records there.
#           Needs about 17 GB of memory and cargo kani 0.68.0.
#
# JOBS=N sets the number of faults at once (default: half the processors).
# Fault results and logs go to a temporary directory, which is named.
set -eu
cd "$(dirname "$0")/.."
tier=${1:-}
start=$(date +%s)
say() { echo "verify: $*"; }
took() { say "$tier passed in $(($(date +%s) - start)) s"; }
cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
jobs=${JOBS:-$((cpus / 2 > 0 ? cpus / 2 : 1))}

fast() {
    cargo fmt --all -- --check
    python3 -I tools/faults/run.py --anchors
    python3 -I tools/ci/kani-parts.py --check
    python3 -I tools/check-links.py
    cargo clippy --workspace --all-targets --locked --quiet -- -D warnings
    # Changes against the baseline: commits since it, staged, unstaged, and
    # untracked files that Git does not ignore.
    base=${BASE:-$(git merge-base HEAD origin/main 2>/dev/null || true)}
    if [ "${1:-}" = --all ]; then
        packages=all
        why="--all"
    elif [ -z "$base" ]; then
        packages=all
        why="no baseline (no origin/main and no BASE), so everything"
    else
        files=$( (git diff --name-only "$base"; git ls-files --others --exclude-standard) | sort -u)
        if [ -z "$files" ]; then
            packages=none
            why="no change against $(git rev-parse --short "$base"): nothing to test. Use fast --all to test everything"
        else
            # shellcheck disable=SC2086
            packages=$(python3 -I tools/ci/affected.py --files $files | awk '$1 == "packages" { $1 = ""; sub(/^ /, ""); print }')
            why="$(echo "$files" | wc -l | tr -d ' ') changed files against $(git rev-parse --short "$base"): $packages"
        fi
    fi
    say "tests: $why"
    case " $packages " in
    *" none "*) say "no tests run" ;;
    *" all "*) cargo test --workspace --locked --quiet ;;
    *)
        args=
        for p in $packages; do args="$args -p $p"; done
        # shellcheck disable=SC2086
        cargo test --locked --quiet $args ;;
    esac
}

faults() {
    scratch=$(mktemp -d)
    say "faults ($1), results in $scratch"
    if [ "$1" = all ]; then
        python3 -I tools/faults/run.py "$scratch" --jobs "$jobs"
    else
        # shellcheck disable=SC2086
        python3 -I tools/faults/run.py "$scratch" --jobs "$jobs" $1
    fi
}

workstation() {
    cargo kani --version >/dev/null 2>&1 || { echo "FAIL: cargo kani is not installed" >&2; exit 1; }
    [ -z "$(git status --porcelain)" ] || { echo "FAIL: commit or remove changes first, a result names a commit" >&2; exit 1; }
    record=${RECORD:-/dev/null}
    versions=$(cd crates/core && cargo kani --version 2>/dev/null | tr '\n' ' ')
    cbmc=$(ls -d "$HOME"/.kani/kani-* 2>/dev/null | head -n 1)
    cbmc=$("$cbmc/bin/cbmc" --version 2>/dev/null || echo unknown)
    # An empty list would pass without proving anything.
    list=$(python3 -I tools/ci/kani-parts.py --workstation-dirs)
    [ -n "$list" ] || { echo "FAIL: no workstation harnesses found" >&2; exit 1; }
    printf '%s\n' "$list" | while read -r dir h; do
        proofs=$(cat "$dir"/verify/*.rs "$dir"/verify/parts.txt | shasum -a 256 | cut -c1-64)
        log=$(mktemp)
        began=$(date +%s)
        if [ "$(uname -s)" = Darwin ]; then timer="-l"; else timer="-v"; fi
        set +e
        (cd "$dir" && /usr/bin/time $timer cargo kani --output-format terse --exact --harness "$h") >"$log" 2>&1
        set -e
        # Verified, and every kani::cover! satisfied (the reason goes to the log).
        if grep -qx "Complete - 1 successfully verified harnesses, 0 failures, 1 total." "$log" &&
            python3 -I tools/ci/kani-covers.py "$log" >/dev/null 2>>"$log"; then result=verified; else result=FAILED; fi
        peak=$(awk '/maximum resident set size/ {print $1} /Maximum resident set size/ {print $NF * 1024}' "$log" | head -n 1)
        {
            echo "harness $h"
            echo "result $result"
            echo "commit $(git rev-parse HEAD)"
            echo "crate $dir"
            echo "tree $(git rev-parse "HEAD:$dir")"
            echo "proofs sha256:$proofs"
            echo "kani $versions"
            echo "cbmc $cbmc"
            echo "host $(uname -sm)"
            echo "seconds $(($(date +%s) - began))"
            echo "peak-bytes ${peak:-unknown}"
            echo
        } | tee -a "$record"
        [ "$result" = verified ] || { cat "$log" >&2; echo "FAIL: $h" >&2; exit 1; }
        rm -f "$log"
    done
}

kani() {
    if ! cargo kani --version >/dev/null 2>&1; then
        say "SKIPPED Kani: cargo kani is not installed. full.yml runs the hosted parts;" \
            "the workstation parts are then missing, see tools/verify.sh workstation"
        return 0
    fi
    for part in $(python3 -I tools/ci/kani-parts.py | python3 -I -c 'import json,sys; print(" ".join(p["part"] for p in json.load(sys.stdin)))'); do
        harnesses=$(python3 -I tools/ci/kani-parts.py | python3 -I -c "import json,sys; print(next(p['harnesses'] for p in json.load(sys.stdin) if p['part'] == '$part'))")
        dir=$(python3 -I tools/ci/kani-parts.py | python3 -I -c "import json,sys; print(next(p['dir'] for p in json.load(sys.stdin) if p['part'] == '$part'))")
        args=
        n=0
        for h in $harnesses; do args="$args --harness $h"; n=$((n + 1)); done
        log=$(mktemp)
        # shellcheck disable=SC2086
        (cd "$dir" && cargo kani --output-format terse --exact $args) | tee /dev/stderr >"$log"
        # Every harness verified, and every kani::cover! satisfied.
        { grep -qx "Complete - $n successfully verified harnesses, 0 failures, $n total." "$log" &&
            python3 -I tools/ci/kani-covers.py "$log"; } ||
            { echo "FAIL: Kani part $part, output in $log" >&2; exit 1; }
        rm -f "$log"
    done
}

case "$tier" in
fast)
    fast "${2:-}"
    ;;
standard)
    tools/pre-push.sh
    ;;
extended)
    tools/verify.sh standard
    base=${BASE:-}
    if [ -n "$base" ]; then set -- --base "$base"; else set --; fi
    selected=$(python3 -I tools/ci/affected.py "$@" | awk '$1 == "faults" { $1 = ""; sub(/^ /, ""); print }')
    kani=$(python3 -I tools/ci/affected.py "$@" | awk '$1 == "kani" { print $2 }')
    case "$selected" in
    none) say "no faults are affected" ;;
    *) faults "$selected" ;;
    esac
    [ "$kani" != yes ] || kani
    ;;
workstation)
    workstation
    ;;
full)
    tools/verify.sh standard
    faults all
    kani
    workstation
    first=$(tools/probe-build.sh 1.85.0)
    copy=$(mktemp -d)
    git ls-files -z | xargs -0 tar cf - | (cd "$copy" && tar xf -)
    second=$(cd "$copy" && tools/probe-build.sh 1.85.0)
    rm -rf "${copy:?}"
    [ "$first" = "$second" ] || { echo "FAIL: probe differs: $first / $second" >&2; exit 1; }
    say "probe reproducible: $first"
    cargo run --release --locked --quiet -p openpar-plan --example bench 40
    cargo build --release --locked --quiet -p openparctl
    python3 tools/bench/frontend.py target/release/openparctl "$(mktemp -d)" 20
    ;;
*)
    sed -n '3,/^set -eu/s/^# \{0,1\}//p' "$0" | sed '$d' >&2
    exit 2
    ;;
esac
took
