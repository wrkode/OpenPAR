#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs every offline check with the active Rust toolchain.
# usage: tools/check.sh [--msrv]
#   --msrv  for the minimum supported version: skips formatting and Clippy,
#           which are enforced on current stable only
set -eu
cd "$(dirname "$0")/.."
run() { echo "\$ $*"; "$@"; }
case "${1:-}" in
'') ;;
--msrv)
    case "$(rustc --version)" in "rustc 1.85."*) ;; *)
        echo "FAIL: --msrv needs Rust 1.85, found $(rustc --version)" >&2; exit 2 ;;
    esac ;;
*) echo "unknown option $1" >&2; exit 2 ;;
esac
run rustc --version
# Faults whose text is gone would stop the full verification hours later.
run python3 tools/faults/run.py --anchors
# Every Kani harness in exactly one CI part, and no Markdown link leads nowhere.
run python3 -I tools/ci/kani-parts.py --check
# The judge of Kani's cover results, on sample outputs (no Kani needed).
run python3 -I tools/ci/kani-covers.py --self-test
run python3 -I tools/check-links.py
# Nothing in the tracked files that does not belong in a public repository.
run python3 -I tools/ci/hygiene.py --self-test
run python3 -I tools/ci/hygiene.py
# Every refusal outcome asserted by a test; the traceability inventory current.
run python3 -I tools/trace-check.py
# The harness's judgement of observations, without an emulator.
run python3 -I tools/uefi/test_boot.py
# The campaign tool's criteria and records, without an emulator.
run python3 -I tools/uefi/test_campaign.py
# Integration condition (docs/development/unsafe-policy.md, section 4): no component's
# unsafe inventory beyond its recorded ceiling.
run python3 -I tools/unsafe-metrics.py --check tools/unsafe-ceilings.txt
# The measuring tool on synthetic sources, every site with an
# explanation of its own, and every site's recorded
# assumptions unchanged since its last reassessment.
run python3 -I tools/unsafe-metrics.py --self-test
run python3 -I tools/unsafe-metrics.py --explained
run python3 -I tools/unsafe-delta.py --assumptions tools/unsafe-sites.txt
# The fault runner itself, on a made-up workspace: isolation, rebuilds, stale builds.
run python3 -I tools/faults/selftest.py
run cargo test --workspace --locked --quiet
# These targets have no standard library, which a host build cannot show.
run cargo build --locked --quiet -p openparctl
run cargo build --locked --quiet -p openpar-digest -p openpar-core -p openpar-plan -p openpar-sim -p openpar-native-model --target x86_64-unknown-none
run cargo build --locked --quiet --release -p openpar-probe --target x86_64-unknown-uefi
# The default probe build never paints its stack: that is emulation
# instrumentation, behind a feature that only tools/uefi/run.py selects.
probe=target/x86_64-unknown-uefi/release/openpar-probe.efi
if LC_ALL=C grep -aq 'below-entry-frame' "$probe" || ! LC_ALL=C grep -aq 'budget stack not-measured' "$probe"; then
    echo "FAIL: the default probe build carries the stack instrumentation" >&2
    exit 1
fi
run cargo build --locked --quiet --release -p openpar-probe --target x86_64-unknown-uefi --features emulation-instrumentation
# The boot stage, for emulation only; its default build has no injection path.
run cargo build --locked --quiet --release -p openpar-boot-stage --target x86_64-unknown-uefi
stage=target/x86_64-unknown-uefi/release/openpar-boot-stage.efi
if LC_ALL=C grep -aqE 'INJECT|change-map|block-corrupt|occupy-|scrub-heap|ap-missing|ap-concurrent|ap-fault|exhaust-heap|flood-log|contradictory-ownership|monitor-exception' "$stage"; then
    echo "FAIL: the default boot stage carries an injection path" >&2
    exit 1
fi
# The monitor (docs/specifications/monitor.md): bare metal, its default
# build without injection, no firmware interface in its sources, and exactly
# the dependencies of crates/monitor/dependencies.txt.
run cargo build --locked --quiet --release -p openpar-monitor --target x86_64-unknown-none
monitor=target/x86_64-unknown-none/release/openpar-monitor
if LC_ALL=C grep -aq 'injected' "$monitor"; then
    echo "FAIL: the default monitor carries an injection path" >&2
    exit 1
fi
run cargo build --locked --quiet --release -p openpar-monitor --target x86_64-unknown-none --features emulation-experiments
if grep -rqE 'efiapi|SystemTable|BootServices|RuntimeServices|openpar_boot_stage' crates/monitor/src; then
    echo "FAIL: the monitor names a firmware interface or the boot stage" >&2
    exit 1
fi
grep -q '^#!\[no_std\]' crates/monitor/src/lib.rs && grep -q 'no_std, no_main' crates/monitor/src/main.rs ||
    { echo "FAIL: the monitor is not no_std" >&2; exit 1; }
graph=$(cargo tree -q --locked -p openpar-monitor -e normal --target x86_64-unknown-none --prefix none --format '{p}' | sed 's/ (.*//' | sort -u)
[ "$graph" = "$(grep -v '^#' crates/monitor/dependencies.txt | sort -u)" ] ||
    { echo "FAIL: the monitor's dependencies differ from crates/monitor/dependencies.txt: $graph" >&2; exit 1; }
run cargo build --locked --quiet --release -p openpar-probe --target x86_64-unknown-uefi
if [ "${1:-}" != --msrv ]; then
    run cargo fmt --all -- --check
    run cargo clippy --workspace --all-targets --locked --quiet -- -D warnings
    run cargo clippy -p openpar-probe --target x86_64-unknown-uefi --locked --quiet -- -D warnings
    run cargo clippy -p openpar-probe --target x86_64-unknown-uefi --features emulation-instrumentation --locked --quiet -- -D warnings
    run cargo clippy -p openpar-boot-stage --target x86_64-unknown-uefi --locked --quiet -- -D warnings
    run cargo clippy -p openpar-boot-stage --target x86_64-unknown-uefi --features emulation-experiments --locked --quiet -- -D warnings
    run cargo clippy -p openpar-monitor --target x86_64-unknown-none --locked --quiet -- -D warnings
    run cargo clippy -p openpar-monitor --target x86_64-unknown-none --features emulation-experiments --locked --quiet -- -D warnings
fi
# Only three declared files may use unsafe code: the firmware interfaces of the
# probe and the boot stage and the monitor's privileged interface
# (docs/architecture/privileged-boundaries.md).
for crate in digest tables core plan sim capture ctl native-model execution-model boot-stage monitor; do
    grep -q 'forbid(unsafe_code)' crates/$crate/src/lib.rs 2>/dev/null ||
        grep -q 'forbid(unsafe_code)' crates/$crate/src/main.rs ||
        { echo "FAIL: $crate allows unsafe code" >&2; exit 1; }
done
grep -q 'forbid(unsafe_code)' crates/probe/src/lib.rs || { echo "FAIL: probe library" >&2; exit 1; }
# ... and the boot stage's declared firmware interface (docs/development/unsafe-policy.md).
unsafe_files=$(grep -rlE 'unsafe (\{|fn|impl|trait|extern)' crates --include='*.rs' | sort | tr '\n' ' ')
[ "$unsafe_files" = "crates/boot-stage/src/firmware.rs crates/monitor/src/arch/mod.rs crates/probe/src/firmware.rs " ] ||
    { echo "FAIL: unsafe code outside the declared privileged interfaces: $unsafe_files" >&2; exit 1; }
# Assembly only in the privileged interfaces, too.
asm_files=$(grep -rlE '(global_)?asm!' crates --include='*.rs' | sort | tr '\n' ' ')
[ "$asm_files" = "crates/boot-stage/src/firmware.rs crates/monitor/src/arch/mod.rs " ] ||
    { echo "FAIL: assembly outside the declared privileged interfaces: $asm_files" >&2; exit 1; }
# The workspace's twelve packages, path dependencies only, and nothing from outside.
[ "$(grep -c '^name = ' Cargo.lock)" = 12 ] || { echo "FAIL: a dependency was added, review it" >&2; exit 1; }
run tools/replay.sh target/debug/openparctl
run tools/test.sh target/debug/openparctl
if [ "${1:-}" = --msrv ]; then
    echo "all checks for the minimum version passed, without formatting and Clippy"
else
    echo "all checks passed"
fi
