#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the monitor reproducibly, as tools/boot-stage-build.sh builds
# the boot stage, and prints the compiler, the build, the size and the SHA-256.
#
#     tools/monitor-build.sh [TOOLCHAIN] [FEATURES]   default 1.85.0, none
#
# FEATURES may be "emulation-experiments" (failure injections). RUSTFLAGS
# replaces the flags in .cargo/config.toml, so the static relocation model and
# the link arguments are repeated. Prints the SHA-256 of each ELF section too
# (tools/elf-sections.py), so that a difference between hosts can be located. Builds into target/reproducible and touches nothing else.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
toolchain=${1:-1.85.0}
features=${2:-}
cd "$root"
if [ -n "$features" ]; then set -- --features "$features"; else set --; fi
RUSTFLAGS="--remap-path-prefix=$root=. -C relocation-model=static -C link-arg=-Tcrates/monitor/link.ld -C link-arg=--no-pie -C link-arg=--build-id=none" \
    cargo "+$toolchain" build --quiet --locked --release -p openpar-monitor \
    --target x86_64-unknown-none --target-dir target/reproducible "$@"
program=target/reproducible/x86_64-unknown-none/release/openpar-monitor
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$program"); else sum=$(shasum -a 256 "$program"); fi
echo "$(rustc "+$toolchain" -V) | ${features:-default} | $(wc -c <"$program" | tr -d ' ') bytes | ${sum%% *}"
python3 -I tools/elf-sections.py "$program" >&2
