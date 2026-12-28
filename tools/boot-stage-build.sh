#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the boot stage reproducibly, as tools/probe-build.sh builds the
# probe, and prints the compiler, the size and the SHA-256.
#
#     tools/boot-stage-build.sh [TOOLCHAIN] [FEATURES]   default 1.85.0, none
#
# FEATURES may be "emulation-experiments", for the failure-injection build used
# only under QEMU/OVMF. Builds into target/reproducible and touches nothing
# else.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
toolchain=${1:-1.85.0}
features=${2:-}
cd "$root"
if [ -n "$features" ]; then set -- --features "$features"; else set --; fi
RUSTFLAGS="--remap-path-prefix=$root=. -C link-arg=/Brepro -C link-arg=/DEBUG:NONE" \
    cargo "+$toolchain" build --quiet --locked --release -p openpar-boot-stage \
    --target x86_64-unknown-uefi --target-dir target/reproducible "$@"
program=target/reproducible/x86_64-unknown-uefi/release/openpar-boot-stage.efi
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$program"); else sum=$(shasum -a 256 "$program"); fi
echo "$(rustc "+$toolchain" -V) | ${features:-default} | $(wc -c <"$program" | tr -d ' ') bytes | ${sum%% *}"
