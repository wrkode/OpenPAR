#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the UEFI probe so that the same sources and the same compiler give
# the same bytes, in any directory and on any host, and prints their SHA-256.
#
#     tools/probe-build.sh [TOOLCHAIN]      default 1.85.0, the minimum version
#
# Older compilers write the absolute path of a source file into the program,
# so the source directory is renamed to "." for the compiler. RUSTFLAGS
# replaces the flags in .cargo/config.toml, so the linker flags from there are
# repeated. This builds into target/reproducible and touches nothing else.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
toolchain=${1:-1.85.0}
cd "$root"
RUSTFLAGS="--remap-path-prefix=$root=. -C link-arg=/Brepro -C link-arg=/DEBUG:NONE" \
    cargo "+$toolchain" build --quiet --locked --release -p openpar-probe \
    --target x86_64-unknown-uefi --target-dir target/reproducible
program=target/reproducible/x86_64-unknown-uefi/release/openpar-probe.efi
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$program"); else sum=$(shasum -a 256 "$program"); fi
echo "$(rustc "+$toolchain" -V) | $(wc -c <"$program" | tr -d ' ') bytes | ${sum%% *}"
