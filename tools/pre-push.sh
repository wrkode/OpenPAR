#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# The one command to run before every push. It checks the commit that will be
# pushed, so nothing may be uncommitted, with both compilers that the regular CI
# uses: current stable, and the minimum supported version 1.85.0.
#
# usage: tools/pre-push.sh
#
# It can also run as a Git hook on every push:
#   ln -s ../../tools/pre-push.sh .git/hooks/pre-push
#
# Not included, because they take minutes to hours: fault injection and Kani.
# They run in the full verification, .github/workflows/full.yml, started by hand,
# or locally as docs/verification/overview.md describes.
set -eu
cd "$(git rev-parse --show-toplevel)"
unset OPENPAR_BLESS  # would rewrite what the tests compare with
[ -z "$(git status --porcelain)" ] ||
    { git status --short >&2; echo "FAIL: commit or remove the changes above first" >&2; exit 1; }
revision=$(git rev-parse HEAD)
for toolchain in stable 1.85.0; do
    rustup run "$toolchain" rustc --version >/dev/null ||
        { echo "FAIL: install it: rustup toolchain install $toolchain" >&2; exit 1; }
done
RUSTUP_TOOLCHAIN=stable tools/check.sh
cargo +stable build --release --locked --quiet -p openparctl
tools/replay.sh target/release/openparctl
RUSTUP_TOOLCHAIN=1.85.0 tools/check.sh --msrv
# The checks must not have changed anything, or they did not check $revision.
[ "$(git rev-parse HEAD)" = "$revision" ] && [ -z "$(git status --porcelain)" ] ||
    { echo "FAIL: the checks changed the working copy" >&2; exit 1; }
echo "pre-push: $revision passed with stable and 1.85.0"
