# Building

## Requirements

| For | Needed |
|---|---|
| The tool and all host tests | Rust 1.85 or newer, Git, a POSIX shell |
| `tools/check.sh` | Also Python 3, current stable Rust with `rustfmt` and `clippy`, and the targets `x86_64-unknown-none` and `x86_64-unknown-uefi` |
| `tools/verify.sh standard` | Also the toolchain `1.85.0` |
| Bounded proofs | Also Kani 0.68.0 |
| Emulated experiments | Also QEMU with x86-64 system emulation, and OVMF |

Linux on x86-64 and macOS on ARM64 are used as development hosts. Other combinations, Windows included, have not been tried.

```sh
rustup toolchain install stable --component rustfmt,clippy
rustup toolchain install 1.85.0
rustup target add x86_64-unknown-none x86_64-unknown-uefi
rustup target add --toolchain 1.85.0 x86_64-unknown-none x86_64-unknown-uefi
```

The build downloads nothing: there are no third-party crates.

## The command-line tool

```sh
cargo build --release --locked -p openparctl
target/release/openparctl            # prints the usage
```

## The UEFI programs and the monitor

These are for emulation only.

```sh
cargo build --release --locked -p openpar-probe --target x86_64-unknown-uefi
cargo build --release --locked -p openpar-boot-stage --target x86_64-unknown-uefi
cargo build --release --locked -p openpar-monitor --target x86_64-unknown-none
```

The linker options are in `.cargo/config.toml`, so run Cargo from the repository root. Cargo does not notice a change of `crates/monitor/link.ld`; run `cargo clean -p openpar-monitor` after one.

Two features exist for experiments: `emulation-experiments` in the boot stage and the monitor adds failure injection, and `emulation-instrumentation` in the probe measures its stack. `tools/check.sh` makes sure that the default builds contain neither.

[Emulation](../verification/emulation.md) describes how to run them, and [reproducible builds](reproducible-builds.md) how to compare them.

## Checks

```sh
cargo test --workspace --locked
tools/check.sh
```

`tools/check.sh` expects a Git working copy, because it checks the links of tracked files.

## Problems

- *`E0463: can't find crate for core`*: the bare-metal targets are not installed for the toolchain in use.
- *A golden file differs after a change to `core`, `plan`, `digest`, `sim` or the tool*: the identity of the admission policy covers their source text, comments included. See [workflow](workflow.md), "Golden files".
