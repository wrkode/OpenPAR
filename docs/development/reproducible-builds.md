# Reproducible builds

The probe, the boot stage and the monitor run without an operating system underneath. Whoever runs one should be able to check that it was built from the sources they read. These three programs are therefore built so that the same sources and compiler give the same bytes.

```sh
tools/probe-build.sh                                  # probe
tools/boot-stage-build.sh                             # boot stage, default build
tools/boot-stage-build.sh 1.85.0 emulation-experiments
tools/monitor-build.sh                                # monitor, default build
```

Each prints the compiler, the size and the SHA-256 digest. The scripts use Rust 1.85.0 by default, because a comparison needs one fixed compiler.

## What made builds differ, and what is done about it

| Cause | Remedy |
|---|---|
| The UEFI linker writes the time of linking and a random signature for a debug database | `/Brepro` and `/DEBUG:NONE`, in `.cargo/config.toml` |
| Rust 1.85 writes the absolute path of source files into programs, for panic messages | The scripts map the source directory to `.` |
| A build script is compiled for the host, and its identity enters symbol hashes | The monitor's linker script is passed as an argument, not by a build script |

## What is compared

- Two builds in different directories on one host.
- The same build on Linux x86-64 and on macOS ARM64, in the manually started full workflow.

## Limits

- The same bytes on two hosts show that two runs of one compiler agree. They do not show that the compiler can be trusted or that the program is right.
- Another compiler version gives other bytes. That is expected.
- A changed comment can change a program: panic messages contain line numbers.
- Nothing is signed.
