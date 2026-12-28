# OpenPAR

OpenPAR is an experimental, open-source static partitioning hypervisor and resource management project written in Rust.

It explores how a physical x86-64 machine can be divided into independently managed execution partitions with explicit resource ownership, predictable lifecycle operations and minimal runtime infrastructure.

**OpenPAR is not a usable hypervisor today.** It checks descriptions of machines and plans, and it has an experimental boot stage and monitor that run only under software emulation. It does not run guests, does not isolate anything on real hardware, and is not suitable for production.

## Motivation

Static partitioning gives each workload its own processors, memory and devices for as long as it runs, instead of sharing them through a scheduler. The idea is simple. The difficulty is in the details that a plan does not show: two network cards that are reset together, a processor whose sibling thread belongs to somebody else, a memory range that firmware still uses, a recovery step that stops a neighbor.

OpenPAR starts from those details:

- Every core, memory range and device has at most one owner, and that is checked before anything else happens.
- A dependency that nobody has described is unknown, and unknown never counts as safe.
- What a machine was observed to do, what somebody declared about it and what was derived from other facts are kept apart.
- A refusal names its reasons, and the same input gives the same answer on every host.

The long-term goal is partitions that are set up once and keep running without a persistent general-purpose host operating system underneath them.

## Architecture

```mermaid
flowchart TB
    subgraph M["Management and validation (works today, on descriptions)"]
        CAP["Machine description<br/>capture or UEFI probe"] --> INV["Inventory"]
        INT["Intent"] --> PLAN["Planner"]
        INV --> PLAN
        PLAN --> CORE["openpar-core<br/>the one validator"]
        PROF["Runtime profile"] --> ADM["Admission for simulation"]
        CORE --> ADM
    end
    subgraph E["Experimental firmware path (QEMU emulation only)"]
        BOOT["UEFI boot stage"] -->|"handover block"| MON["Monitor<br/>processor initialization"]
    end
    subgraph N["Native partition runtime (planned)"]
        P1["Partition 1"]
        P2["Partition 2"]
    end
    CORE -. "same validator, linked into the boot stage" .-> BOOT
    MON -. "not implemented" .-> N
```

The project has three parts with very different maturity:

| Part | What it is | State |
|---|---|---|
| Management and validation layer | Inventories, plans, ownership checks, capability admission, comparison of machines, the `openparctl` command | Works on text descriptions of machines. Safe Rust, no third-party crates |
| Experimental boot stage and monitor | A UEFI program that validates a plan and hands over to a small bare-metal monitor, which starts the other processors and parks them | Runs under QEMU software emulation with OVMF only. Contains `unsafe` code that no independent reviewer has examined |
| Native partition runtime | Memory translation, guest entry, exits, devices, restart | Not implemented. Some contracts exist as host-only models |

More in the [architecture overview](docs/architecture/overview.md).

## What works today

- Describing a machine: processors, cores, NUMA nodes, caches, memory, reservations, PCI functions, and the domains in which devices depend on each other.
- Placing partitions on it, exactly or automatically, and checking that nobody shares a core, a byte or a device, directly or through a DMA, interrupt or reset dependency. Shared power and failure domains are checked when a partition asks for it; shared caches are only listed.
- Judging whether a runtime is known to provide what a plan needs, for simulation, against a model.
- Comparing two descriptions of a machine and saying whether an earlier decision still holds.
- Collecting a description from a Linux system (`tools/discover.sh`), or from UEFI firmware under emulation.

## What is experimental

- The UEFI discovery probe, the boot stage and the monitor. They are developed and run under QEMU's software emulation (TCG) with OVMF. No physical machine is supported, and none of their results say anything about one.

## What is not implemented

- Running any guest, Linux included.
- Hardware virtualization, second-level address translation, DMA and interrupt remapping by OpenPAR.
- Isolation, fault containment or independent restart on real hardware.
- Hardware admission. The tool can admit a plan for simulation only, by design.
- An operator interface for a running system.

The [limitations](docs/limitations/README.md) page lists known gaps and defects. Read it before relying on any result.

## Getting started

Development works on Linux and macOS. The checks run on Linux x86-64 and macOS ARM64; other combinations are untested. You need Rust 1.85 or newer (`rustup`), Git, Python 3 and a POSIX shell.

```sh
cargo build --workspace --locked
cargo run --locked -p openparctl -- simulate fixtures/server.inv fixtures/two.plan
```

`fixtures/server.inv` describes a made-up machine with four cores, and `fixtures/two.plan` asks for a monitor and two partitions on it. The output lists who owns what and ends with:

```text
Simulation passed. No hardware changes. Runtime capabilities not evaluated.
```

A plan that gives core 1 to two partitions is refused, and the command exits with status 1:

```sh
cargo run --locked -p openparctl -- simulate fixtures/server.inv fixtures/conflict.plan
```

```text
Rejected: E_CORE_CONFLICT core=1 first=partition:1 second=partition:2
  [InvalidRequest] Two holders claim the same core.
```

All fixtures are synthetic and describe no real machine. The [resource model](docs/specifications/resource-model.md) explains the file formats, the rules and every error code.

## Running the tests

```sh
cargo test --workspace --locked
```

The full set of ordinary checks also needs the two bare-metal targets:

```sh
rustup target add x86_64-unknown-none x86_64-unknown-uefi
tools/check.sh
```

It builds everything, runs every host test, Clippy and formatting, replays the fixtures and checks the inventory of `unsafe` code. It starts no emulator. [Building](docs/development/building.md) and [verification](docs/verification/overview.md) describe the rest, including deliberate faults, bounded proofs with Kani, and emulated boots.

## Documentation

Start with the [documentation index](docs/README.md). Good entry points:

- [Static partitioning and ownership](docs/concepts/partitioning.md)
- [Evidence: observed, declared, derived, unknown](docs/concepts/evidence.md)
- [Architecture overview](docs/architecture/overview.md) and [privileged boundaries](docs/architecture/privileged-boundaries.md)
- [Limitations](docs/limitations/README.md)
- [Roadmap](ROADMAP.md)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: commits need a `Signed-off-by` line, and changes to privileged code have extra rules. The project follows a [code of conduct](CODE_OF_CONDUCT.md) and a simple [governance model](GOVERNANCE.md).

## Security

Do not report vulnerabilities in public issues. [SECURITY.md](SECURITY.md) says how to report them and what is in scope for a project at this stage.

## License

OpenPAR is licensed under the [Apache License, Version 2.0](LICENSE). See also [NOTICE](NOTICE).
