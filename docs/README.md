# Documentation

New here? Read [static partitioning and ownership](concepts/partitioning.md), then the [architecture overview](architecture/overview.md) and the [limitations](limitations/README.md).

## Concepts

- [Static partitioning and ownership](concepts/partitioning.md)
- [Inventories: topology, memory and device dependencies](concepts/inventories.md)
- [Evidence: observed, declared, derived, unknown](concepts/evidence.md)
- [Failure and recovery](concepts/failure-and-recovery.md)

## Architecture

- [Overview](architecture/overview.md): the parts, the crates and how they depend on each other
- [Native runtime](architecture/native-runtime.md): the planned runtime and which pieces of it exist
- [Privileged boundaries](architecture/privileged-boundaries.md): the only files with `unsafe` code or assembly

## Specifications

- [Resource model](specifications/resource-model.md): formats, rules, limits, commands and every error code
- [Capture format](specifications/capture-format.md): what a description collected from Linux holds
- [Firmware discovery](specifications/firmware-discovery.md): the UEFI probe
- [Boot stage](specifications/boot-stage.md), [monitor](specifications/monitor.md) and [processor initialization](specifications/processor-initialization.md)
- Models: [partition models](specifications/partition-models.md), [partition operations](specifications/partition-operations.md), [authorities](specifications/authorities.md), [execution contracts](specifications/execution-contracts.md)

## Verification

- [Overview](verification/overview.md): what each check shows, and what it does not
- [Emulation](verification/emulation.md): experiments under QEMU
- [Traceability](verification/traceability.md): decisions, their tests and their deliberate faults

## Development

- [Building](development/building.md)
- [Workflow](development/workflow.md)
- [Unsafe code policy](development/unsafe-policy.md)
- [Reproducible builds](development/reproducible-builds.md)

## Decisions and limits

- [Design decisions](decisions/README.md)
- [Limitations](limitations/README.md)
- [Roadmap](../ROADMAP.md)
