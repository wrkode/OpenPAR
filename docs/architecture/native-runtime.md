# Native runtime

The native runtime is the planned part of OpenPAR that would divide a machine and keep it divided.

**Most of it does not exist.** An experimental boot stage and an experimental monitor run under QEMU TCG with OVMF. They validate a plan, hand it over and initialize processors. They run no guest, use no virtualization extension and isolate nothing. Neither has run on physical hardware.

## Goal

**Partitions run without a persistent general-purpose host operating system.** A plan divides the machine once. Each partition holds its cores, memory and devices outright. A small monitor enforces the division and does not schedule. A guest may be any operating system within its own resources; it is never a host for the others.

The design keeps out of the monitor: processor and memory overcommitment, a general-purpose scheduler, memory sharing between partitions, a network stack, a general device emulation framework, and any required privileged management partition.

## Parts

```mermaid
flowchart LR
    subgraph Outside the machine
        M[Management tools: inventory, plan, evidence, policy]
    end
    subgraph Machine
        B[Boot stage: validate, prepare, hand over]
        V[Monitor: check the block, enforce]
        A[Partition A]
        C[Partition B]
    end
    M -- "manifest, plan, inventory" --> B
    B -- "handover block, once" --> V
    V -. planned .-> A
    V -. planned .-> C
```

| Part | Responsible for | Must never |
|---|---|---|
| **Management** | discovery, placement, evidence, admission policy, reports | be needed for partitions to keep running |
| **Boot stage** | reading and checking its inputs, validating the plan, comparing it with the live machine, preparing the handover block, leaving firmware | choose or change ownership |
| **Monitor** | checking the block's structure, processors, and later memory translation, exits, partition control and authorization checks | validate plans, plan placement, schedule partitions |

Nothing in the design gives a partition authority because of its position or name. A management partition, if one existed, would be an ordinary partition that relays requests.

## One validator

**`openpar-core` is the only code that decides whether a plan's ownership is acceptable.** It runs in the boot stage, before the handover block is prepared. The monitor does not repeat it.

The monitor still refuses a bad block. It checks the format, digest, identities, bounds, overlaps, placement, and that the lists and the scope table agree with each other. Those are checks that the block is intact and coherent. Any failure refuses the whole block, and nothing starts.

The reason is consistency: two validators could disagree, and the second would become a second definition of ownership. The consequence is that the monitor trusts the boot stage's decision. The digest detects corruption; it does not authenticate the block. The monitor's dependency graph contains `openpar-core`, through the shared model crate, but the monitor does not call its validation.

The boot stage is trusted until handover, the monitor for as long as it runs, and firmware throughout. [Privileged boundaries](privileged-boundaries.md) describes the trust boundaries.

## Failure classes

| Class | Example | Handled at |
|---|---|---|
| Attributable to partitions | a guest's access outside its memory | those partitions |
| Monitor integrity | the monitor's own tables are inconsistent | the platform |
| Platform | a guarantee that every partition relies on is lost | the platform |
| Unknown | the reach cannot be established | the platform |

Unknown is never treated as local. The monitor itself is a single point of failure: no design here lets partitions survive its failure. [Failure and recovery](../concepts/failure-and-recovery.md) explains the reasoning, and [partition operations](../specifications/partition-operations.md) has the rules.

In the monitor that exists, every failure is terminal. It reports and halts.

## What exists

| Piece | State | Where |
|---|---|---|
| Plan validation, placement, reports | implemented, host tools and library | `crates/core`, `crates/plan`, `crates/ctl` |
| Boot stage: checks, validation, comparison with the live machine, handover | experimental, emulation only | [boot stage](../specifications/boot-stage.md) |
| Monitor: entry, block check, processor initialization and parking | experimental, emulation only | [monitor](../specifications/monitor.md), [processor initialization](../specifications/processor-initialization.md) |
| Failure-scope table in the block | experimental: prepared and checked, not used | `scope`, `handover` in `crates/native-model` |
| Mappings, exits, lifecycle, authorities | model only | [partition models](../specifications/partition-models.md), [authorities](../specifications/authorities.md) |
| Guest start and restart, image placement, guest memory layout | model only | [execution contracts](../specifications/execution-contracts.md) |
| Hardware virtualization, second-level page tables, exit handlers | does not exist | |
| Virtual timer, interrupts, console for a guest | does not exist, not specified | |
| DMA and interrupt remapping, device assignment and reset | does not exist | |
| Management endpoint, signed authorizations | does not exist | |
| Hardware admission | impossible by construction | [partition operations, section 6](../specifications/partition-operations.md#6-no-hardware-admission) |

## Open problems

- No document or model says how a processor parked by the monitor would start executing a guest.
- There is no complete classification of VM exit reasons, and no model of stopping a partition with more than one virtual processor.
- Construction of second-level translation from the modeled mappings is not specified.
- It is undecided where a guest image is kept for a restart and how it is reloaded.
- It is undecided on which processors the monitor would do long work, such as clearing a partition's memory, so that one partition's recovery does not delay another's.
- Shared caches, memory bandwidth, power limits and system management mode lie outside the design's control. No isolation from them is claimed.
- Guest execution would need an environment that offers hardware virtualization. As far as the project has established, QEMU TCG does not emulate Intel's; this has not been checked again for the QEMU version in use.

A model becomes a statement about a machine only when an implementation is shown to refine it. No such work has begun.
