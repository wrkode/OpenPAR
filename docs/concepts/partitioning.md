# Partitioning

OpenPAR explores static partitioning: dividing one physical machine into partitions that each own a fixed set of resources. This page explains the vocabulary. The exact rules are in the [resource model](../specifications/resource-model.md).

**What exists.** Describing a machine, planning a division, checking it and simulating it are implemented and work offline. Privileged code for boot, a monitor and processor initialization is experimental and has run only under QEMU TCG with OVMF firmware. No guest has been executed, nothing has run on physical hardware, and no isolation between partitions is claimed. No code carries out a resolved plan.

## Static partitioning

In a static design the division is decided before partitions run. A partition owns whole cores, ranges of physical memory and named devices. There is no overcommitment: the planner never hands the same core or byte to two holders, and nothing in the model takes a resource back for another holder while a partition runs.

The aim is that few things have to be decided at run time, and that the question "who owns this?" has one answer. The price is flexibility. Resources that a partition does not use stay unused.

## Ownership of physical resources

| Resource | Unit of ownership |
|---|---|
| Processors | A physical core with all its hardware threads. Sibling threads are never split between owners, because a claim names cores and not processors |
| Memory | Extents of physical addresses, aligned to the machine's granule |
| Devices | PCI functions, always named by the operator. Bridges belong to the platform |

Owning a device is more than naming it. A device can write to memory, send interrupts and be reset together with others. So a partition must own everything that shares the device's DMA, interrupt and reset domains. The [inventories](inventories.md) page explains these dependencies.

Some things stay shared whatever a plan says: firmware, power, memory bandwidth, and often caches. OpenPAR reports recorded caches that partitions share, and promises nothing about interference.

## Holders

Every part of the machine is in exactly one of these states:

| State | Meaning |
|---|---|
| **Monitor** | Resources of the privileged software that would supervise the machine. Every plan states them, there is no default |
| **Partition** | Resources of one numbered partition |
| **Held** | Kept out of use on purpose, for example as a spare. A plan names them |
| **Unassigned** | Claimed by nobody. Listed in the result, so that nothing disappears |

Memory can also be **reserved**, which means that the inventory forbids any claim on it, for example because firmware uses it.

The monitor is either *dedicated*, with cores of its own, or *resident*, which means that it runs only on the cores of partitions. The plan has to say which.

An unassigned device is not harmless. It can still write to memory. Admission therefore asks for a DMA and interrupt boundary for every device, whether or not somebody owns it.

## Intent, plan, decision

```mermaid
flowchart LR
  I[Inventory] --> P[Planner]
  W[Intent] --> P
  P --> C{Core checks}
  C -->|refused| R[Reasons]
  C -->|passed| V[Validated plan]
  V --> A{Admission}
  F[Profile of a runtime] --> A
  A -->|refused| R
  A -->|simulation only| D[Decision record]
  D -.-> X[Execution: not implemented]
```

An **intent** says what an operator wants: "two cores and 512 MiB on one node", or exact cores and addresses. A **plan** is the answer in exact terms: which core, which extent and which device belongs to whom. It carries the digests of the inventory and the intent that it was made from, so it fits only those.

The planner is deterministic. The same inventory and intent give the same plan. It is also greedy, so it can miss a placement that exists. When it only failed to find one, it says so and does not claim that none exists.

The planner is not trusted. The core checks its result like any other proposal. A plan written by hand goes through the same checks.

```sh
cargo run -q --locked -p openparctl -- simulate fixtures/server.inv fixtures/two.plan
```

The output names each holder's resources, what is unassigned, and totals that add up to the machine.

## What validation means

A validated plan means that, *according to the inventory it was checked against*:

- every claimed resource exists and is not reserved;
- nothing is claimed twice;
- for a device of a partition, everything recorded in its DMA, interrupt and reset domains has the same owner, and nothing required is unknown;
- requested locality, kind of core and separation hold;
- the inventory states that what placement rests on was observed, or belongs to an older format that is read [under legacy semantics](../specifications/resource-model.md#legacy-semantics).

It does **not** mean that:

- the inventory is true, complete, current or about the machine at hand;
- any hardware or software enforces the boundaries;
- a runtime exists that could carry out the plan;
- partitions are free of interference, or secure against each other;
- anybody has permitted a launch.

A refusal deserves the same care. Some refusals are proven, for example when more memory was asked for than exists. Others say that something is unknown, that the greedy search failed, or that the check ran out of its work budget. The [categories](../specifications/resource-model.md#intent-placement-and-plan) keep these apart.

## Further reading

- [Inventories](inventories.md): how a machine is described.
- [Evidence](evidence.md): how anything about a machine or runtime is known.
- [Failure and recovery](failure-and-recovery.md)
- [Partition models](../specifications/partition-models.md)
