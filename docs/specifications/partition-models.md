# Partition models

The crate [`crates/native-model`](../../crates/native-model) describes how a future partition monitor would map memory, handle guest exits, classify failures, authorize operations and drive each partition's lifecycle. This page states what each host-only model covers, defines every named invariant, and says what evidence exists for it.

**These are models, not a runtime.** Nothing here runs a guest, programs a page table or executes with privilege. Every property below is a property of the model's functions. It would say something about a machine only if a runtime were shown to refine the model, and nobody has attempted that.

The rules the models follow are in [partition operations](partition-operations.md) and [authorities](authorities.md). The contracts for guest execution, modeled in a separate crate, are in [execution contracts](execution-contracts.md).

## 1. Modules

| Module | Models | Kind |
|---|---|---|
| `mapping` | guest-physical mappings derived from a validated plan, permissions, translation | allocation-free model |
| `exit` | decoding and handling of abstract guest exits, a small register policy | allocation-free model |
| `scope` | failure scope from the plan's dependency domains | allocation-free model |
| `authorization` | what an operation request is bound to, and the refusals | types |
| `lifecycle` | partition lifecycle, recovery and failure propagation, one step per tick | allocation-free model |
| `reference` | the same lifecycle as one function over whole states | reference for tests |
| `progress` | the lifecycle with completion reports, deadlines, separate authorities and loss of freshness | allocation-free model |
| `progress_reference` | the same, written for reading | reference for tests |
| `system` | mappings, exits, scope and `lifecycle` composed over one plan, with bounded logs | test harness |
| `demo` | an independent-restart demonstration and its measurements | test harness |
| `invariant` | M, E and L invariants as functions that tests and proofs call | test support |

The crate also contains `handover`, `handover_v2`, `handover_v3`, `bootstrap`, `bundle` and `bringup`. Those are not only models: the experimental boot stage and monitor use them. They are specified in [boot stage](boot-stage.md), [monitor](monitor.md) and [processor initialization](processor-initialization.md).

**What is linked into running code.** `mapping`, `exit`, `lifecycle`, `progress` and `system` are used by no boot stage or monitor code. Two pieces are shared with the handover modules: `scope::classify`, which the boot stage runs while it prepares the failure-scope table of the handover block, and the identity types of `authorization` (`PlanId`, `BootId`, `Part`). No running code acts on the scope table yet.

The models accept only an `openpar_core::ValidatedPlan`, which only `openpar-core` can produce. They derive from it and never decide whether a plan is acceptable. The `invariant` module checks what was derived, not the plan.

## 2. How to read the evidence

| Word | Means |
|---|---|
| **Proof** | a bounded Kani harness in `crates/native-model/verify`. It covers every input within the stated bounds and nothing outside them |
| **Test** | host tests in `crates/native-model/tests`: cases, random sequences or recorded scenarios. A test shows the property for the inputs tried |
| **Structural** | follows from the types: the model has no operation that could violate it |

The lifecycle and progress proofs take **three partitions in any well-formed state** and apply one input. Since well-formedness is itself proved to be preserved, those results extend to every state reachable with three partitions. Other partition counts are covered by tests only; the models accept at most sixteen.

This page says that a harness exists, not when it last ran. [Verification overview](../verification/overview.md) describes how the harnesses are run, and `verify/parts.txt` lists each harness and where it is meant to run.

## 3. Assumptions

| Name | Assumption |
|---|---|
| Unforgeable authorizations | An authorization or order that reaches the model was issued by the party it names, unaltered. How that would be protected (signatures, keys, encoding) is not modeled, designed or implemented. **Every statement about authority depends on this.** |
| A1 | The monitor's clock keeps ticking, or its failure is detected and presented as `ClockFault` |
| A3 | A completion report that names the awaited instance and step is truthful. The model rejects reports for the wrong instance or step; it cannot detect a false one |
| A5 | Containment takes effect at once. In the model a failed or contained partition stops running in the same input. A real monitor would need confirmation from each processor |
| F1 | The environment eventually runs each guest that may run |
| F2 | Reports arrive within their deadline |
| F3 | An observer of a partition is independent of it and reliable |

Other assumptions have no name: hardware enforces what the mappings say, exits arrive as `decode` expects and none is lost, and shared caches, memory bandwidth, power and firmware activity do not change a functional result.

## 4. Mappings (M1 to M8)

Each partition's claimed memory is taken in host address order and packed without gaps from guest-physical address 0. The layout skips a fixed hole, `0xC000_0000` to `0x1_0000_0000` (3 to 4 GiB), and must end at or below `GUEST_LIMIT`, 2^46. An extent that reaches the hole is split there. A table that does not fit the caller's buffer, or memory beyond the limit, is refused whole. Devices appear as grants by PCI address, because a plan names no device windows.

| Name | Definition | Evidence |
|---|---|---|
| M1 | Every mapped host byte belongs to the partition's own claim | proof, tests |
| M2 | Every byte of the claim is mapped | proof, tests |
| M3 | No two mappings of one table overlap, in guest or host space | proof, tests |
| M4 | No host byte is mapped by two partitions | tests |
| M5 | No mapping reaches the monitor's memory, a reservation or unassigned memory | tests |
| M6 | Guest ranges are in order, aligned to the granule, outside the hole and below the limit | proof (order, hole), tests (alignment, limit) |
| M7 | Memory has exactly read, write and execute permission; a device is granted only to its owner and never with execute; unknown permission bits are never granted | proof (memory), tests |
| M8 | Translation equals its definition: the guest address of a claimed byte is the number of claimed bytes below it, moved past the hole. Translation is injective | proof (definition), tests |

The proof `layout_is_the_definition` covers any two sorted, disjoint, 4 KiB-aligned host extents below 2^40 and every guest address. Tests use random plans of up to four partitions and a second definition of translation. `check_tables` in `invariant` checks M1 to M7 on given tables.

**Not modeled:** second-level page table formats, page sizes, caching attributes, translation caches, IOMMU tables, device windows. Building real tables from these mappings is unspecified.

## 5. Exits (E1 to E5)

A `RawExit` is a record of numbers. Its reason codes are labeled after the basic exit reasons of the Intel SDM; the labels cover only the reasons listed in `exit::reason`. `decode` turns it into an `Exit`, and `handle` gives one `Outcome`: resume, emulate, inject a fault, pass on the guest's request for its own reboot or shutdown, fail the partition, or withdraw the platform guarantees.

| Name | Definition | Evidence |
|---|---|---|
| E1 | `decode` is total: every reason value with every other field decodes, an unknown one to `Exit::Unknown` | proof, tests |
| E2 | `handle` is total and its outcome names no partition. An outcome reaches the platform only for exits that guest instructions alone cannot cause, given a correct monitor: inconsistent tables, a machine check outside the partition's memory, or a refused entry not caused by guest state | proof, tests |
| E3 | An unknown exit fails the partition | proof, tests |
| E4 | No register whose effect reaches other cores passes through to hardware; every register not in the table is denied | proof, tests |
| E5 | The outcome depends only on the exit and the exiting partition's own table | tests, structural |

The proof of E1 to E3 covers every value of every `RawExit` field against one fixed table of two mappings.

Choices the model makes:

- An access outside the partition's memory fails the partition; it is not reflected to the guest.
- A refused entry is attributed by its reason. Invalid guest state (33) fails the partition and reports a defect. A failure to load registers (34) is a monitor integrity failure. Any other reason is unknown.
- A memory exit for an access the table allows also fails only the partition, with a defect report, although it is evidence that a table is wrong.

**Limits.**

- There is no complete classification of VM exit reasons. Reasons without a label are unknown and fail the partition.
- **A machine check is classified as partition-local solely because its address translates in the partition's table.** The model does not consider the kind of error, whether it was corrected, whether the address was valid, or whether processor state was damaged. How a real report would yield a guest-physical address is not specified.
- Halt, external interrupt and timer exits simply resume the guest. Interrupt delivery and idling are not modeled.

## 6. Failure scope

`scope::classify` maps an affected core, device or host address to a `Containment`: a set of partitions, monitor integrity, platform, or unknown. Section 4 of [partition operations](partition-operations.md) gives the rules. For a memory address the model uses the owner only and considers no domain.

## 7. Lifecycle (L1 to L14)

A partition is stopped, running, failed or quarantined, with at most one operation in progress. In `lifecycle` each step takes one tick.

| Operation | From | To | Steps |
|---|---|---|---|
| start | stopped | running | revalidate, load, launch |
| stop, guest shutdown | running | stopped | revalidate, quiesce, reset devices |
| restart, guest reboot | running | running | revalidate, quiesce, reset devices, scrub, load, launch |
| recover | failed | running | revalidate, quiesce, reset devices, scrub, observe, load, launch |

A failed step marks the resources it touches (cores, memory, devices) as uncertain and fails the partition; a step that fails during recovery quarantines it instead. A failed revalidation only ends the operation. A fault stops every partition in its scope and leaves it failed, including one that was stopped. A quarantined partition stays quarantined.

| Name | Definition | Evidence |
|---|---|---|
| L1 | Every record is consistent: the operation fits the phase and step; the guest runs exactly when phase and step say so; stopped and running partitions have no uncertain resource, nor has an operation other than recovery, nor recovery after it observed; a quarantined partition has no operation | proof (inductive), tests |
| L2 | An input that concerns one partition leaves every other record unchanged | proof, tests |
| L3 | A tick advances each partition from its own record and the platform flag alone | proof, tests |
| L4 | An authorization is accepted at most once: accepted numbers only grow | proof (inductive), tests |
| L5 | A refused, repeated or ignored input changes nothing | proof, tests |
| L6 | An operation completes exactly when all its steps have run, one per tick, revalidation first | tests |
| L7 | Quarantine is final within a plan | proof, tests |
| L8 | No operation changes a partition's assigned resources | structural: the engine holds no resource assignment |
| L9 | While one partition is operated on, each running peer advances on every tick and its phase, version and launch count do not change | tests |
| L10 | One input visits at most `2n + 2` records for `n` partitions | proof, tests |
| L11 | The management endpoint going down or coming back touches no partition record | proof, tests |
| L12 | Renaming partitions renames the results: no position is special | tests |
| L13 | The allocation-free model and its reference agree on every response, event and record | tests |
| L14 | The source of a request changes nothing | proof, tests |

L1 has to be stronger than what reachable states need. Without the clause about recovery after its observation, L1 holds in every reachable state but is not preserved from every state it allows, and the induction fails.

`lifecycle` has no platform recovery: once the platform guarantees are withdrawn, no operation passes revalidation again. `progress` adds it.

## 8. Asynchronous progress (S1 to S20, V1 to V6)

`progress` removes two simplifications of `lifecycle`. A step is a command to an environment, which may report completion late, twice, out of order or never. And a guest advances only when the environment runs it, not on every tick.

Each awaited step has a deadline of `STEP_BUDGET` (4) ticks of the monitor's logical clock. A tick has no duration. Revalidation happens when the operation is accepted. A quiesce or launch that is not confirmed in time leaves both cores and memory uncertain, because the processor may still run the guest and write its memory.

### Safety

| Name | Definition | Evidence |
|---|---|---|
| S1 | Every record is consistent with itself and the clock: phase, operation, awaited step, deadline, instance number, uncertainty and running | proof (inductive), tests |
| S2 | An input about one partition changes no other record | proof, tests |
| S3 | A clock tick acts on each partition from its own record | proof, tests |
| S4 | A report that is not for the awaited step of the current instance changes nothing | proof, tests |
| S5 | A refused, repeated or ignored input changes nothing | proof, tests |
| S6 | A failure not attributable to partitions stops every partition and withdraws the platform guarantees. Unknown is never local | proof, tests |
| S7 | Containment and platform recovery start no guest; platform recovery changes no partition record | tests |
| S8 | Quarantine is final | tests |
| S9 | After an escalation, only a new observation of the platform counts as evidence for its recovery | tests |
| S10 | Failures in disjoint scopes commute | tests |
| S11 | One input does at most `2n + 2` units of work | proof, tests |
| S12 | Renaming partitions renames the results | tests |
| S13 | While the platform guarantees are withdrawn, no guest runs and no operation is in progress | proof (part of S1), tests |
| S14 | Instance containment acts only on the instance it names, partition containment on whichever occupies the partition | tests |
| S15 | Platform recovery is accepted only for the current failure epoch and current evidence; a later escalation invalidates both | tests |
| S16 | Only the configured sequencer's numbers are accepted, each at most once within its scope | tests |
| S17 | Without freshness no operation is in progress, the clock is not read, and nothing that needs freshness is accepted | proof (no operation in progress), tests |
| S18 | A revocation takes effect when, and only when, the monitor accepts it | tests |
| S19 | Operation instance numbers, execution epochs and failure epochs are not reused; once used up, what would reuse them is refused | proof (instance numbers, part of S1), tests |
| S20 | Without freshness, partition-wide or platform-wide containment is accepted only under a configured emergency authorization policy | proof, tests |

### Progress

| Name | Definition | Status |
|---|---|---|
| V1 | Every awaited step completes or fails within `STEP_BUDGET + 1` ticks, so an operation ends within `(steps - 1) * (STEP_BUDGET + 1)` ticks | tests; the deadline bound is part of S1. Depends on A1 |
| V2 | An environment that answers every command correctly within its budget completes every accepted operation, with one report per step after revalidation | tests, for such environments. Depends on F2 |
| V3 | A unit of guest execution counts exactly when the partition is running, and nothing about another partition changes that | tests; follows from S2 and S3 |
| V4 | A peer actually advances | **assumed**, by F1. A test shows a peer that is never scheduled makes no progress |
| V5 | A verdict about a peer is valid | only relative to F3; missing samples make it inconclusive |
| V6 | A failed partition is eventually recovered | **not a property**: recovery needs an authorization |

Budgets are per partition. A pool of operation slots shared by all partitions would let one partition's operation decide another's request; a test demonstrates this for the rejected design.

## 9. The composed system and the demonstration

`system::System` builds every table before the engine exists, or returns an error and nothing. It handles each exit against the exiting partition's own table and keeps a bounded log per partition; a full log drops its own oldest report and counts it.

`demo` makes each partition the target in turn for restarts, stop and start pairs, and crash and recovery pairs, while an observer samples the others. A missed sample makes the verdict inconclusive, an observed disturbance makes it a failure, and one partition alone proves nothing. Latency is reported in ticks and marked not measurable.

## 10. Known limitations

- **The reference models are not independent.** `reference` and `progress_reference` share vocabulary, step lists, helper functions and constants with the models they check, and come from the same reading of the rules. Agreement shows that two formulations of one reading agree. An error in the reading, or in a shared step list, passes unnoticed.
- **The partition version is a 32-bit counter that wraps.** An authorization that was issued but never presented could match again after 2^32 changes. Numbers used once still prevent replay of an accepted authorization. Execution epochs, instance numbers and failure epochs are also 32 bits, but are refused at their end instead of wrapping.
- **Instance containment is bound to the count of confirmed launches.** The execution epoch grows when a launch is reported complete, not when it is commanded. Until then a launching instance carries the previous epoch, so an order naming the previous instance is accepted and ends the launch.
- Conditions are checked once per operation. If the live machine stops matching the plan after revalidation, the operation in progress continues.
- An exit reported for a partition that is not running is ignored here. The execution model treats it as a monitor integrity failure (section 7 of [execution contracts](execution-contracts.md)). The two have not been reconciled.
- Copying an image is one abstract step. Where the image comes from, and how it is checked again before a restart, is not specified.
- No duration, processor cost, console bandwidth or memory bandwidth is modeled. The models show no shared budget in their own bookkeeping; they do not show that one partition's scrub or exit load cannot delay another.
