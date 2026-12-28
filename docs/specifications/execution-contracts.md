# Execution contracts

Contracts that a future implementation of guest execution would have to keep: what starts a guest, under which authority, what the guest sees, and what happens when it fails or is restarted. The crate [`crates/execution-model`](../../crates/execution-model) models them as safe host-only Rust.

**Status: model only. No guest execution is implemented.** Nothing enables hardware virtualization, builds a page table or enters a guest. The crate is not a dependency of the boot stage or the monitor. A statement below that something "must" hold is a requirement on future code, not a description of existing code.

## 1. Triggers

A trigger is what caused an event. It says nothing about permission.

| Trigger | Meaning | Applies when the partition is |
|---|---|---|
| `Boot` | the first start | defined |
| `OperatorRestart` | an operator asks for a restart | running, stopped or failed |
| `GuestReboot` | the guest asks to reboot itself | running |
| `GuestCrash` | the guest failed and is to run again | failed |
| `Reassignment` | resources are to change holder | in any state but contained |
| `Reclamation` | a processor withdrawn from service is to become eligible again | in any state but contained |

No request is taken while a start is in progress, or for a contained partition.

The first start has the authority `Plan`: a plan validated by `openpar-core`, started under an **experimental execution authorization**, meaning permission to run an experiment in a named environment. It is **not a hardware admission**, which is impossible (section 6 of [partition operations](partition-operations.md)). The existing bootstrap manifest covers entry to the monitor only. No manifest for a guest image exists.

## 2. Authority mapping

Each trigger is permitted by exactly one authority. No authority stands in for another. The health of the partition's physical resources (section 3) then decides the mechanism. This table is `restart::decide`.

| Trigger | Authority | All resources established | Some pending revalidation, none quarantined | Any quarantined |
|---|---|---|---|---|
| `Boot` | `Plan` | A | refused, `NotEstablished` | refused, `Quarantined` |
| `OperatorRestart` | `Restart` | A | refused, `NotEstablished` | refused, `Quarantined` |
| `GuestReboot` | `GuestSelf` | A | refused, `NotEstablished` | refused, `Quarantined` |
| `GuestCrash` | `Recovery` | A | B | refused, `Quarantined` |
| `Reassignment` | `Reconfiguration` | C | C | C |
| `Reclamation` | `Reclamation` | D | D | D |

Any other pair of trigger and authority is refused with `Authority`. How an authority is presented and checked is in [authorities](authorities.md); here it is an input.

## 3. Mechanisms and the partition record

### Mechanisms

| Mechanism | Does | Physical ownership | In the model |
|---|---|---|---|
| **A**, guest start or restart | resets virtual processors and memory, then enters the guest | unchanged | executed as three abstract steps |
| **B**, partition recovery with revalidation | shows each resource pending revalidation to be ready, then restarts | unchanged | decided, then refused |
| **C**, reconfiguration | transfers resources under a newly validated plan | changes | decided, then refused |
| **D**, processor reclamation | establishes that a withdrawn physical processor may be used again | unchanged; returning it to service needs C | decided, then refused |

No mechanism grants the authority of another or satisfies its evidence requirements. A needs no reset of a physical processor. B, C and D are not implemented or modeled beyond the decision; `execution::step` answers them with `Phase`.

### Resource health

| State | Meaning | Returned to use by |
|---|---|---|
| `Established` | known to be in a healthy state | |
| `PendingRevalidation` | kept by its holder; readiness must be shown again | B |
| `Quarantined` | withdrawn from service | only C |

A never uses a resource that is pending revalidation or quarantined. No event in the model improves health.

### The record

`execution::Record` holds the partition's identity, state, execution epoch, current start step, the health and holder of its resources (four in the model), whether its image is compatible and its cores confirmed, and the count of per-processor control structures.

| State | Meaning |
|---|---|
| `Defined` | never started |
| `Starting` | a start is in progress |
| `Running` | the guest may execute |
| `Stopped` | shut down, or a start was interrupted with known state |
| `Failed` | failed, with containment established |
| `Contained` | escalated; nothing is taken any more |

The model keeps these properties for every event. Each has a bounded proof in `verify/execution.rs` and a random test against a reference:

- the holder of a resource never changes, and health never improves;
- a partition is starting or running only with every resource established, and running only after its memory was scrubbed;
- a step is in progress exactly while the partition is starting;
- a refused event changes nothing, and a contained partition takes nothing;
- outside containment, control structures free and held add up to the total;
- the epoch changes only by one, on an accepted start;
- a failure is partition-local only where containment is established.

The proofs cover any one event on any consistent record with 1 to 4 virtual processors, up to 8 control structures and four resources. The assumptions are preserved by each step, so the results extend to event sequences within those bounds.

## 4. Guest images and placement

An image is a kernel, a command line and an optional initial RAM disk, entered at the 64-bit entry of the Linux x86 boot protocol. `image::place` refuses it with the first requirement it breaks, in the order listed, or places it.

| Checked | Requirement |
|---|---|
| I1 | the boot protocol is at least `0x020c`, and the kernel declares the 64-bit entry |
| I7 | the image needs no device |
| I5 | it needs at least one virtual processor and no more than the partition has cores |
| I4 | the command line is not empty, not longer than the kernel allows, and has no NUL before its end |
| I3, alignment | the kernel's alignment is a power of two and at least 4096 |
| I6 | the partition's memory holds everything placed plus the image's stated minimum |
| I2 | a kernel that cannot be relocated has a usable preferred address |
| I3, fit | every object fits |

I2 and the fit requirement of I3 are checked while placing, in the order of the objects. The boot protocol version is a constant of the model; this document does not record a check against the protocol's text.

**Placement** is first fit in address order: boot-parameters page, command line, kernel, initial RAM disk. Each lies inside one guest range, disjoint, aligned, and above 1 MiB. The initial RAM disk ends at or below the kernel's limit. `image::sound` checks those properties, and a bounded proof shows that every placement in two ranges is sound, for kernels and RAM disks up to 256 MiB.

Not modeled: reading an image header, checking an image digest, or the contents of the boot-parameters page. The boot stage loads no guest image.

## 5. Guest-visible memory layout

The guest is told that its memory is a list of guest-physical ranges. They follow from the mappings of [partition models](partition-models.md#4-mappings-m1-to-m8): the partition's extents packed from address 0, skipping the hole from 3 to 4 GiB. `layout::describe` merges mappings that are contiguous in guest space, whatever their host extents.

A guest must see exactly this layout. An access outside it, or without the permission, is a failure (section 7).

**`layout::consistent` checks less than its name suggests.** It accepts a list of ranges if:

- the holder has a claim in the plan, and the list is not empty;
- every range is non-empty, does not overflow, ends at or below the guest limit and avoids the hole;
- ranges are in order and separated by a gap;
- the total size equals the memory the plan gives the holder.

It does not check that the layout starts at 0, that gaps occur only at the hole, that ranges are aligned, or that a range corresponds to any host extent. A shifted, unaligned or wrongly split layout of the right total size passes. Tests show that every layout derived from the plans they try is accepted, and that the specific malformed layouts they construct are refused.

Second-level translation from this layout is not modeled.

## 6. Virtual platform services (not modeled)

A Linux guest needs more than memory and processors. The intended minimum is a console, a timer for each virtual processor, start-up and interrupts among the partition's own virtual processors, a filtered processor identification, a list of permitted machine-specific registers, a static description of processors and memory, a way to request reboot and shutdown, and a defined answer for hardware that is absent. No physical device would be assigned, and no general device emulation framework is intended.

**This list is a plan.** No service is specified in detail. The execution model does not contain them. The `exit` module of the native model contains only abstract outcomes for a few ports, hypercalls and registers.

## 7. Failure classification

### Intended and established scope

Every cause has an **intended** class, what the design means it to be, and an **established** class, what the evidence supports. The established class is never more local than the intended one.

| Cause | Intended | Established with containment shown | Established otherwise |
|---|---|---|---|
| `TripleFault` | partition-local | partition-local | unknown containment |
| `OutsideLayout` | partition-local | partition-local | unknown containment |
| `Forbidden` | partition-local | partition-local | unknown containment |
| `GuestStateEntry` | partition-local | partition-local | unknown containment |
| `Incomplete` | partition-local | partition-local | unknown containment |
| `MonitorStateEntry` | monitor integrity | monitor integrity | monitor integrity |
| `NotRunning` | monitor integrity | monitor integrity | monitor integrity |
| `Unclassified` | unknown containment | unknown containment | unknown containment |

Whether containment is established is an input to the model. **How a monitor would establish it is not specified.**

### Lifecycle on failure

- **Partition-local**: the partition goes to `Failed`, or to `Stopped` if a start was interrupted. It gives its control structures back.
- **Any other class**: the partition goes to `Contained`, its established resources become pending revalidation, and its control structures are kept. The model has no way out of this state. Platform recovery is modeled separately, in [authorities](authorities.md#9-platform-recovery).

### Exits

An `Exit` event is one the monitor took itself on a processor of the partition, handled before that processor enters the guest again. It is synchronous, so it cannot be stale or repeated. A report from anywhere else is an observation (section 9).

An exit while the record is not `Running` is classified as `NotRunning`, whatever cause was reported: the record and the processor disagree. This is sound only if an implementation meets three obligations that the model cannot check:

1. The record becomes `Running` before the entry instruction is issued, so a refused entry is an exit while running.
2. A refused **first** entry is reported as `MonitorStateEntry`, because the monitor built all of the guest's state.
3. The record leaves `Running` only when no processor of the partition executes guest code.

**Limits.** The third obligation needs a procedure for stopping the other virtual processors; **there is no model of quiescence with more than one virtual processor**. The causes above are not a classification of hardware exit reasons, and no complete one exists. The native model classifies its own abstract exits and ignores one from a partition that is not running; the two models have not been reconciled.

## 8. Restart, interruption and exhaustion

### Steps

An accepted start or restart takes a new execution epoch and control structures for its virtual processors, then runs three steps:

1. `Scrub`: clear the partition's memory. Keeping memory across a restart is not defined.
2. `ResetVirtual`: reset the virtual processors to their entry state.
3. `Enter`: enter the guest. The record is now `Running`.

A restart of a running guest goes directly from `Running` to `Starting`. Stopping its processors first is the obligation of section 7, and has no step here.

**Image reload is not specified.** Scrubbing removes the image, and no step puts it back. The lifecycle in [partition models](partition-models.md#7-lifecycle-l1-to-l14) has an abstract load step; this model has none. Where a trusted copy would be kept is undecided.

### Interruption

A start that is interrupted never leaves the partition running. If the state of its resources is known afterward, it is `Stopped` and may be restarted. If not, it is `Contained`.

### Exhaustion

A start is refused before anything changes when the image is not compatible (`Image`), a core was not confirmed (`Cores`), the epochs are used up (`Epochs`) or control structures are lacking (`Structures`). They are checked in that order. Epochs are 64 bits here and never wrap. In the native model they are 32 bits.

## 9. External observations and freshness

An observation is a report about a partition from outside the monitor, such as a console line read by a test harness. It names an execution epoch and a sequence number. `Observer::observe` judges it:

| Judgment | When |
|---|---|
| `Accepted` | it is of the current epoch and newer than the last one accepted |
| `Stale` | it is of an earlier epoch |
| `Repeated` | it is of the current epoch and not newer, whether duplicated or delayed |
| `Future` | it names an epoch that has not begun, which is contradictory |

Only an accepted observation changes the observer or counts as evidence. A missing or rejected observation makes a result inconclusive, never successful. An observation is not an exit and never changes the partition record.

The observer does not check who sent an observation or whether it is true.

## 10. Known limitations

- **From parked to guest.** The experimental monitor parks the processors it initializes. No document or model yet says how a parked processor would start executing a guest.
- **The reference model is not independent.** `reference` uses the types and constants of the model it checks and comes from the same reading of these contracts. Agreement is not independent confirmation.
- Quiescence with several virtual processors, second-level translation, virtual platform services and image reload are not modeled, as stated above.
- Resource health becomes pending only in an escalated failure, which is terminal here. Mechanism B is therefore never decided in a sequence that begins with a new record; tests and proofs reach it from constructed records.
