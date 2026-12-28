# Processor initialization

After the monitor has verified its handover block it starts the processors that the plan assigns, has each confirm itself, parks them, and accounts for every processor and every byte of the memory map. This document specifies that process and the evidence it produces.

## 1. Scope and status

The contract and the accounting are safe code in `crates/native-model/src/handover_v3.rs` and `crates/native-model/src/bringup.rs`, tested on the host and in part covered by bounded proofs. The start signals and the start-up code are in the monitor's privileged interface, which runs only under QEMU TCG with OVMF.

"Started" means that a processor ran monitor code and parked. No partition workload runs on any processor, including those a partition owns. Nothing here shows isolation, and no processor of a physical machine has ever been started this way.

## 2. Handover contract version 3

Version 3 wraps a complete [version 2 block](monitor.md#4-handover-contract-version-2) and adds a processor table. All numbers are little-endian:

| Field | Size |
|---|---|
| magic `OPARHND3` | 8 bytes |
| version, 3 | 2 bytes |
| length of the inner block | 4 bytes |
| the inner version 2 block, with its own digest | as stated |
| APIC ID of the bootstrap processor | 4 bytes |
| number of processors, 1 to 256 | 4 bytes |
| processors: APIC ID, core, socket, state | 13 bytes each |
| SHA-256 of everything before it | 32 bytes |

The boot stage lists every processor of the inventory as *enabled*, and every further processor that the MADT names without enabling it as *unavailable*, with no core and no socket. The table does not repeat who owns a processor. That follows from its core.

The decoder checks magic, version, digest and layout, then the inner block with all its checks and its binding, then the table:

| Error | Refused because |
|---|---|
| `Count` | there is no processor, or more than 256 |
| `Duplicate` | one APIC ID is listed twice |
| `Unaddressable` | an enabled processor has an APIC ID of 255 or more. The 8-bit destination of the xAPIC cannot name it, and 255 is its broadcast |
| `Contradictory` | an unavailable processor has a core or socket, an enabled one lacks one, or the processors of one core name different sockets |
| `Missing` | somebody holds a core that has no enabled processor |
| `Bootstrap` | the bootstrap APIC ID is not an enabled processor on the bootstrap core |

Versions 1 and 2 are refused as unsupported versions.

## 3. Ownership and the bring-up sequence

| Owner | Which processors |
|---|---|
| monitor, or partition N | those on a core that this holder has in the plan |
| unassigned | enabled processors on a core that nobody holds |
| unavailable | processors that the platform does not enable |

The monitor **must start** every enabled processor that the monitor or a partition owns, except the bootstrap processor, which is already running. It never starts any other.

### Resources, prepared before the first signal

1. The number of stacks needed must fit the free heap. Otherwise the monitor refuses with `resources` before it allocates or signals anything.
2. Each processor to be started gets a stack of 16 KiB from the heap and one entry in the **resource table**: its APIC ID, an experiment selector (0 in a default build) and the top of its stack.
3. The start-up code is copied into the start-up page, and its fields are filled in.

From the first signal on, nothing in the table or the page is written by the monitor again.

### Lookup by identity

A started processor begins in real mode at the start-up page and moves through protected mode to 64-bit mode on the monitor's page tables. It reads its own APIC ID with CPUID (leaf `0xb` if present, else leaf 1), searches the table for it, and loads the stack of the entry it finds. A processor that finds no entry halts there with code `0x4e31c100000000a1` and writes no memory.

The point of the lookup is lateness. The monitor stops waiting for a processor after a deadline, but the processor may still arrive later. If all processors shared one stack field that is rewritten before each signal, a late one would take the next one's stack. With a complete table and a lookup by hardware identity, no processor can receive another's resources, however late it is.

`crates/monitor/tests/resources.rs` checks this design on the host. It replays every interleaving of a small model with three processors, rejects the shared field and three plausible mistakes, and accepts the table. A bounded proof covers the lookup function `bringup::slot`. Both are evidence about the design. That the assembly implements it rests on inspection.

No stack, table entry or start-up page is reused or released within a boot. A timeout ends a wait. It never establishes that something is free.

### Signals and waits

```mermaid
sequenceDiagram
    participant B as Bootstrap processor
    participant A as Started processor
    B->>B: stacks and complete table, start-up page
    B->>A: INIT, wait 10 ms
    B->>A: start-up signal, wait 1 ms
    B->>A: start-up signal
    A->>A: own APIC ID, own table entry, own stack
    A->>B: confirmation record
    A->>A: park (interrupts masked, halted)
    B->>B: next processor, after the confirmation or the deadline
    B->>B: grace period, accounting, verdict
```

The processors are started one after another in the order of their APIC IDs. After the last one the monitor waits a grace period for late and duplicate confirmations. It then sends INIT, and no start-up signal, to every enabled processor other than itself that has not confirmed with its own identity on its own stack. This **hold** covers unassigned and missing processors. The reason was found under emulation: OVMF leaves the processors it had started running its own code, in memory that is free after the exit.

| Constant | Value |
|---|---|
| after INIT | 10 ms |
| between the start-up signals | 1 ms |
| prompt limit | 100 ms |
| deadline | 1000 ms |
| grace period | 2500 ms |

Time comes from the time-stamp counter, calibrated for 10 ms against channel 2 of the legacy timer. If the timer does not answer, the monitor refuses with `timer`. The monitor prints the duration of the bring-up and a computed bound for its number of processors. The values are chosen for emulation and say nothing about hardware.

## 4. Confirmations, accounting and verdicts

A confirmation is one record in a log of 64 entries: the identity under which the processor found its entry, the APIC ID it reads again from CPUID, the time, its stack pointer, and a completion flag written last.

| Term | Meaning |
|---|---|
| prompt | accepted within the prompt limit |
| delayed | accepted after the prompt limit, within the deadline. Counted |
| late | after the deadline. Counted, never accepted |
| duplicate | a further confirmation of the same processor |
| contradictory | the two identities differ, or the processor was not to be started |
| interference | the stack pointer lies outside the stack of the processor's own entry |
| incomplete | the completion flag is not set, or the record was lost because the log was full |
| missing | a processor that had to start has no accepted confirmation |

The verdict is **initialized** only if every processor that had to start confirmed exactly once, in time, with its own identity, on its own stack, and no record was contradictory, late or incomplete. Anything else is **bring-up failed**, and the first problem in this order is named:

| Rank | Failure | Kind in RDI | RSI |
|---|---|---|---|
| 1 | interference | 4 | the APIC ID of the entry |
| 2 | contradictory | 1 | the reported APIC ID |
| 3 | duplicate | 2 | the APIC ID |
| 4 | incomplete | 5 | the number of records, not an APIC ID |
| 5 | missing | 3 | the APIC ID |

A late confirmation is never the named failure, because its processor is always also missing or duplicated.

The monitor prints the counts on one line that begins `monitor processors expected=`. It accounts the memory map as well: monitor, partitions, start-up page, boot stage, unassigned and reserved must add up to the total.

The **normalized accounting** leaves out everything that depends on time or on the boot instance. The monitor prints its SHA-256, so repeated boots of the same media on the same virtual machine can be compared.

Both verdicts end in a halt. [Monitor, section 5](monitor.md#5-execution-environment-and-outcomes) lists the terminal codes.

## 5. Experiments and the evidence each outcome needs

`tools/uefi/boot.py` gives every run one outcome class. The expectation comes from the input generator, which computes it from the topology and the plan, independently of the monitor.

| Class | Evidence required |
|---|---|
| **SUCCESS** | The bootstrap processor halted with the expected code in two samples two seconds apart. Its record is right: processors observed, boot instance, plan identity. The boot stage and the monitor printed the same boot instance and the same block digest. The accounting line equals the expectation. Every processor is in its expected state. The bring-up ended within its bound |
| **REFUSED** | By the boot stage: exactly the expected refusal on the console. By the monitor: the halt with the refusal code, and a record that names the boot instance handed over |
| **EXPECTED-FAILURE** | The expected terminal failure. For a failed bring-up: the kind and the APIC ID in the record, the accounting line, and every processor's state. For an exception: the vector |
| **FAILED** | Anything else that was observed: another verdict, code, record, accounting or processor state, a bring-up beyond its bound, or an emulator that ended by itself |
| **INCONCLUSIVE** | The evidence itself is incomplete: no verdict in time, no serial output, an unreachable emulator, two samples that differ, a processor missing from the observation, or an injection that left no sign where one is required |

A run counts as correct only if its class is the one expected for it. A timeout or a missing observation is never a success.

The states of the processors are read from outside, through QEMU's monitor:

| Expected state | What is observed |
|---|---|
| `bsp` | halted with the expected terminal code |
| `parked` | halted with the parked code and its own APIC ID |
| `reset` | at the reset vector, and never parked |
| `exception` | halted with the exception code |

[Emulation](../verification/emulation.md) lists the experiments by name. Two points matter for reading them:

- `f7-late-initialization` signals all processors back to back. Its accounting is the same as that of an ordinary run, so by itself it shows nothing. The harness also requires that confirmations arrived in another order than the signals were sent in. That shows overlap in time. It does not show true parallelism.
- `r1-interrupted-initialization` shows that a processor that faults before it confirms is counted missing, and that the monitor still finishes.

## 6. Observer faults

The observer can fail as well as the system. Six cases use the ordinary four-processor machine and disturb only the observation:

| Case | Disturbance | Expected class |
|---|---|---|
| `o1-delayed-observation` | the samples are taken five seconds later | SUCCESS |
| `o2-stale-observation` | the first sample is taken before the final state | INCONCLUSIVE |
| `o3-contradictory-observation` | the second sample is altered | INCONCLUSIVE |
| `o4-missing-observation` | one processor is dropped from the observation | INCONCLUSIVE |
| `o5-observer-failure` | the observer fails | INCONCLUSIVE |
| `o6-interrupted-run` | the observer resets the machine after the transfer | INCONCLUSIVE |

`tools/uefi/test_boot.py` tests the same judgement on synthetic observations, without an emulator.

## 7. What is known about a processor, and by whom

Three kinds of statement are kept apart. [Evidence](../concepts/evidence.md) explains why.

| Kind | Example | Established by |
|---|---|---|
| Requested | INIT and start-up signals sent, a hold sent | the monitor's own record |
| Reported | a complete confirmation | the processor |
| Observed | parked, or waiting at the reset vector | the harness, from outside, and only of the emulator |

From requests and reports the monitor derives one state for each processor: bootstrap, unassigned, unavailable, initialized, or **containment unknown**. The last means that a start was requested and no acceptable confirmation came. The monitor cannot tell whether such a processor runs, where, or whether its hold took effect. It is quarantined: excluded from every later use in this boot, with its resources left allocated.

The monitor never observes that a processor is parked or held. A confirmation says only that the processor was about to park.

## 8. Reinitializing a processor in place: prerequisites

Every repetition today is a fresh boot. Starting a processor again within one boot, or giving it to another holder, is not implemented. `bringup::eligibility` models why: an initialized processor lacks prerequisites R1 to R6, and a quarantined one also lacks R7. **None of them is established.**

| | Prerequisite | Why |
|---|---|---|
| R1 | A state of the parked processor that the monitor can establish by itself, for example through an acknowledgement protocol with a defined meaning of silence | the monitor cannot rest a decision on what an emulator's operator sees |
| R2 | Evidence that INIT holds the processor on the target hardware, in every state it can be in | under TCG a processor already halted with interrupts masked was not observed to react to INIT. Hardware has exceptions of its own |
| R3 | No stale resource survives: stack, table entry, start-up page and log records are reset or replaced, and nobody refers to the old ones | the present invariant forbids any reuse within a boot |
| R4 | A fresh identity for every start, such as a generation number | a late record of the first life must not satisfy the second |
| R5 | Defined semantics for transferring ownership: what the old holder may still affect, and when the new one begins | processors are assigned once, by the plan |
| R6 | Containment of what the processor carries: caches, address translations, model-specific registers, local APIC state, pending interrupts | state from the first life could act in the second |
| R7 | For a quarantined processor, an independent way to establish its state at all | a restart could collide with a processor that still runs unknown code. Some platforms may offer no such way |

Until they are established, a new boot is the only way to use such a processor again.

## 9. Limitations

- **A hold is requested, not verified.** The monitor sends INIT and does not check the effect. It also ignores whether the interrupt controller reported a signal as delivered.
- **The x2APIC path has never run.** The monitor has code that signals through the x2APIC, chosen by the mode it finds in `IA32_APIC_BASE`. Every run so far used the xAPIC. The fallback to CPUID leaf 1 and the halt for an unknown identity have never run either.
- **The local APIC address is not confirmed.** The monitor writes to the address in the block and does not compare it with the hardware register.
- **Unique identities are assumed.** The lookup depends on each processor reading a true and unique APIC ID.
- **Delays compare two counters.** A delay is the started processor's time-stamp counter minus the bootstrap processor's. That the two are synchronized is assumed.
- **The log holds 64 records.** Further ones are lost and counted as incomplete, which fails the bring-up. A plan that starts more than 64 processors therefore always fails.
- **A table for 256 entries, a heap for fewer.** The 4 MiB heap runs out of stacks slightly before the table is full. That is a refusal.
- **An application processor's early faults are invisible.** Until it loads the monitor's IDT, an exception leads to a triple fault. Later, only the first exception in the monitor prints a line. Two processors faulting at once was never exercised.
- **A parked processor is not proof against everything.** A non-maskable or system management interrupt is not excluded, and nothing protects its stack from another processor that runs wild.
- **Emulated timing is not hardware timing.**
