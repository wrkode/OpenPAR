# Boot stage

The boot stage is a native UEFI application that validates an experimental plan, leaves boot services and either halts or transfers to the experimental monitor. This document specifies its inputs, its decisions and the ways it can end.

## 1. Scope and status

The boot stage is implemented and experimental. It runs only under QEMU TCG with OVMF. It has never run on a physical machine, it starts no guest, it admits no hardware, and nothing here supports an isolation claim.

It has two parts:

| Part | File | Content |
|---|---|---|
| Safe logic | `crates/boot-stage/src/lib.rs` | Every decision, behind a `Platform` trait, tested on the host with simulated firmware. The crate forbids `unsafe` |
| Firmware interface | `crates/boot-stage/src/firmware.rs` | Firmware calls, reads of firmware memory, the exit, the transfer and the halt. It builds only for UEFI, so no host test, deliberate fault or proof reaches it |

The boot stage depends on `openpar-core` for the ownership check, on `openpar-native-model` for the contracts, and on `openpar-tables` for reading ACPI tables. It does not use the discovery probe's library, and it changes nothing about the probe.

The firmware boot manager starts it. It reads four files from the root of its own volume. A missing, unreadable or larger file (more than 1 MiB) is a refusal.

| File | Content |
|---|---|
| `MANIFEST.TXT` | The experimental bootstrap manifest (section 2) |
| `INVENT.BIN` | The inventory encoding (section 4) |
| `PLAN.BIN` | The plan encoding (section 4) |
| `MONITOR.BIN` | The monitor image: the inert placeholder, or an executable image |

## 2. The experimental bootstrap manifest

No plan is admitted for hardware in this project, so the boot stage cannot read an admission. It reads a different document that cannot be mistaken for one. The contract is `crates/native-model/src/bootstrap.rs`.

A version 1 manifest is exactly these lines, in this order, each once and each ended by a newline:

```text
openpar-experimental-bootstrap 1
purpose emulation-only
admission none
environment qemu-ovmf
plan <64 lowercase hexadecimal digits>
inventory <64 lowercase hexadecimal digits>
sequencer <decimal number>
monitor <64 lowercase hexadecimal digits> inert
```

A version 2 manifest starts with two other lines and names an executable monitor. The rest is the same:

```text
openpar-experimental-bootstrap 2
phase n1c
...
monitor <64 lowercase hexadecimal digits> executable
```

| | Version 1 | Version 2 |
|---|---|---|
| Name in the code | `n1b` | `n1c` |
| Phase line | none | `phase n1c`, required |
| Monitor kind | only `inert` | only `executable` |
| What the boot stage does | leaves boot services and halts | loads the monitor and transfers to it |

`n1b` and `n1c` are historical words of the format. They have no other meaning. Version 1 carries no phase line, so a version 1 manifest that contains one is refused.

The digests are SHA-256 over the bytes of each file. They identify content. They authenticate nothing, because nobody signs the manifest. The `sequencer` value names the [sequencing authority](authorities.md). The boot stage requires it to be a canonical 32-bit decimal number and does nothing else with it.

The parser refuses anything that is not the canonical form:

| Error | Cause |
|---|---|
| `AdmissionRecord` | The text begins like a decision record (`openpar-admission`). This is checked first |
| `Header` | Another header, a missing phase line in version 2, or text that is not UTF-8 |
| `Line(n)` | Line `n` after the header is missing or out of order, or something follows the last line |
| `Purpose`, `Admission`, `Environment` | A value other than the required one |
| `DigestText(n)` | A digest that is not 64 lowercase hexadecimal digits |
| `Sequencer` | A number that is not canonical |
| `MonitorNotAllowed` | A monitor kind that the version does not allow |

The inert placeholder is a fixed image of 4096 bytes: a magic, a sentence that says what it is, and zeros. It holds no code and is never entered. Before the exit the boot stage compares the monitor file with the digest and the kind: another digest is `DigestMismatch`, and a placeholder called executable, or another image called inert, is `KindMismatch`.

## 3. The environment

The manifest's `environment qemu-ovmf` is a statement by whoever wrote it. The boot stage therefore confirms the environment itself, before it reads any other input. Both conditions must hold:

- CPUID leaf 1 has the hypervisor bit (ECX bit 31), and leaf `0x40000000` returns `TCGTCGTCGTCG` or `KVMKVMKVM` followed by three zero bytes;
- the firmware vendor in the UEFI system table starts with `EDK II`.

Otherwise it refuses with `environment not-qemu-ovmf`.

This is a guard against running by accident on the wrong machine. It is not a security check. A KVM guest on any host passes the CPUID part, other firmware built from EDK II can carry the same vendor string, and a hypervisor can present any values it likes. All runs of the project use TCG.

## 4. Inputs are device-free encodings

`openparctl` parses the canonical text formats, and it needs the Rust standard library, which a UEFI program does not have. The boot stage reads binary encodings of the structures that `openpar-core` validates. They are prepared on the host. The contract is `crates/native-model/src/bundle.rs`.

All numbers are little-endian. Every list is a 32-bit count followed by its entries, and a count above 4096 is refused.

| Encoding | Magic | Content, in order |
|---|---|---|
| Inventory | `OPARINV1` | platform label, granule, SMT state, nodes, processors (APIC ID, core, socket, node, kind), memory extents with their node, reserved extents with a reason |
| Plan | `OPARPLN1` | monitor processor mode (dedicated or resident), then claims: holder, cores, memory extents |

A wrong magic, a truncated encoding, trailing bytes, an undefined value and a list that is too long each have their own error.

**There are no devices, dependency domains, caches or features in these encodings.** Boot-stage plans are device-free. The inventory is passed to the validator as a complete list of zero devices, and the validated plan rests on a declared description. Its guarantees are ownership and placement against that declaration. They are never evidence that anything was observed, and validation is not admission.

## 5. What the UEFI Specification says about leaving boot services

The design rests on five points of the UEFI Specification, Release 2.10. They were compared with the text of that release. The table paraphrases, and the specification is the authority.

| Point | Sections | What the specification says | What the boot stage does |
|---|---|---|---|
| U1 | 7.4.6, 7.2 | After a failed `ExitBootServices` the loader must fetch the memory map again and retry. Firmware may already have shut down part of boot services. Only Memory Allocation Services should be called from then on (a recommendation) | Calls only `GetMemoryMap` and `ExitBootServices` after the first attempt, and tries at most twice. The specification sets no bound on retries |
| U2 | 7.4.6, 2.3.2 | After success no boot service may be used. Runtime services remain | Makes no firmware call at all, runtime services included |
| U3 | 7.4.6, 7.1.2 | Exit notifications run inside the call. Their functions must not use memory allocation services or depend on timers | Registers no notification function |
| U4 | 3.1.2, 7.5.1 | The boot manager arms a five-minute watchdog before it starts the image. A successful exit disables it | Does not touch the watchdog. After two failed attempts it may still be armed, so firmware may reset the halted machine later |
| U5 | 7.4.5, 7.4.6 | `Exit` is a boot service, and returning from the entry point is equivalent to it | Never returns and never calls `Exit` once an exit has been attempted |

The specification permits a partial shutdown, so what happens after a failed first attempt depends on the firmware. Only the behavior of OVMF has been observed.

These points define the failure boundaries that the rest of this document uses:

| Boundary | Starts at | A failure means |
|---|---|---|
| F0 | the start of the program | a refusal: a line on the console and a return to the boot manager |
| F1 | the first `ExitBootServices` attempt | one retry with a fresh map, then a halt. No firmware rollback is assumed |
| F2 | a successful exit | a halt with a terminal code |
| F3 | the transfer to the monitor | the monitor's own outcomes, see [monitor](monitor.md) |

## 6. The flow before the first exit attempt

Everything in this section happens inside boundary F0. Every refusal prints `verdict refused <reason>` and returns to the boot manager with the status `EFI_ABORTED`.

Both versions begin with the same steps:

1. Read and parse the manifest for the version that its header names.
2. Confirm the environment (section 3).
3. Read the other three files. Check the digests of the inventory and the plan, then the digest and the kind of the monitor image.
4. Decode the inventory and the plan, and validate the plan with `openpar-core`, the one validator.
5. Compare the live machine with the inventory.

The comparison covers two things and nothing else. The APIC identifiers that the MADT marks enabled must be exactly those of the inventory. Every memory extent of the inventory must lie in memory that this boot's memory map reports as loader, boot services or conventional memory (types 1, 2, 3, 4 and 7), and no two entries of the map may overlap. Cores, sockets, nodes, reserved ranges and devices are not compared.

A version 1 run then prepares the version 1 handover block (section 7), checks it with the decoder, prints its digest and its bytes in hexadecimal, and prints `verdict ready-for-exit`.

A version 2 run continues:

6. **Boot instance.** Draw 64 bits with `RDSEED`, with at most 64 tries. A processor without `RDSEED`, a source that keeps failing, 0 and all ones are refused with `identity unavailable`.
7. **Image.** Read the monitor image strictly: a 64-bit little-endian x86-64 executable ELF file with at most 16 program headers, loadable segments inside the file and at their physical addresses, no overlap, and the entry point in an executable segment. The [placement](monitor.md#4-handover-contract-version-2) that follows from its base must fit one extent of the monitor's memory in the plan.
8. **Allocations.** Allocate every extent of the monitor's memory at exactly the planned address, and one start-up page below 1 MiB, all as loader data.
9. **Load.** Copy the segments and fill the rest of each with zeros. The firmware interface writes only inside pages that it allocated for this purpose.
10. **Bootstrap processor.** Find the running processor's APIC identifier in the inventory. Take the local APIC base from the 32-bit field of the MADT header. An address override entry in the MADT is not consulted.
11. **Final map.** Read the memory map after the last allocation and normalize it.
12. **Block.** Prepare and encode a version 3 block, check it with the decoder the monitor uses, write it into the monitor's block area, and print it. Then print `verdict ready-for-transfer`.

The refusal reasons, as printed after `verdict refused`:

| Reason | Meaning |
|---|---|
| `missing FILE` | a file is missing, unreadable or too large |
| `manifest ERROR` | section 2 |
| `environment not-qemu-ovmf` | section 3 |
| `digest FILE` | the inventory or the plan has another digest |
| `entry ERROR` | the monitor image has another digest or kind |
| `encoding FILE ERROR` | section 4 |
| `ownership findings=N CODES` | the validator refused the plan. At most eight codes are listed |
| `discovery ERROR` | no or an invalid MADT, other processors, no memory map, overlapping map entries, memory that is not RAM, or a bootstrap processor outside the inventory |
| `identity unavailable` | step 6 |
| `image ERROR` | step 7 |
| `unavailable monitor-memory`, `unavailable startup-page` | step 8 |
| `load` | a write outside the allocated pages |
| `handover ERROR` | the prepared block failed its own check or does not fit its area |
| `monitor not-inert` | defense in depth: the entry decision contradicts the manifest version |

### Who holds a resource, and when it can change

`handover::may_transfer` lists every change of holder the design allows, and refuses the rest:

| Stage | From | To |
|---|---|---|
| Before the exit | firmware | the boot stage |
| Handover | the boot stage or firmware | the monitor, a partition, or unassigned |
| Run time | a partition | withdrawn, for that same partition |
| Reconfiguration | withdrawn, unassigned or a partition | a partition or unassigned |

Nothing returns to firmware or to the boot stage after handover, and the monitor's resources never change hands. This is a host-side model with a test that enumerates the combinations of stage and holder. The run-time and reconfiguration rows are model only.

## 7. The version 1 handover block

The handover block is what the boot stage tells the monitor. Version 1 (`crates/native-model/src/handover.rs`) carries ownership and failure scope. A version 1 run prepares, checks and prints it, and no monitor accepts it. Versions 2 and 3 extend it for a real transfer: see [monitor, section 4](monitor.md#4-handover-contract-version-2) and [processor initialization](processor-initialization.md).

All numbers are little-endian:

| Field | Size |
|---|---|
| magic `OPARHND1` | 8 bytes |
| version, 1 | 2 bytes |
| plan identity | 8 bytes |
| boot identity | 8 bytes |
| counts: holders, cores, extents, devices, scope entries, map entries | 6 times 4 bytes, each at most 65536 |
| holders: tag and partition index, then the number of cores, extents and devices | 14 bytes each |
| cores | 4 bytes each |
| memory extents: start, end | 16 bytes each |
| devices: segment, bus, device, function | 5 bytes each |
| scope entries: resource, class, partitions | 9 bytes each |
| map entries: kind, start, end | 17 bytes each |
| SHA-256 of everything before it | 32 bytes |

- **Holders.** The monitor comes first, then partitions 0, 1 and so on, at most 16. Each holder takes the next entries of the core, extent and device lists.
- **Scope table.** For every core and device that somebody holds, it states how far a failure there reaches: named partitions, the monitor's integrity, the platform, or unknown. The boot stage derives it from the validated plan. A lookup for a resource that the table does not name answers unknown, never local.
- **Map.** In version 1 these are the inventory's memory and reserved extents, not the firmware's memory map.
- **Identities.** The plan identity is the first 8 bytes of the plan encoding's digest, read as a big-endian number. In version 1 the boot identity is derived from the manifest's digest in the same way, so it is the same on every boot of the same media. Version 2 replaces it with a value drawn at each boot.

The decoder checks magic, version, digest, layout, the two identities it was told to expect, and then the structure: holders in order with cores and memory, counts that add up, and a scope table that is sorted, has one entry per held resource and names existing partitions. A partition's entry must include that partition if it is local at all, and a monitor resource may never be local. The decoder does not judge whether a classification is right. A block that fails any check is refused as a whole.

## 8. The exit, the transfer and the terminal codes

After the preparation the default build prints `exit attempt`, reads the memory map and calls `ExitBootServices`. No firmware call comes between the last two. If the call fails, both are repeated once. From the first attempt on nothing is printed.

After a successful exit, a version 1 run halts. A version 2 run normalizes the map of the successful attempt and compares it with the map in the block. If they differ, it halts. Otherwise it masks interrupts and jumps to the monitor with four values in registers:

| Register | Content |
|---|---|
| RDI | the physical address of the block |
| RSI | its length in bytes |
| RDX | the boot instance |
| R8 | the experiment selector, always 0 in a default build |

Every halt of the boot stage masks interrupts and leaves its code in RAX, where an observer outside the machine can read it:

| Code in RAX | Name | Meaning |
|---|---|---|
| `0x4e31b00000000001` | exited | boot services left, no monitor to enter |
| `0x4e31b00000000002` | exit-failed | both attempts failed, or the memory map could not be read |
| `0x4e31b00000000003` | map-changed | the map of the successful exit differs from the block's. The monitor is not entered |
| `0x4e31b000000000ff` | panic | a panic, wherever it happened |

For the first three, RDI holds the number of attempts made, and RSI and RDX the status that firmware returned to each. A panic can also end the program before the exit. It then halts instead of returning to the boot manager.

## 9. Experiments and failure injection

Failure injection exists only behind the Cargo feature `emulation-experiments`. The default build contains no injection code. `tools/check.sh` builds it and searches the binary for the injection strings.

An experimental build reads a file `INJECT.TXT` from its volume. It departs from the default build in these ways:

- `change-map-once` and `change-map-twice` allocate one page between reading the memory map and `ExitBootServices`, once or for both attempts, so that the map key is stale and firmware refuses the exit. The second form allocates after a failed attempt. The specification still allows that (U1), but the default build never does it.
- The names of block faults (for example `block-corrupt`, `boot-mismatch`) alter the block or the registers after the block was checked.
- `occupy-monitor` and `occupy-startup` take the memory that the transfer needs.
- `scrub-heap` overwrites the boot stage's heap just before the jump, to test whether the monitor depends on it.
- The remaining names select an experiment that an experimental monitor performs, through R8.

An unknown text or an absent file injects nothing. [Emulation](../verification/emulation.md) lists the experiments, their expected outcomes and how to run them. Controls run some of the same injection files with the default build, which must ignore them.

## 10. Limitations

- **The firmware interface has no host evidence.** The retry decision, the map comparison and the refusals are tested on the host. The calls themselves, the copy loop, the exit sequence and the jump run only under emulation.
- **Firmware pointers are trusted.** The system table and the boot services table are checked for null. The console output pointer and the configuration table pointer are not.
- **Reserved memory can be read.** Reads of ACPI tables are limited to types 0 to 7, 9 and 10 of the memory map. Type 0 is reserved memory, and the memory attributes are ignored. No effect under OVMF is known. Other firmware may differ.
- **Refusals free nothing.** The heap (8 MiB of loader data) and any memory taken for the monitor stay allocated when the boot stage returns to the boot manager.
- **The console is bounded.** At most 200 lines are printed and later ones are dropped, the verdict included. The block takes one line for every 32 bytes, so a block of about 6 KiB or more hides the verdict from the harness.
- **The monitor's pages are loader data.** Firmware that enforces no-execute on data pages would fault at the jump to the monitor.
- **The boot instance is not a freshness guarantee.** Whoever controls the platform controls the random source, and nothing proves to anybody else that a value was drawn.
- **ACPI 2.0 is required.** The MADT is found only through an ACPI 2.0 root pointer and an XSDT.
