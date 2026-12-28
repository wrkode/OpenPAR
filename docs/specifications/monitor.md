# Monitor: entry and handover

The monitor is the program that keeps running after boot services have ended. This document specifies how it is entered, what it checks before it trusts anything, and how it ends. What it does with the other processors is in [processor initialization](processor-initialization.md).

## 1. Scope and status

The monitor is implemented and experimental. It checks the handover block, starts the processors that the plan assigns, parks them, prints a report and halts. It runs only under QEMU TCG with OVMF.

It runs no guest, uses no virtualization extension, programs no DMA or interrupt remapping, and accepts no management request. It has never run on a physical machine. Nothing here shows isolation between partitions.

Its first console line is `openpar-monitor 2 n1-c2`. The last word is historical and has no other meaning.

## 2. The manifest that admits a monitor

The boot stage enters a monitor only for a bootstrap manifest of version 2: the header `openpar-experimental-bootstrap 2`, the line `phase n1c`, and a monitor of kind `executable` with its SHA-256 digest. Version 1 requires the inert placeholder and never leads to an entry. Neither version is an admission. [Boot stage, section 2](boot-stage.md#2-the-experimental-bootstrap-manifest) gives the full format.

The image is a static x86-64 ELF file, linked for the base that the experimental plan gives the monitor (`crates/monitor/link.ld`, 32 MiB). The boot stage copies its segments to their addresses. It does not relocate anything.

## 3. What the monitor does at entry

The boot stage jumps to `_start` once, with interrupts masked and these registers. Everything else, the stack included, is undefined.

| Register | Content |
|---|---|
| RDI | the physical address of the handover block |
| RSI | its length in bytes |
| RDX | the boot instance that the boot stage drew |
| R8 | the experiment selector. A default monitor ignores it |

In this order the monitor:

1. masks interrupts and switches to its own stack, before it writes any memory;
2. sets up the serial port COM1 and prints its name;
3. sets up its heap (section 5);
4. builds and loads its own descriptor tables (GDT and IDT) and page tables, all in its own image;
5. checks that its linked layout is the contract's (refusal `layout`);
6. checks that its stack pointer, descriptor tables and page tables lie inside itself (refusal `environment`);
7. checks that the block is at the start of its block area and fits it (refusals `block-outside` and `block-length`), and only then forms a view of its bytes;
8. decodes and checks the block, and binds it to the boot instance in RDX and to its own placement (refusal `handover`);
9. prints a report and `monitor verdict verified`;
10. accounts the memory map (refusal `memory`, never expected), calibrates its time base (refusal `timer`), and brings up the processors.

The monitor calls no firmware, reads no firmware table, and reads nothing of the boot stage's but the registers of the transfer. `tools/check.sh` searches its sources for the names of firmware interfaces.

The page tables map the first 4 GiB one to one in pages of 2 MiB, all writable and executable. This assumes that firmware left the same one-to-one mapping in force, which is not checked. The tables protect nothing.

## 4. Handover contract version 2

The contract is `crates/native-model/src/handover_v2.rs`. The boot stage writes a version 3 block, which contains a complete version 2 block and adds a [processor table](processor-initialization.md#2-handover-contract-version-3). The monitor accepts version 3 only, and applies every version 2 check to the block inside it.

### Content

Version 2 keeps the holders, lists and scope table of [version 1](boot-stage.md#7-the-version-1-handover-block) and adds what a transfer needs, so that the monitor never has to look at firmware tables or at the boot stage's memory. All numbers are little-endian:

| Field | Content |
|---|---|
| magic, version | `OPARHAND`, 2 |
| plan identity | the first 8 bytes of the plan encoding's digest |
| boot instance | 64 bits drawn at this boot |
| manifest digest, image digest | SHA-256 of the manifest and of the monitor image |
| placement | extents of the image, the stack, the block area and the heap, and the entry point |
| start-up page | the address of one page below 1 MiB |
| bootstrap processor | its core identifier in the inventory |
| local APIC | the base address from the MADT, and whether CPUID reports x2APIC support |
| six counts | holders, cores, extents, devices, scope entries, map entries, each at most 4096 |
| lists | in the order of the counts |
| digest | SHA-256 of everything before it |

The x2APIC flag states support, not the mode in force. The monitor does not use it. It reads the mode from its own processor.

### Three identities

| Identity | Changes when | Means |
|---|---|---|
| Plan | the plan changes | which division of the machine |
| Artifacts (manifest and image digests) | the media change | which files |
| Boot instance | every boot | which boot |

The boot instance makes a block of an earlier boot recognizably stale. It is not authentication.

### Placement

The monitor's layout is fixed relative to its base, and everything lies in the monitor's own memory:

| Area | Offset | Size |
|---|---|---|
| image: code, data, descriptor and page tables | 0 | 2 MiB |
| stack | 2 MiB | 64 KiB |
| block area | 3 MiB | 256 KiB |
| heap | 4 MiB | 4 MiB |

The footprint is 8 MiB. The gaps between the areas are mapped like everything else, so they are not guard pages.

### The memory map

The block carries the firmware memory map, read after the boot stage's last allocation and reduced to three kinds. Neighboring entries of one kind are merged.

| Kind | UEFI memory types | Meaning after the exit |
|---|---|---|
| usable | 3, 4, 7 | free |
| loader | 1, 2 | allocated to the boot stage: its image and heap, the monitor's memory, the start-up page |
| reserved | all others | not to be used |

A raw map with overlapping, empty or unaligned entries is refused. The map of the successful exit must equal this one, or the monitor is not entered.

### What is checked

In this order: magic, version, digest and layout; then the content; then the binding.

| Error | Condition for acceptance |
|---|---|
| `Identity` | no identity is zero, and the boot instance is not all ones |
| `Structure` | holders, counts and scope table as in version 1, and the monitor has a core and memory |
| `Bounds` | every held extent is a non-empty range of whole pages |
| `Overlap` | no core, device or byte is held twice |
| `Map` | the map is sorted, disjoint and merged |
| `Placement` | the placement is the contract's, lies in one extent of the monitor, and has its entry in the image |
| `Startup` | the start-up page is aligned, not at 0, wholly below 1 MiB, and held by nobody |
| `MapInconsistent` | the monitor's memory and the start-up page are loader memory, and partition memory is usable memory |
| `Processor` | the bootstrap core is the monitor's. The local APIC page is not at 0, aligned, below 4 GiB, and outside usable and loader memory |
| `Binding` | the boot instance is the one handed over in RDX |
| `Placement` | the placement is the one this monitor was linked for |

The last two compare the block with what the monitor knows without it. The other checks show that the block is consistent with itself. They cannot show that it describes the machine.

### Why the monitor has only these dependencies

`crates/monitor/dependencies.txt` is the monitor's whole dependency graph. `tools/check.sh` compares it with `cargo tree` and fails on any difference.

| Package | Why it is there |
|---|---|
| `openpar-monitor` | the monitor itself |
| `openpar-native-model` | the handover contract and the bring-up semantics. The boot stage uses the same code, so both sides check one definition |
| `openpar-core` | the types for extents, holders and addresses that the contract is written in |
| `openpar-digest` | SHA-256 for the block |

No package comes from outside the workspace. The boot stage, UEFI bindings, file systems and network code are absent on purpose: the monitor must not be able to depend on firmware or on the program that loaded it. The packages it does link contain more than it uses, among them the plan validator and the lifecycle models. A reviewer of the source has to know that, even where the linker leaves the unused parts out.

## 5. Execution environment and outcomes

### Heap

The heap hands out blocks upwards and never takes one back. It is set up once, before anything allocates and before any other processor starts. Until then, and after a refused setup, every request is refused.

One atomic word holds the start of the free part. A caller places its block after the value it saw and advances the word with one compare-exchange, so callers on several processors cannot receive overlapping blocks. A request that does not fit changes nothing and is counted. In the present code only the bootstrap processor allocates.

A refused allocation ends in a panic, whose line is then `monitor panic heap-refused`.

### Exceptions

Every vector from 0 to 31 has a gate that leads to a halt. The handler allocates nothing. The first exception in the whole monitor prints one line:

```text
monitor exception vector=V error=0xE rip=0xR cr2=0xC
```

Any later exception, on any processor, halts without a line. Its vector is then only in RDI of the processor that took it. Nothing recovers from an exception.

### Terminal codes

Every end is a halt with interrupts masked. The registers are for an observer outside the machine:

| Outcome | RAX | RDI | RSI | RDX |
|---|---|---|---|---|
| verified | `0x4e31c10000000001` | | | |
| refused | `0x4e31c10000000002` | the refusal code | the boot instance handed over in RDX | 0 |
| initialized | `0x4e31c10000000003` | processors observed | the block's boot instance | the plan identity |
| bring-up failed | `0x4e31c10000000004` | the kind of failure | the APIC ID concerned, or a count of records | the block's boot instance |
| parked processor | `0x4e31c100000000a0` | its own APIC ID | the identity it was found under | 0 |
| identity not in the table | `0x4e31c100000000a1` | the identity | undefined | undefined |
| exception | `0x4e31c100000000fe` | the vector | 0 | 0 |
| panic | `0x4e31c100000000ff` | 0 | 0 | 0 |

The present monitor never halts with `verified`. It prints that verdict and goes on to processor initialization. The code stays reserved.

### Refusal codes

| Code | Refusal | Code | Refusal |
|---|---|---|---|
| `0x1` | `layout` | `0x5` | `timer` |
| `0x2` | `environment` | `0x6` | `memory` |
| `0x3` | `block-outside` | `0x7` | `resources` |
| `0x4` | `block-length` | `0x100` + n | `handover`, with n below |

| n | Error | n | Error | n | Error |
|---|---|---|---|---|---|
| `0x1` | BadMagic | `0x9` | Structure | `0x11` | Count |
| `0x2` | Version | `0xa` | Bounds | `0x12` | Duplicate |
| `0x3` | Truncated | `0xb` | Overlap | `0x13` | Contradictory |
| `0x4` | Trailing | `0xc` | Map | `0x14` | Missing |
| `0x5` | Digest | `0xd` | Placement | `0x15` | Bootstrap |
| `0x6` | Value | `0xe` | MapInconsistent | `0x16` | Unaddressable |
| `0x7` | Identity | `0xf` | Startup | | |
| `0x8` | Binding | `0x10` | Processor | | |

Errors that versions 2 and 3 share have the same code. Those from `0x11` belong to version 3 alone.

## 6. The declared components

| Component | Files | `unsafe` |
|---|---|---|
| Monitor safe logic | `crates/monitor/src/lib.rs` | forbidden by the compiler. All decisions are here or in the contract, and they are tested on the host |
| Monitor privileged interface | `crates/monitor/src/arch/mod.rs`, `crates/monitor/src/main.rs` | all of the monitor's, and all of its assembly, is in `arch/mod.rs` |

The boundary is part of the design. `tools/unsafe-metrics.py` measures these components as declared here, and the [unsafe policy](../development/unsafe-policy.md) explains how. [Privileged boundaries](../architecture/privileged-boundaries.md) lists the operations. Moving code across the boundary changes this section.

## 7. Decision coverage

The consequential decisions of the boot stage's transfer, the contracts, the monitor and the bring-up are the outcomes their safe logic can produce: one for each variant of a fixed list of enums. `tools/trace-check.py` holds that list. The [execution contracts](execution-contracts.md) are measured in the same way.

An outcome is **covered** when at least one host test asserts exactly that variant. The tool looks for the variant's name inside an assertion, or among the cases of a loop whose body asserts. Assertions that only check a code or a text do not count, because they name a variant without producing it. The match is by name, so an assertion that an outcome does not occur also counts. The tool prints every variant with the test files that assert it, and fails if one is not covered.

Two refusals are left out. `Timer` comes from the privileged interface, and `Memory` cannot occur after the contract's checks. `Resources` is not in the list either. The function that decides it, `bringup::resources_fit`, has its own test.

This is neither line coverage nor branch coverage. Full coverage means that every listed outcome is asserted at least once, and nothing more. The deliberate faults named in the [traceability inventory](../verification/traceability.md) are the second half: they show that the tests notice when a decision is wrong.

## 8. Limitations

- **No host evidence for the privileged interface.** `arch/mod.rs` is not compiled on the host. No unit test, deliberate fault or bounded proof touches it.
- **Inherited processor state.** The monitor replaces the stack, the descriptor tables and CR3. It inherits CR0, CR4, EFER, the paging depth and the memory-type settings, and it checks none of them. Its tables are built for four-level paging.
- **No task state segment.** There are no interrupt stacks and no guard pages. An exception caused by a bad stack pointer cannot be handled on a good one.
- **Writable and executable memory.** The whole of the first 4 GiB is mapped so.
- **Windows without an exception table.** On the bootstrap processor, an exception between entry and the loading of the monitor's IDT goes through whatever table firmware left. An application processor has no usable table from its first instruction until it loads the monitor's.
- **Only one vector was ever observed.** The experiments raise an invalid opcode, vector 6. No other vector has been seen to arrive, and two processors faulting at once was never exercised.
- **The environment check looks at its own work.** It compares the registers with tables that the monitor has just loaded. It would detect a load that did not happen, not a wrong table.
- **The layout check comes after the heap.** A layout refusal formats its line on a heap whose addresses have not been checked yet. It is harmless only because the linker script matches the contract.
- **The local APIC base is not confirmed.** The block's address comes from the MADT. The monitor does not compare it with the address in its own `IA32_APIC_BASE` register.
- **Loader data.** The image lies in pages that firmware knows as data. Firmware that enforces no-execute there would fault at the first instruction.
