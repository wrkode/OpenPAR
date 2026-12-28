# Firmware discovery

The probe is a read-only UEFI application that describes a machine before any operating system runs. It writes facts in the portable [capture format](capture-format.md), and `openparctl import` turns them into an inventory like any other capture.

## 1. Scope and status

The probe is implemented and experimental. It has run only under QEMU TCG with OVMF. No physical machine has been discovered with it, and no result qualifies hardware.

| Part | File |
|---|---|
| Interpretation: facts, completeness, PCI rules | `crates/probe/src/discover.rs`, safe and tested on the host |
| Memory map check against the resource model | `crates/probe/src/lib.rs`, safe and tested on the host |
| Firmware interface: every firmware call and every read of firmware memory | `crates/probe/src/firmware.rs`, builds only for UEFI |
| ACPI table parsers, shared with the Linux path | `crates/tables` |

It is a separate discovery environment, not a replacement for Linux discovery. An operating system applies its own rules to what firmware says, so the two are expected to differ, and neither is preferred. [Emulation](../verification/emulation.md) describes how they are compared.

## 2. What it reads

| Source | Used for |
|---|---|
| UEFI memory map | usable and reserved memory, and the bound for every later read of firmware memory |
| Configuration table list | names of the tables, and the ACPI root pointer |
| ACPI tables listed by the RSDT or XSDT | MADT, SRAT, DMAR and MCFG are parsed. The others are only listed |
| CPUID on the bootstrap processor | VMX, hybrid processors, APIC ID, thread, core and die shifts (leaf `0x1f` or `0xb`) |
| PCI configuration space, through the Root Bridge I/O protocol | functions, bridges and their buses |
| Handles of the PCI I/O protocol | a count, printed for comparison only |
| Firmware vendor and revision | recorded as settings |

It starts no processor, sizes no BAR, writes no configuration space or device register, connects no driver, sets no variable, leaves the watchdog alone, does not leave boot services and does not reset the machine. It does not read remapping unit registers, memory-mapped configuration space or caches.

A configuration read has no effect under emulation. On a real bus some devices react to reads, which is not excluded.

## 3. What it writes

Diagnostics go to the firmware console, at most 400 lines. The facts go to one new file, `FACTS.TXT`, on the one volume that holds a file `OPENPAR.EVI` whose whole content is the line `openpar evidence volume`.

| Result | Cause |
|---|---|
| `Written` | written, flushed, closed, and read back identical |
| `NoVolume`, `SeveralVolumes` | no volume is marked, or more than one |
| `Unverifiable` | a volume could not be looked into, so a second marker cannot be excluded |
| `MarkerInvalid` | a file has the marker's name and other content |
| `NotEmpty` | `FACTS.TXT` already exists |
| `Failed`, `ReadBackDiffers` | a firmware call failed or wrote less, or the content read back differs |

Only `Written` counts. In the volume cases, `MarkerInvalid` and `NotEmpty`, nothing is written. A failed write can leave a file behind. The facts state their own length, so `import` refuses a file that was cut or extended. None of the refusals has been exercised in a run.

## 4. Completeness and provenance

Each aspect of the machine records on its own how it was obtained. The states are explained in [evidence](../concepts/evidence.md).

| Aspect | Source | State |
|---|---|---|
| processor enumeration | MADT | observed, or incomplete |
| processor capabilities | CPUID of one processor | always incomplete |
| core and SMT topology | MADT identifiers, cut with the bootstrap processor's CPUID | derived |
| caches | not read | not observed |
| NUMA | SRAT. Without one, a single node is assumed | observed, incomplete, or derived |
| memory | memory map | observed |
| PCI | section 5 | observed, or incomplete |
| remapping description | DMAR, or its absence from a complete list of tables | observed, or not observed |
| hardware capabilities, operational state | not read | not observed |

**Processors are complete only if none is disabled but online-capable.** A processor that firmware could bring online later is not listed as a processor of the machine, so the list is open. Enumeration is then `incomplete`, with the problem `processor-online-capable`. The probe reads the online-capable bit whatever revision the MADT states. In a table from before the bit was defined, it may mean something else.

If the MADT does not list the bootstrap processor, or cannot be parsed, no processor is listed at all.

Because topology is derived, `openparctl` refuses to place anything on an inventory from this probe (`E_COVERAGE_INSUFFICIENT`). A discovery problem never becomes an absence: what could not be read is unknown.

A negative statement holds only in its own category:

| Fact | Written when | What it does not say |
|---|---|---|
| `vt-d no` | every listed table was read and none is a DMAR | that the hardware has no remapping units. Firmware may hide them |
| `vmx no` | CPUID of the bootstrap processor | anything about other processors, or about a firmware lock |
| `interrupt-remapping-advertised no` | the flag in the DMAR is clear | what the units can do |
| `firmware-dma no`, per device | the DMAR was read, every scope was resolved, none names the device | anything if a scope could not be followed. The fact is then `unknown` |

The facts carry the environment (`uefi`), the version of the discovery, the firmware vendor and revision, the exit status and the problems. The source revision is self-reported by the binary (`OPENPAR_REVISION` at build time). A binary cannot state its own digest, so the harness that booted it adds that.

## 5. PCI completeness

"Complete" is never one word for PCI. Five notions are kept apart:

1. **Root bridge coverage.** Every instance of the Root Bridge I/O protocol was found, its bus range was read from its resource descriptors, and no two ranges overlap.
2. **Configuration space coverage.** Every bus of every range was walked, and every read succeeded.
3. **Enumeration completeness.** Both of the above, relative to the root bridges that firmware shows.
4. **Consistency with firmware's description.** The root bridges agree with the MCFG table.
5. **Physical completeness.** The hardware has no other function. Firmware enumeration never establishes this, and no fact of the probe claims it.

`pci list=complete` means that notions 3 and 4 hold, or that 3 holds and firmware describes nothing to compare with.

### Reconciliation with MCFG

| Finding | Meaning | List |
|---|---|---|
| Consistent | every segment in MCFG has a root bridge, and every root bridge's buses lie inside a window of its segment | may be complete |
| Not described | the list of tables is complete and has no MCFG | may be complete |
| Unknown | MCFG was not read or could not be parsed, or the list of tables is incomplete | unknown, `pci-description-unknown` |
| Segment not walked | MCFG describes a segment without a root bridge | unknown, `pci-segment-not-walked` |
| Root outside the windows | a root bridge's buses lie in no window of its segment | unknown, `pci-root-outside-mcfg` |

A window that is wider than the buses in use is no discrepancy. The probe takes MCFG to describe where configuration space can be decoded, not which buses exist.

Three questions about the PCI Firmware Specification and the UEFI Specification are open. They were never checked against the texts:

1. Must MCFG describe every bus that any host bridge decodes? If not, a root bridge outside every window may be legitimate.
2. Can a segment without a root bridge instance be legitimate? If so, `pci-segment-not-walked` is too strict.
3. Is the bus range in a root bridge's descriptors the decoded range or the range in use?

Until they are answered, an unexplained difference refuses the claim.

### Rules for one device

- Function 0 decides. If it is absent, the device is absent. If its identifier or header cannot be read, the device is not read further, because a single-function device may answer for all eight numbers.
- All ones from a successful read means absent. A read that firmware reports as failed is an error, never an absence.
- Vendor identifiers `0x0000` and `0x0001`, and header types above 2, are errors.
- Header types 1 and 2 (PCI and CardBus) are bridges.

Any error makes the list `unknown`. So does a root bridge without exactly one readable bus range.

## 6. Results of a run

The last console line that begins `OPENPAR PROBE RESULT` gives the verdict. `PASS` needs four things: the built-in checks of synthetic plans gave the expected answers, the memory map was accepted, the export was `Written`, and the facts were not cut.

| Exit status in the facts | Completeness | Meaning |
|---|---|---|
| 0 | `complete` | no problem was recorded |
| 3 | `problems` | some aspect could not be read in full. Each problem class is listed |
| 4 | `truncated` | the facts did not fit their buffer. `import` refuses them |

`PASS` with exit status 3 is possible: the probe worked, and what it reports is incomplete.

## 7. Memory and stack limits

All working memory is one arena of 8 MiB from firmware, freed at the end. Exceeding a limit makes the result incomplete or fails the run. It never shortens a list silently.

| Limit | Value |
|---|---|
| processors | 1024 |
| PCI functions | 4096 |
| root bridges | 64 |
| memory descriptors | 1024, and 256 entries of RAM or of reserved memory in the check against the resource model |
| ACPI tables | 63 tables and one mark that more were left out, each at most 1 MiB, 4 MiB together |
| configuration tables | 64 |
| facts | 1 MiB |

The probe prints how much of the arena each piece takes.

**Stack measurement is emulation instrumentation only.** With the Cargo feature `emulation-instrumentation` the probe fills 64 KiB of unused stack with a pattern and later counts how much was overwritten. It relies on the 128 KiB of stack that the UEFI Specification guarantees. A program meant for a physical machine has no reason to write below its stack pointer, so the default build has none of this code and prints `budget stack not-measured`. `tools/check.sh` checks its binary.

## 8. Limitations

- **The firmware interface has no host evidence.** It is not compiled on the host. The range checks, the table copies and the export run only under emulation.
- **Reserved memory can be read.** Reads of firmware memory are limited to types 0 to 7, 9 and 10. Type 0 is reserved memory, and the memory attributes are ignored. OVMF shows no effect. Other firmware is untested.
- **Root bridge descriptors are over-read.** The length of the list is known only from its end tag. The probe copies a fixed length from the start of the list, 4096 bytes at first and less only if that range is not readable memory. It therefore reads past the end of the list.
- **Firmware pointers are trusted.** The system table is checked for null. The boot services table, the console output and the configuration table are not.
- **One processor speaks for all.** Topology shifts, VMX and the hybrid flag come from the bootstrap processor.
- **Emulation covers a narrow case.** One root bridge and one PCI segment. SR-IOV, hot-plug, hybrid processors and firmware that fails calls have not been met in a run. Some of these are covered by host tests with synthetic data.
- **A panic hangs the probe.** The harness sees a timeout and calls the run invalid.
