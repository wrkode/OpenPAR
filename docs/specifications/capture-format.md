# Capture format

This document specifies what `tools/discover.sh` records on a Linux machine, how `openparctl extract` turns that record into *facts*, and how `openparctl import` turns facts into an inventory. The sources are `tools/discover.sh` and `crates/capture`.

**Status.** Implemented. The tests in this repository run the script and the extractor on synthetic directory trees. A capture is a description made by one Linux kernel. It is not authenticated and qualifies no hardware.

## A capture identifies the machine

**Never publish a capture, attach it to an issue or commit it.** PCI configuration can hold a device serial number, which often reveals a MAC address. Firmware tables and the recorded board and firmware fields name the vendor and model. The memory map, the kernel log lines and the boot identifier describe one machine and one boot.

The script reduces what it takes: it creates the output readable by its owner only, leaves out files known to hold serial numbers, shortens interface names made from a hardware address, and keeps only a fixed list of kernel options. All others become the word `withheld`, and if the command line has a quotation mark, none is kept. This lowers the exposure. It does not make a capture anonymous.

Keep captures outside every working copy. Publish only synthetic fixtures, like those in `fixtures/capture/`. The facts and even an imported inventory still hold the shape of the machine, its PCI addresses and the kernel release, so review them with the same care.

## Taking a capture

```text
tools/discover.sh OUTPUT [ROOT]
```

`OUTPUT` is a new directory. `ROOT` is for tests: a directory that looks like `/`. Run it as root, since otherwise memory addresses, firmware tables and most of PCI configuration are hidden.

The script reads a fixed list of files. It writes only to `OUTPUT`, loads no module and changes no setting. It refuses to open PCI `vpd`, `rom`, `reset`, `remove`, `rescan`, `power/` and the numbered `resource` files. The machine is not untouched all the same: reading PCI configuration can wake a sleeping function, and reading all of it can hang a defective device. Use a machine that has no workload and may be power-cycled.

| Exit | Meaning |
|---|---|
| 0 | The checks at the end found no problem. `missing.txt` can still list absent files |
| 2 | Not started: wrong arguments, not Linux, a tool is missing, or the output is refused |
| 3 | Captured, but `problems.txt` lists reasons not to use it for admission |

### What it records

| Area | Source |
|---|---|
| Platform and kernel | Kernel release, selected kernel options, board vendor, name and version, firmware vendor, version and date |
| Processors | `/proc/cpuinfo`; topology, caches, SMT state, online, offline, present and possible lists; the lists of the two kinds of core; reported vulnerabilities |
| Memory | `/proc/iomem`, `/proc/meminfo`, NUMA nodes and distances, the node of each memory block, the memory map that firmware gave the first kernel, the EFI runtime map |
| Firmware tables | DMAR, APIC, SRAT, SLIT, HMAT, MCFG, HPET, FACP, DSDT, SSDT |
| Remapping | Registers of the remapping units as Linux shows them, IOMMU groups and their reserved regions, `/proc/interrupts`, kernel log lines about remapping |
| PCI functions | Configuration space, class, identifiers, resources, reset methods, virtual function counts, links to bridge, group, driver and physical function |

Not everything that is recorded is used. `extract` reads neither the EFI runtime map nor the SRAT, DSDT and SSDT tables.

### Two boots

Booting Linux changes the state that a capture is meant to describe. The kernel binds drivers, programs the remapping hardware and can change Access Control Services on bridges. One boot therefore cannot show both what firmware left behind and what Linux reports when it uses the remapping hardware.

| Boot | Kernel | What it is for |
|---|---|---|
| First | Remapping off, for example `iommu=off intremap=off` | A state closer to what firmware left. IOMMU groups are expected to be missing |
| Second | Remapping on, for example `intel_iommu=on` | IOMMU groups, reserved regions and what the kernel made of each remapping unit |

This is why the problem text says that missing groups are "expected only in the first boot". In a capture from the second boot a missing group means unknown, not isolated.

Two limits. The options reduce what the kernel does; this project has not established that they leave the firmware's state untouched on any machine. And no tool here combines two captures: `extract` reads one. From a first-boot capture it writes `pci list=unknown`, so that inventory can be assessed and compared, but every admission is refused. `openparctl provenance A B` says whether two captures come from the same boot.

## Layout of format 2

| Path | Contents |
|---|---|
| `format.txt` | `openpar-linux-capture 2` |
| `files/` | Copies of the files read, under their original paths |
| `links.txt` | Where symbolic links pointed, for example the IOMMU group of a function |
| `missing.txt` | Files that were absent, unreadable or refused |
| `problems.txt` | Reasons not to use the capture for admission, one for each line. Empty with exit status 0 |
| `kernel-iommu.txt` | Kernel log lines about remapping, if the log could be read. The log is never cleared |
| `provenance.txt` | How the capture was made |
| `protected/boot-id` | The boot identifier, if it could be read. No command prints it |
| `manifest.txt` | POSIX `cksum` checksum, size and path of every other file. Written last |

`extract` refuses a capture without a manifest, and one in which a file is missing, new or changed (`E_CAPTURE_DAMAGED`). That finds accidents, not forgery: whoever changes a file can write a new manifest.

## Provenance

```text
openpar-capture-provenance 1
schema 2
discovery-version 2
discovery-script sha256=HEX               or cksum=SUM-SIZE without sha256sum
openpar-revision HEX observed             or observed-modified, stated, "unknown unknown"
kernel-release RELEASE                    or unknown
started YYYY-MM-DDTHH:MM:SSZ
finished YYYY-MM-DDTHH:MM:SSZ
exit-status 0|3
completeness complete|problems
boot-id recorded|unavailable
```

The revision is `observed` if the script lies in a Git working copy, and `observed-modified` if that copy has changes. It is `stated` if the operator gave `OPENPAR_REVISION` for a script outside Git; that is a person's word and nothing more.

`extract` refuses provenance that contradicts itself or the capture (`E_CAPTURE_CONTRADICTORY`): a field given twice, exit status or completeness that does not match `problems.txt`, another kernel release than the captured one, a boot identifier that is said to be recorded and is not there or the reverse, a malformed time, an end before the start, or a revision that does not fit its basis.

Script, version, revision, kernel release, exit status and completeness become *discovery settings* in the facts, with `=` and `:` turned into `-`. Times and the boot identifier never reach facts or inventories. Two captures of an unchanged machine in different boots can therefore give the same inventory identity.

**Known limitation.** A kernel release that contains `+` passes `extract`, but the resulting facts cannot be imported as format 3 or 4. The release becomes a setting of the inventory, a setting has to be a label, and labels do not allow `+`. `import` then fails with `E_PARSE`. Only `import --legacy-inventory`, which drops the settings, accepts such facts.

## Problem classes

`extract` gives each line of `problems.txt` a class, for the first 100 lines.

| Class | Lines about |
|---|---|
| `device-isolation` | A PCI function without an IOMMU group, while others have one |
| `enumeration` | No PCI functions; a function that does not answer; configuration that is cut short, unreadable, hidden or could not be judged; an unusual address; a link or file that could not be read; an unfinished capture |
| `isolation-wide` | No IOMMU groups at all; kernel options that override Access Control Services, are quoted or are unknown |
| `processors` | SMT state unknown; processors that are, may be or could be hidden or offline; a processor whose core is unknown; no processor list |
| `memory` | No memory map, or hidden addresses |
| `firmware-table` | No DMAR, APIC or MCFG table |
| `unclassified` | Any other text |

Only `device-isolation` can leave the device list complete, because such a function is marked on its own row with `dma-group=unknown`. It still blocks every admission until a boundary is known. Every other class makes the list `unknown`, which also rules out every admission. If `problems.txt` and the recorded links disagree about which functions have a group, the list is `unknown` as well, and the facts get a note with the class `contradictory`.

A class is a reason for caution. Some conditions are refused outright by `extract`, for example hidden memory addresses or a kernel option that can hide processors.

## Facts

`extract` writes facts, and so does the UEFI probe, see [firmware discovery](firmware-discovery.md). `import` knows neither Linux nor UEFI. The first row is `openpar-capture 2`. Version 1 is still read by the same rules. Fields have the form `NAME=VALUE` and can be in any order. Rows and fields that start with `x-` are notes and are skipped. Any other unknown name is an error, so that no fact is lost silently.

```text
granule bytes=N
smt state=on|off|unknown
node id=N
cpu id=N package=N die=N core=N node=N kind=KIND [number=N]
offline cpu=N
memory start=N end=N node=N
reserved start=N end=N reason=REASON
pci list=complete|unknown
bridge at=ADDRESS secondary=N subordinate=N class=HHHHHH parent=root|unknown|ADDRESS
device at=ADDRESS class=HHHHHH parent=root|unknown|ADDRESS [dma-group=N|none|unknown]
       [remap=yes|no|unknown] [line=N|none|unknown] [reset=function|bus|none|unknown]
       [firmware-dma=yes|no|unknown] [virtual-of=ADDRESS | virtual-functions=N]
cache level=N kind=KIND bytes=N name=NAME package=N die=N core=N
domain kind=KIND name=NAME member=MEMBER basis=BASIS
check name=LABEL result=agrees|missing
feature name=LABEL state=yes|no|unknown
       [source=observed|derived|declared] [about=CATEGORY] [by=LABEL on=LABEL via=LABEL]
discovery setting=SETTING value=WORD
problem class=CLASS
completeness aspect=ASPECT state=STATE
length bytes=N
```

A device row is one line. The words in capitals are those of the [resource model](resource-model.md#file-formats). `cpu id=` is the hardware thread identifier and `number=` the environment's own number.

`length` states how long the facts are in bytes, up to the end of a row. The probe writes it so that a file cut short on its way to the medium is noticed. After that length only notes and the harness's `discovery setting=artifact` row may follow. Facts with `discovery setting=completeness value=truncated` are refused.

### How Linux facts are obtained

- Processor identifiers come from the `apicid` lines of `/proc/cpuinfo`. Package, die and core numbers come from the topology files.
- `smt` is `on` or `off` from the kernel's SMT control. Otherwise it is `unknown`, and the inventory is refused.
- The processor features `vmx` and `ept` are read from the first processor only. The extractor therefore states `processor-capabilities` as `incomplete`.
- `reset=function` means that Linux lists a function-level or power management reset, `bus` that only a bus reset is listed, `none` that the list is empty.
- `line=none` is written for a function without an interrupt pin. A function with a pin gets `unknown`, because the routing is written in firmware code that nothing here interprets.
- Groups are not used if kernel options could have made the kernel report more isolation than there is.
- If a firmware DMA region names a function that is not listed, `firmware-dma` is `unknown` for every function of that segment that no region names.

Three descriptions are compared with a second source. Agreement gives `check ... result=agrees`. If the second source is missing, nothing was compared and the result is `missing`, which is neither agreement nor contradiction.

| Check | Compared | Refused if |
|---|---|---|
| `processors` | Linux and the APIC table | Only one of them knows a processor. With offline processors only one direction can be compared, and the result is `missing` |
| `segments` | PCI functions and the MCFG table | A function lies outside every described range |
| `memory` | Memory in use and the firmware memory map | Linux uses memory that firmware did not give |

### Interrupt remapping

The extractor keeps the sources apart. None of them shows that hardware enforces anything.

| Feature | Rests on |
|---|---|
| `interrupt-remapping-advertised` | The interrupt remapping flag of the DMAR table |
| `interrupt-remapping-detected` | The capability registers. `no` if any visible unit cannot remap, `yes` if every unit in the table is visible and can, otherwise `unknown`, also without a DMAR table |
| `interrupt-remapping-active` | Whether `/proc/interrupts` names an interrupt chip that starts with `IR-` |
| `interrupt-remapping-coverage` | Whether every function is served by a unit that can remap |
| `remapping-units-visible` | Whether every unit in the table appears in sysfs |
| `remapping-unit-ignored-for-graphics` | Whether the kernel log says that the unit of integrated graphics is ignored |
| `interrupt-remapping`, `interrupt-remapping-sources-agree` | Derived from the above, see [derived facts](resource-model.md#derived-facts) |

### From facts to an inventory

`import` replaces every machine name by the label that the operator gives, and draws only these conclusions:

| Fact | Conclusion | Basis |
|---|---|---|
| Same `dma-group` number | One DMA domain | reported |
| `dma-group=none` | No DMA boundary | reported |
| `remap=yes line=none` | An interrupt domain of its own | reported |
| `remap=yes line=N`, and the lines of all devices are known | One interrupt domain for all users of the line | reported |
| `remap=no` | No interrupt boundary | reported |
| `reset=function` | A reset domain of its own, unless a bridge above it may be reset for another device | inferred |
| `reset=bus` | One reset domain for everything below that bridge | inferred |
| `reset=none` | No reset boundary | reported |
| `domain` row | Replaces the conclusion for that kind and member | as stated |

Nothing is concluded about resets if the path to the root bus is unknown, or for a bus reset on a root bus. Power and failure domains are never concluded. These conclusions say that a boundary *can* be described. They do not say that any runtime sets it up.

Usable memory is rounded inward and reservations outward to the granule. If a processor is offline, or enumeration was not stated as `observed` or `declared`, the inventory says `processors unknown`. Each feature that the extractor writes gets a fixed source from a table in `crates/capture/src/lib.rs`; any other feature has to state its own.

```sh
cargo run -q --locked -p openparctl -- import fixtures/capture/server-single.facts synthetic-server
```

## Reading a capture safely

**Run `extract` and `provenance` only on capture directories that you trust.** They are meant for the output of `discover.sh` and not for a directory that somebody else prepared.

- They **follow symbolic links** in most places, so a prepared directory can make them read files elsewhere.
- They **open whatever is there**. If a file is replaced by a named pipe, opening it can block for ever. There is no time limit.
- The walk that looks for files missing from the manifest has **no limit** on the number of directory entries or on depth, and follows links to directories.
- `extract` goes on reading after it has found damage, in order to report every reason. The refusal comes at the end.

Regular files are bounded: 4 MiB for one file, 32 MiB for `links.txt` and `manifest.txt`, and 256 MiB for all copied files together. Neither command uses the [work budget](resource-model.md#work-budget).

## Format 1

Captures of format 1 have no provenance, no kernel log extract and no boot identifier. `extract` refuses them with `E_CAPTURE_LEGACY` unless `--legacy-capture` is given. The facts then carry the note `x-provenance schema=1 legacy=yes recorded=nothing`, and `environment` is the only discovery setting. A `provenance.txt` added to such a capture later is ignored: a capture is never upgraded.
