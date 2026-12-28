# Privileged boundaries

OpenPAR keeps the operations that the compiler cannot check in three files. This document says what each of them does, what stays outside, and which kinds of `unsafe` operation each contains.

## The rule

Only these files may contain `unsafe` code or assembly:

| File | Component | Runs |
|---|---|---|
| `crates/probe/src/firmware.rs` | firmware interface of the discovery probe | as a UEFI application |
| `crates/boot-stage/src/firmware.rs` | firmware interface of the boot stage | as a UEFI application, until the transfer |
| `crates/monitor/src/arch/mod.rs` | privileged interface of the monitor | on the bare machine, after boot services |

`tools/check.sh` searches all Rust sources under `crates` and fails if `unsafe` code appears elsewhere. It also fails if assembly appears anywhere but in the last two. The other crates forbid `unsafe` in the compiler, and so do the libraries of these three.

```mermaid
flowchart LR
  subgraph safe["Safe code, tested on the host"]
    D["probe: discover.rs"]
    B["boot stage: lib.rs"]
    M["monitor: lib.rs"]
    N["native-model: contracts, bring-up"]
    C["core: validator"]
    T["tables: ACPI parsers"]
  end
  subgraph priv["Privileged interfaces, run only under emulation"]
    PF["probe: firmware.rs"]
    BF["boot stage: firmware.rs"]
    MA["monitor: arch/mod.rs"]
  end
  PF --> D
  PF --> T
  BF --> B
  BF --> T
  MA --> M
  MA --> N
  D --> T
  B --> C
  B --> N
  B --> T
  M --> N
  N --> C
```

## What the split means

A privileged interface collects observations, carries out what safe code decided, and halts. Decisions with consequences belong in safe code: whether a plan is valid, whether a block is acceptable, which processors to start, what an accounting means, whether a PCI list is complete.

The split has limits that matter for review:

- The privileged files are not compiled on the host. No unit test, deliberate fault or bounded proof touches them. Only emulated runs do.
- They are not free of decisions. Examples are the range check before a read of firmware memory in the probe, the export rules, the bounds of waiting loops, and the order of the bring-up steps.
- Some safe functions in these files carry out a privileged operation with arguments from their caller, such as a port or an interrupt destination. Their callers contain no `unsafe`, but they can still do harm.
- Safe code can be wrong in ways that make an `unsafe` operation unsound. The heap's arithmetic is an example.

No independent human review of any of these operations has taken place. The [unsafe policy](../development/unsafe-policy.md) describes the rules, the measurements and the record that exists for each site.

## Probe

The probe reads and reports. It returns to firmware. [Firmware discovery](../specifications/firmware-discovery.md) specifies it.

| Kind | Functions | Operation |
|---|---|---|
| Entry and tables | `efi_main`, `run`, `discover_with` | form references to the system table, the boot services table and entries of the configuration table, and read the vendor string |
| Console | `Console::write_str` | `OutputString` |
| Memory from firmware | `Arena::new`, `Arena::free` | `AllocatePages`, `FreePages` |
| Views of own memory | `Arena::bytes`, `Carver::take` | zero the arena and form slices of it, typed where the element type is `Plain` |
| Marker trait | `Plain` and its implementations | state that zeroed memory is a valid value of an integer-only type |
| Memory map | `memory_map` | `GetMemoryMap` |
| Reads of firmware memory | `copy` | volatile byte reads, after a check against the memory map |
| Processor | `cpuid` | `CPUID` |
| Protocols | `handles`, `interface`, `handle_at`, `free_pool` | `LocateHandleBuffer`, `HandleProtocol`, a read of the returned handles, `FreePool` |
| PCI | `config`, `scan_pci` | a 32-bit configuration read, the segment number, and the pointer to the resource descriptors |
| Files | `read`, `marked`, `export`, `write_new` | open, read, create, write, flush and close through the file protocol. `write_new` makes the only write |
| Stack instrumentation | `stack::paint`, `stack::painted_depth` | volatile writes and reads of unused stack, only with the feature `emulation-instrumentation` |

It contains no assembly.

## Boot stage

The boot stage is trusted until it jumps to the monitor. [Boot stage](../specifications/boot-stage.md) specifies it.

| Kind | Functions | Operation |
|---|---|---|
| Entry and tables | `efi_main`, `madt`, `firmware_vendor` | form references to firmware's tables, allocate the heap, read the vendor string |
| Global allocator | `Bump` | an upward-only allocator over 8 MiB of loader data, for one processor |
| Console | `say` | `OutputString` |
| Files | `read`, `protocol` | `HandleProtocol`, then open, read and close files of its own volume, read-only |
| Memory map | `raw_map` | `GetMemoryMap` |
| Reads of firmware memory | `copy` | volatile byte reads, after a check against the memory map |
| Processor | `hypervisor`, `processor`, `boot_seed` | `CPUID` and `RDSEED` |
| Memory for the monitor | `allocate_at`, `allocate_below`, `write` | `AllocatePages` at an address or below a limit, and copies into those pages only |
| Exit | `transition` | `ExitBootServices`. In the experimental build also an allocation that makes the map stale |
| Transfer | `enter` | the jump to the monitor. In the experimental build also the overwriting of the heap |
| Halt | `halt_with` | mask interrupts and halt, with a record in registers |

## Monitor

The monitor is trusted from the transfer until power off. [Monitor](../specifications/monitor.md) and [processor initialization](../specifications/processor-initialization.md) specify it.

| Kind | Functions | Operation |
|---|---|---|
| Entry (assembly) | `_start` | switch to its own stack and call `monitor_main` |
| Start-up code (assembly) | `ap_tramp_start` to `ap_tramp_end` | take a processor from real mode to 64-bit mode and find its stack by its identity |
| Processor entry (assembly) | `ap_entry` | align the stack and call `ap_main` |
| Exception stubs (assembly) | `isr_common`, `isr_table` | pass vector, error code, instruction pointer and CR2 to `monitor_exception` |
| Global allocator | `Bump` | hand out what the safe `Heap` placed |
| Descriptor and page tables | `load_tables`, `own_environment` | `LGDT`, `LIDT`, segment reloads, a load of CR3, and a read of where they now are |
| Ports | `out`, `inp` | the serial port and the legacy timer |
| Time and registers | `rdtsc`, `rdmsr`, `own_apic`, `log_confirmation` | the time-stamp counter, `IA32_APIC_BASE`, `CPUID`, the stack pointer |
| Interrupt controller | `send_ipi` | INIT and start-up signals through the x2APIC register or the local APIC's memory page |
| Start-up page | `trampoline` | copy the start-up code below 1 MiB and fill in its fields |
| View of the block | `monitor_main` | form a slice of the block area, after its address and length were checked |
| Halt | `halt` | mask interrupts and halt, with a record in registers |
| Injected exceptions | `monitor_main`, `ap_main` | an invalid opcode, only in the experimental build |

## Surface that the counts do not show

Some privileged surface contains no `unsafe` keyword or is not counted as a site. `python3 -I tools/unsafe-metrics.py --surface` lists it:

- the monitor's foreign block, which names symbols of the linker script and of the assembly. Nothing but the link checks their names and types;
- functions that firmware or assembly calls: `efi_main`, `monitor_main`, `ap_main`, `monitor_exception`;
- the global allocator and panic handler hooks;
- the function pointer types that describe firmware interfaces. A wrong offset or signature there makes every call through it wrong.

The linker script `crates/monitor/link.ld` and the build flags in `.cargo/config.toml` belong to the same boundary. The monitor compares its layout with the contract at run time, but nothing verifies the flags.
