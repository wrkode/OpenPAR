# Limitations

This page lists what OpenPAR does not do and where it is known to fall short. If you find something that belongs here, please open an issue or a pull request; for a security problem follow [SECURITY.md](../../SECURITY.md).

## What the project cannot claim

- It runs no guests and isolates nothing on hardware.
- Its privileged programs have run under QEMU software emulation with OVMF only. Nothing is known about their behavior on a physical machine, with other firmware, with hardware-assisted or nested virtualization.
- No independent human review has taken place, of the `unsafe` code or of anything else.
- Simulation judges descriptions. A plan that passes is consistent with the description it was given, which may be wrong.

## Management and validation layer

**Completeness**

- An aspect of a machine can be stated as `unknown`, but the statement is dropped when the file is read. "Stated unknown" and "not stated" are then the same. An inventory of format 3 that states only unknown aspects is therefore placed, under the older rules that apply when nothing is stated.
- `--legacy-completeness` applies to every command that places a plan, and nothing in a decision record shows that it was used. It exists to reproduce older results, not for new decisions. No fixture states completeness as observed yet, so most examples and tests run under the older rules.
- An inventory without layers (format 2), and the device-free encoding that the boot stage reads, carry no completeness at all and are treated as declared.
- "PCI list complete" means that the functions firmware or Linux reported were listed without an error. It does not mean that the machine has no other device. Functions behind an absent function 0 can be missed.
- The fact that sources of interrupt remapping agree can be `yes` although firmware says yes and a unit register says no.

**Bounds**

- Placement and validation count their work against a budget. A step has no fixed duration, so a budget is not a time limit.
- Collecting, importing and comparing are not metered. `diff` and some checks of `import` take time quadratic in the size of their input, which can be many seconds for files within the size limits. The same holds for a remapping table with very many units.
- `openparctl extract` follows symbolic links without a limit and opens any kind of file. A capture directory with a link to itself does not finish, and a named pipe blocks. Use it only on directories you trust.

**Other**

- A kernel release that contains `+` makes `import` refuse a file it has written itself.
- The planner is a heuristic. It can fail to find a placement that exists, and it says so.

## Boot stage, monitor and probe

- **State inherited from firmware.** The monitor does not check control registers, paging depth or processor modes when it takes over. It assumes four-level paging.
- **Protection of the monitor itself.** There is no task state segment, no separate stack for faults and no guard page. The first 4 GiB are mapped writable and executable.
- **Exceptions.** Before the monitor has loaded its own exception table on a processor, an exception there has no defined handling. After the first reported exception, later ones halt silently. Non-maskable interrupts and machine checks have no handling beyond a halt.
- **Never exercised.** Several paths have not run even under emulation: x2APIC mode, the fallback identification of processors, a processor with an unknown identity, two processors failing at once, and every exception that carries an error code.
- **Processor identity.** The boot stage reads the identity of the processor it runs on from CPUID leaf 1, which has 8 bits. The monitor prefers leaf 0xb.
- **Interrupt controller.** The base address of the local APIC comes from firmware's table and is not compared with the processor's own register.
- **Holding processors.** The monitor asks unassigned processors to stay in reset. It cannot confirm that they do.
- **Firmware pointers and memory.** Some pointers that firmware provides are used without a null check. Memory that firmware marks as reserved can be read, and memory attributes are ignored. Some descriptors are read for a fixed length that can exceed their real one.
- **Image memory.** The monitor image is placed in memory of a data type. Firmware that forbids execution there would fault.
- **Refusals** of the boot stage return to firmware without freeing everything that was allocated.
- **Capacity.** The monitor's log holds 64 confirmations. A machine that needs more cannot be brought up, and is not refused in advance.

The specifications of the [boot stage](../specifications/boot-stage.md), the [monitor](../specifications/monitor.md), [processor initialization](../specifications/processor-initialization.md) and [firmware discovery](../specifications/firmware-discovery.md) describe these in context.

## Models

- The models are not refinements of running code. The handover, bootstrap and bring-up modules run in the boot stage or the monitor, together with the classification of failure scopes and the identity types that the handover needs. Nothing that runs uses the rest.
- The reference models share vocabulary, helpers and constants with the models they check, and come from the same reading of the rules. Agreement between them is not independent confirmation.
- Not specified or modeled: how a parked processor would start to run a guest, a complete classification of the reasons for leaving a guest, stopping several virtual processors together, building the second-level page tables, platform services for a guest, and where a restarted guest's image comes from.
- Known weaknesses of the rules themselves are listed in the [partition models](../specifications/partition-models.md) and the [execution contracts](../specifications/execution-contracts.md).

## Verification

- Privileged files are covered by inspection and emulated runs only.
- The list of deliberate faults is maintained so that all are caught. That is not a measure of how good the tests are.
- Three ownership proofs of the core (`two_holders_match_the_definition`, `ownership_is_preserved` and `ownership_cores_are_exclusive`) have not been run again since the last change to the validation function they are about. Until they are, their earlier results say nothing about the present code. Two of them need more memory than a hosted runner has, so a full run on GitHub does not settle the question.
- Proofs are small and bounded. Of the ownership proofs, none covers devices or completeness.
- No structural coverage is measured.
- The change detection for safety arguments can name files and functions, not constants, type layouts or build settings.
