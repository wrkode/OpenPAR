# Design decisions

This page records the decisions that shape OpenPAR, with their reasons and costs. A new decision is added here in the pull request that makes it. A decision that no longer holds is marked as replaced, not removed.

## 1. One validator for ownership

**Decision.** `openpar-core` alone decides whether a plan is acceptable. The planner, the command line, the simulator and the boot stage use it. The monitor does not repeat it: it checks that the handover block is intact and is meant for this boot.

**Why.** Two validators drift apart, and then the weaker one decides.

**Cost.** A defect in the core affects everything that uses it. It is kept small, allocation-free and without `unsafe` code.

## 2. A refusal says what kind of refusal it is

**Decision.** Reasons have stable codes and a category: an invalid request, proven lack of resources, a planner that gave up, a capability known to be absent, insufficient evidence, or a budget that was used up.

**Why.** "No" and "I could not find out" need different reactions. A planner that failed has not shown that no placement exists.

## 3. Unknown is never yes

**Decision.** Missing, unknown and contradictory information leads to a refusal or an explicit unknown. A device whose dependencies nobody described cannot be separated from others.

**Cost.** Plans are refused that would have worked. Known places where the implementation still falls short of the rule are in the [limitations](../limitations/README.md).

## 4. Facts carry their origin

**Decision.** An inventory keeps observed, declared and derived facts apart, and says which kind of evidence an observation is: hardware advertisement, firmware description, runtime observation, and so on. One kind never substitutes for another.

**Why.** Firmware that describes a feature does not show that it works, and a running system that uses it says nothing about another one.

## 5. Content is named by digests, and digests authenticate nothing

**Decision.** Inventories, intents, plans, profiles and the rules of admission are named by SHA-256 over canonical text. A decision holds only for the content it names.

**Why.** Drift has to be noticed. A stale decision must not look current.

**Cost.** Whoever can change a file can also compute its new digest. Authentication is a separate problem that is not solved.

## 6. A small SHA-256 of its own, for naming only

**Decision.** The project has its own implementation of SHA-256, without `unsafe` code or dependencies, tested against published vectors and an independent implementation. It must not be used with keys. Anything with a key needs an established library and a new decision.

**Cost.** A wrong digest would be a correctness and security defect, and no wide use would reveal it.

## 7. No third-party crates for now

**Decision.** The workspace depends on nothing outside itself. A dependency can be added after a decision that covers its license, its minimum Rust version, its `unsafe` code, what it brings along and who maintains it.

**Why.** Much of the code is meant to run with high privilege or to decide about it.

**Cost.** Some code exists that a library could provide.

## 8. Hardware admission is impossible by construction

**Decision.** A plan can be admitted for simulation. The stage for hardware needs an authenticated record of a physical experiment, and no code can make one: the type has no constructor.

**Why.** It should not be possible to claim more than has been shown by editing a file or passing a flag.

## 9. Cores are named by their threads

**Decision.** Cores, dies and sockets are named by the smallest hardware thread identifier they contain. The numbers that an operating system or firmware gave them are kept as provenance.

**Why.** Different environments number the same machine differently. Names that depend on them would make one machine look like two.

## 10. No persistent general-purpose host

**Decision.** The planned runtime keeps partitions running without a host operating system underneath, and without the management layer being reachable. Management is a client, not a parent.

**Cost.** Services that a host would provide have to be done without, given to a partition, or built.

## 11. A UEFI application as boot stage, and a separate monitor

**Decision.** The firmware's boot manager starts a UEFI application that reads and validates its inputs, leaves boot services, and transfers to a monitor that owns its own stack, tables and memory and calls no firmware.

**Why.** What needs firmware ends before what must not depend on it begins. The handover is one block of data with a digest.

**Cost.** Two programs, a versioned contract between them, and a point after which a failure cannot return to firmware.

## 12. Containment, restart and recovery are different operations

**Decision.** Stopping something, restarting a guest, recovering a partition after a failure, and restoring the platform's guarantees are separate operations with separate authority. A failure whose extent is unknown is never treated as local.

**Why.** "Restart it" is dangerous when nobody knows what the failure touched.

## 13. One sequencing authority for each scope

**Decision.** Orders to the monitor are numbered by a single configured authority. A revocation counts only once the monitor has acknowledged it.

**Why.** With two issuers, or with a revocation that never arrived, "the newest order" has no meaning.

## 14. `unsafe` code in three files, with ceilings and records

**Decision.** `unsafe` code and assembly exist only in the privileged interfaces of the probe, the boot stage and the monitor. Their amount has a ceiling, each site has an explanation, and each explanation has a record of what it depends on.

**Cost.** The records are work, and they do not show that an explanation is true. The [policy](../development/unsafe-policy.md) lists what the tools cannot see.

## 15. Emulation before hardware

**Decision.** Privileged code runs under QEMU's software emulation only, until people who did not write it have reviewed it.

**Why.** On a real machine an error can damage data or hang the machine, and it is much harder to observe.

**Cost.** Emulation shows little about real parallelism, timing, memory ordering, virtualization extensions or other firmware.
