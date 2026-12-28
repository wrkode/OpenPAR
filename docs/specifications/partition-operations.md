# Partition operations

Rules for operating a partition within a plan: what a request is bound to, when it is checked, how far a failure reaches, and what happens afterward. Code comments cite the rules by number.

**Status.** These are design rules. The host-only models in [`crates/native-model`](../../crates/native-model) follow the parts marked as modeled below. No runtime performs partition operations, and no guest runs. The experimental boot stage and monitor implement only validation, handover and processor initialization, under emulation.

## 1. Operations

| Operation | Level | Effect | Changes ownership |
|---|---|---|---|
| Bootstrap | platform | from a machine with nothing running to a plan in force | establishes it, for the whole plan |
| Start, stop, restart | partition | on the resources the plan already gives the partition | no |
| Recover | partition | returns a failed partition to a known state, or quarantines it | no |
| Reconfigure | platform | replaces the plan | yes: a new plan, validated as a whole |

A stopped partition keeps its resources. Starting it again is not a reassignment. A partition may be started after bootstrap. Reconfiguration is not modeled.

## 2. Rules

1. **Refuse on doubt.** Missing, unknown, stale or unverifiable input refuses the operation it concerns. No step turns "unknown" into "no problem".
2. **Keep decisions separate.** Evidence does not decide admission, admission does not observe hardware, and revalidation does not extend evidence.
3. **Bind every request.** An authorization names one operation on one partition, the plan, the boot, the partition's state version, a number used once, the sequencer that issued the number, and the last tick at which it may be used. A mismatch in any of them is refused. Where the request came from is recorded and never consulted.
4. **Check again at the moment of execution.** Acceptance is not enough. Immediately before the first step that changes anything, the operation is revalidated: the platform guarantees hold, the live machine still matches the plan for this partition, and none of its resources is uncertain (recovery is exempt from this last check, since it observes them itself). A failed check changes no resource. The result is never reused for another operation or boot.
5. **The runtime does not judge.** It receives an authorization and refuses without one. It does not interpret evidence or admission policy.
6. **Bootstrap is atomic.** A plan is validated and established whole, or nothing starts. Afterward each partition operation succeeds or fails on its own.
7. **No reassignment without reconfiguration.** Partition operations never move a resource to another holder. A quarantined resource returns to service only through a new plan, even to its previous holder.
8. **Unknown machine or boot satisfies nothing.** Evidence bound to a machine or a boot does not apply when either is unknown.
9. **Observe again after a failure.** What was known about a resource or the platform before a failure is not evidence after it. A partition's uncertain resources are observed again before recovery puts them back in use. The platform guarantees are observed again before platform recovery.
10. **Nothing fails silently.** Every failure, its scope, and every partition stopped or quarantined is reported. A further failure of an already quarantined partition is reported again.
11. **Models grant nothing.** A result of a simulation or model is never accepted where hardware evidence is required.

### How the models follow rules 3 and 4

Rule 3 is the `Authorization` type. The machine and the runtime image are not part of it; the plan and boot identities are abstract numbers.

For rule 4, `lifecycle` revalidates in the operation's first step, one tick after acceptance, and `progress` revalidates at acceptance, before it issues the first command. Both check the conditions listed in the rule. Neither checks expiry a second time, and neither checks between later steps, so a change of the live machine during an operation goes unnoticed by that operation.

A management request is checked in a fixed order, and a refusal changes nothing. In `progress`: endpoint, partition, plan and boot, sequencer, freshness, expiry, repetition, revoked or replayed number, quarantine, version, operation in progress, phase, exhausted identifiers, revalidation. A second operation is refused as busy, never queued.

## 3. Bootstrap rollback

If bootstrap fails before the plan is fully in force, nothing starts. There is no partial success and no partition to recover. The state of the machine counts as unknown, and a new attempt begins from the start.

What exists today:

- The model `system::System::bootstrap` builds every table and the engine, or returns an error and nothing.
- The experimental boot stage makes every refusal before it leaves firmware boot services and returns to the boot manager. After that point there is no return: it halts with a terminal code.
- The experimental monitor refuses a handover block whole if any check fails, and halts. It undoes nothing. The machine must be reset.

Rollback differs from recovery: recovery applies to a platform that was established and has partitions to preserve.

## 4. Failure scope

Every failure is given a scope before anything acts on it: the partitions it may have affected. The scope comes from the validated plan's dependency domains (DMA, interrupt, reset, power, failure) and is never smaller than the evidence supports.

| Class (`Containment`) | When | Acts on |
|---|---|---|
| Partitions | the affected resource belongs to a partition, and every holder that shares a domain with it is a known partition | exactly those partitions; the others keep running |
| Monitor integrity | the resource, or a member of a shared domain, belongs to the monitor | the platform |
| Platform | a platform-wide guarantee is lost | the platform |
| Unknown | see below | the platform |

`scope::classify` checks all five kinds of domain for a device, and power and failure domains for a core. For a host address it uses only the owner of the memory.

### The undetermined case

**A scope that cannot be established is the platform's.** This holds when:

- a resource has no recorded domain of a kind that applies, or its domain is unknown or has no boundary;
- a member of a shared domain is held by nobody;
- the affected resource or address is held by nobody;
- a fault names no partition, or one that does not exist.

No later step turns an unknown scope into a local one without a new observation. An unknown failure therefore stops partitions that may be healthy. That cost is accepted, because their containment can no longer be shown.

Platform scope stops every partition and withdraws the platform guarantees. No partition operation passes revalidation until they are restored by [platform recovery](authorities.md#9-platform-recovery) or a new bootstrap.

## 5. Recovery and quarantine

Recovery stops the partition's processors, resets its devices, scrubs its memory, observes its resources, loads its image and launches it. If one of those steps fails or is not confirmed in time, the partition is quarantined, together with its resources. A separate failure that interrupts recovery leaves it failed, so that recovery can be authorized again.

Quarantine is final within a plan. Recovery is never automatic: it needs its own authorization.

## 6. No hardware admission

No plan can be admitted to run on physical hardware. Two independent facts ensure it:

1. **No authenticated record of a physical experiment can be made.** `Stage::Hardware` in `openpar-core` trusts only a laboratory record whose integrity is `Authenticated`. That variant holds an `Authentication` value, whose only field has a private type. No constructor exists outside the core crate's own tests. No file format can express such a record either.
2. **Nothing acts on an admission.** No runtime component reads one.

Authentication would be necessary, not sufficient. It is not designed or implemented, and neither is verified machine identity.

The experimental boot stage therefore reads a **bootstrap manifest**, which is not an admission. It must state `admission none`, `purpose emulation-only` and `environment qemu-ovmf`, and text that begins like an admission record is refused. See [boot stage](boot-stage.md).
