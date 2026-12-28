# Failure and recovery

OpenPAR explores dividing a machine into partitions that fail and restart independently. This page explains the ideas for readers new to the project.

**No recovery is implemented.** The ideas here exist as rules and host-only models. No guest runs, so no guest has failed or been restarted.

## Containment is not recovery

**Containment** stops something so that a failure cannot spread. It only takes service away. **Recovery** brings something back into service. It needs evidence that what it brings back is in a known state.

They have different risks, so they need different authority. Stopping one instance is useful even when little is known about the system. Restarting on that same information could put a damaged resource back into use. In the models, permission to contain never includes permission to recover, and nothing recovers by itself.

## First question: how far did it reach?

Before acting, the monitor would assign the failure a scope.

```mermaid
flowchart TD
    F[Failure] --> Q{Can its reach be shown from evidence?}
    Q -- "yes: these partitions only" --> P[Stop those partitions; others keep running]
    Q -- "it reached the monitor or a platform guarantee" --> A[Stop every partition]
    Q -- "no" --> A
    P --> R[Authorized recovery of each partition]
    A --> O[New observation of the platform]
    O --> PR[Authorized platform recovery]
    PR --> R
```

The scope comes from the validated plan. If two partitions share a power or failure domain, for example, a failure in that domain concerns both.

## Why unknown is never local

Suppose a guest stops for a reason the monitor cannot explain. It is tempting to restart that guest and leave the others alone.

But "I saw no effect on the others" differs from "there was none". If the cause was corrupted monitor state, the others are running without the separation they are supposed to have. Treating the failure as local would hide that.

So a failure is local only when evidence supports it. Otherwise it is handled as a failure of the platform, and no later step may relabel it without a new observation. The cost is real: healthy partitions may be stopped.

The strength of this rule depends on its inputs. The models have one deliberate choice worth knowing: an unknown kind of guest exit fails only that partition in the native model, while an exit reported as unclassified stops being local in the execution model. They have not been reconciled.

## Four ways back

| | What changes | Who holds the resources | What it needs |
|---|---|---|---|
| **Guest restart** | the guest's execution and memory contents | same partition | every physical resource known to be healthy |
| **Partition recovery** | the guest, after doubtful resources are checked again | same partition | new evidence for each doubtful resource |
| **Reconfiguration** | which partition holds which resource | may change | a new plan, validated as a whole |
| **Processor reclamation** | whether a withdrawn physical processor may be used again | nobody gains it | a way to establish that processor's real state |

They are kept apart because their difficulty differs so much. With hardware virtualization, restarting a guest resets *virtual* processors and touches no physical one. Reclaiming a physical processor that stopped answering means finding out what it is doing. If one operation covered both, the easy case would inherit the hardest requirement, or the hard case would be done on too little evidence.

After a crash, a partition whose resources are all in an established state can use a plain guest restart. It still needs the authority to recover.

## Doubtful and withdrawn resources

- **Pending revalidation**: the partition keeps the resource but may not use it until it is shown to be ready.
- **Quarantined**: the resource is withdrawn from service. Only a new plan returns it, even to the same partition.

A timeout does not settle a resource's state. A processor that did not confirm that it stopped may still be running, and may still write memory. The models therefore mark both as uncertain.

## What exists

| Idea | State |
|---|---|
| Failure scope from a plan | modeled; the boot stage also computes a scope table for the handover block, which nothing acts on yet |
| Stop, restart, recover, quarantine | modeled, with abstract steps |
| Lost, late and repeated completion reports | modeled |
| Separate authorities, revocation, loss of a trusted clock | modeled; no management interface exists |
| Choice among the four ways back | modeled as a decision; only guest restart has modeled steps |
| Revalidation, reconfiguration, reclamation procedures | not modeled or implemented |
| Stopping several virtual processors together | not modeled |
| Reloading an image after memory was cleared | not specified |
| Withdrawing a processor that did not start correctly | implemented in the experimental monitor's accounting, under emulation only; the monitor then ends |
| Isolation or recovery on hardware | not implemented, not claimed |

## Further reading

- [Partition operations](../specifications/partition-operations.md): the rules
- [Authorities](../specifications/authorities.md): who may order what
- [Execution contracts](../specifications/execution-contracts.md): restart in detail
- [Partition models](../specifications/partition-models.md): what has been checked, and how
