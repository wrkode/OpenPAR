# Architecture overview

OpenPAR has three parts. They share one definition of ownership and little else, and they are at very different stages.

| Part | Runs where | State |
|---|---|---|
| Management and validation layer | An ordinary program on any host | Implemented |
| Boot stage and monitor | A UEFI program and a bare-metal program, under QEMU emulation | Experimental |
| Native partition runtime | Would run on the partitioned machine | Not implemented; parts are modeled |

## From a machine to a decision

```mermaid
flowchart LR
    L["Linux host<br/>tools/discover.sh"] --> C["Capture directory"]
    C -->|"openparctl extract"| F["Facts"]
    U["UEFI probe<br/>(emulation)"] --> F
    F -->|"openparctl import"| I["Inventory"]
    T["Intent"] --> P
    I --> P["Planner<br/>openpar-plan"]
    P --> V["Validator<br/>openpar-core"]
    V --> S["simulate, resolve, verify"]
    V --> A["admit, decide<br/>(simulation only)"]
    R["Runtime profile"] --> A
```

1. A **description** of a machine is collected or written by hand. Collection only reads.
2. **Import** turns facts into an *inventory*: a canonical text with an identity. Contradictions refuse it. What nobody observed stays unknown.
3. An **intent** says what the owner of the machine wants: a monitor, partitions, their cores, memory and devices, exactly or as amounts.
4. The **planner** finds a placement for amounts. It may fail to find one that exists, and it says so.
5. The **validator** checks the result: every claim refers to something that exists and is not reserved, nothing has two owners, and nothing that a partition owns depends on something it does not own. It is the only validator. The planner's output gets no special trust.
6. **Admission** compares what the plan needs from a runtime with what a *profile* says the runtime provides, how that is known, and at which stage. Today only the stage *simulation* can be reached.

Every result names the content it was made from by digest: inventory, intent, plan, profile and the rules themselves. A changed input or a changed rule makes an old decision stale. The digests name content; they authenticate nothing.

## From a plan to processors

Under emulation only, the same validator also runs in firmware:

```mermaid
sequenceDiagram
    participant H as Host tools
    participant B as Boot stage (UEFI)
    participant M as Monitor
    participant A as Other processors
    H->>B: manifest, inventory, plan, monitor image
    B->>B: confirm the environment, check digests
    B->>B: validate the plan with openpar-core
    B->>B: compare the plan with the machine it runs on
    B->>B: leave boot services
    B->>M: transfer with a handover block
    M->>M: own stack, tables and heap, check the block
    M->>A: start each processor the block names
    A->>M: confirm identity and stack, then park
    M->>M: account for every processor, report, halt
```

There the path ends. No partition is entered, and the parked processors run nothing. The [native runtime](native-runtime.md) page says what is missing.

## Crates

| Crate | Content | `no_std` |
|---|---|---|
| `openpar-core` | Inventory, ownership validation, capability admission, evidence. Allocates nothing | yes |
| `openpar-digest` | SHA-256 for naming content | yes |
| `openpar-tables` | Bounded parsers for ACPI and related firmware tables | yes |
| `openpar-plan` | Planner, plan and policy identities | yes |
| `openpar-sim` | A model of a runtime that runs a validated plan, for simulation | yes |
| `openpar-capture` | Turns captures and facts into inventories | no |
| `openparctl` | The command-line tool | no |
| `openpar-native-model` | Models of mappings, lifecycle, authority and failure; the handover contracts and the bring-up rules that the boot stage and the monitor use | yes |
| `openpar-execution-model` | Models of the contracts for running a guest. Used by nothing that runs | yes |
| `openpar-probe` | UEFI discovery probe | yes |
| `openpar-boot-stage` | UEFI boot stage | yes |
| `openpar-monitor` | Bare-metal monitor | yes |

There are no third-party crates. Every crate forbids `unsafe` code except in three files, which are the subject of [privileged boundaries](privileged-boundaries.md).

## Principles

- **One validator.** Ownership is decided by `openpar-core` and nowhere else. The command line, the planner and the boot stage call it.
- **Proof types.** `ValidatedPlan` and `Admitted` can only be obtained by passing the checks. Code that needs a checked plan takes that type.
- **Unknown is not yes.** A missing fact leads to a refusal or an explicit unknown.
- **Bounded work.** The deciding checks count their steps against a budget and stop with a reason when it is used up. Not every command is bounded in this way; see the [limitations](../limitations/README.md).
- **Safe logic, thin privilege.** In the probe, the boot stage and the monitor, decisions are in safe code that is tested on the host. The privileged files collect observations and carry out operations.
- **Management is not the runtime.** Partitions should not need the management layer, or a general-purpose host, to keep running. This is a goal for the native runtime, not a property of anything that exists.
