# Evidence

OpenPAR keeps two questions apart: what is said about a machine or a runtime, and how anyone knows. This page explains the second. The authority is `crates/core/src/layers.rs` for facts about a machine, and `crates/core/src/capability.rs` and `provenance.rs` for claims about a runtime. The rules are listed in the [resource model](../specifications/resource-model.md).

## Five categories of evidence

A fact about a machine can come from five independent sources.

| Category | What it is | Example |
|---|---|---|
| **Hardware advertisement** | What a device says that it can do | A capability register, a processor feature flag |
| **Firmware description** | What firmware says the platform has | An ACPI table, the memory map |
| **Discovery environment** | What the system that ran discovery made of it | Whether Linux shows every remapping unit |
| **Runtime observation** | What a running system did while it was observed | Interrupts were being delivered through remapping |
| **Physically qualified** | What a reviewed trial on this machine showed | None exists. No file can state it |

The categories are not a ladder. None implies another, and agreement among several does not add up to a stronger one. In an inventory, a runtime observation is always about the *discovery environment*. It shows how that Linux system ran, not what the runtime of a plan would do.

### One category's "no" is not another's

If firmware describes no DMA remapping, that is a firmware description. It does not say that the hardware lacks the capability, since firmware may have it switched off or may not describe it. The converse holds as well: a register that advertises a capability does not show that firmware set it up.

So a negative fact is reported with the category it rests on, and nothing is concluded for the others. When one category supports a capability and another contradicts it, `assess` reports the conflict and does not pick a side.

```sh
cargo run -q --locked -p openparctl -- assess fixtures/diff/contradictory.inv
```

The output of this example includes `conflict interrupt-remapping: categories disagree, reported and not resolved`.

## Observed, declared, derived

Independently of its category, each fact in an inventory of format 3 or 4 says how it got there.

| Kind | Meaning | What it can do |
|---|---|---|
| **Observed** | A tool read it from the machine | Counts as evidence of its category |
| **Declared** | A person stated it, with who, when and how | Is recorded. It never becomes a platform feature, however well it agrees with observations |
| **Derived** | A rule concluded it from other facts | Adds no evidence. It can meet a runtime's need only if the core can reproduce it from the inventory's own observations |

A derived fact has no category. If its rule gives the opposite result from premises that are all present, the inventory is contradictory and is refused. The [rules and their premises](../specifications/resource-model.md#derived-facts) are few and fixed in the code.

The same thinking applies to the state of a running system. What a monitor concludes about a processor from its own requests and the answers it received is derived. It is not an independent observation of that processor.

Do not confuse these words with the *basis* of a device boundary (`inferred`, `reported`, `observed`), which is described under [inventories](inventories.md#device-dependencies).

## Completeness

Silence has to be interpreted. An inventory states for each aspect of the machine how it was described:

| State | Meaning |
|---|---|
| `observed` | Read in full by the discovery environment |
| `declared` | Stated by a person |
| `derived` | Concluded from other observations |
| `incomplete` | Read in part |
| `unsupported` | The environment has no way to observe it |
| `not-observed` | The environment could have observed it, but did not |

An aspect without a statement is unknown. Placement needs processor enumeration, core topology, SMT topology and memory to be `observed`. This is why nothing is placed on an inventory made under UEFI: its topology is derived from the bootstrap processor's description and not observed on every processor. Older formats without such statements are an exception with known limitations, see [legacy semantics](../specifications/resource-model.md#legacy-semantics).

## Claims about a runtime

A *capability profile* is a file that says what a runtime provides, for example exclusive processors or containment of faults. A claim applies only to one runtime, revision, configuration and platform. All four have to match.

For each capability the profile states the support, and lists observations. An observation has a **method**: `documented`, `source-reviewed`, `built`, `simulated` or `hardware-observed`. These methods are a different list from the five categories above, and again none implies another. That something was built shows only that it compiled. A failed observation counts whoever reports it. A pass has to be trusted.

### Provenance and authentication

What a record says is separate from whether it can be relied on. For each observation these are kept apart:

| Part | Question |
|---|---|
| Origin | Who says so: a declaration, a record made by a tool during a trial, or the model |
| Integrity | What protects the record on its way to the check |
| Applicability | Is it about this platform? |
| Freshness | Can anything that it depends on have changed since? |

Integrity cannot be stated in a file. A checksum shows that nothing changed by accident, but whoever changes a record can make a new checksum. Trust is not recorded either: the core decides it each time.

A digest is not authentication. It names content.

### Stages

| Stage | What it would permit | Today |
|---|---|---|
| Simulation | A run in the model backend only | Works, for the model's own profile. The evidence comes from running the model on the plan at hand |
| Hardware | Necessary, but not sufficient, for a launch on a physical machine | Impossible |

### Why hardware admission is impossible today

The hardware stage accepts only a hardware observation whose record is authenticated, about this platform and current. It asks the same of the inventory.

In the core, an authenticated record holds a value of the type `Authentication`. The type's only field is private, and there is no constructor except in the core's own tests. No parser, importer, model or command can make such a value, because the code would not compile. The project's libraries also forbid unsafe code, which could otherwise forge one. Whatever a file says, it is refused.

This is deliberate. No mechanism for authenticating a record is implemented, and there are no records of physical trials to authenticate. The boundary protects against mistakes and hostile *input*. It does not protect against somebody who changes the program.

Each capability that concerns devices also lists the [categories of evidence it needs](../specifications/resource-model.md#evidence-required-per-capability). All of them include physical qualification, so `assess` answers `qualified-for-hardware ...: no` for every inventory.

## The four components of an inventory identity

The categories also explain how an inventory's identity is built. Things that change for different reasons are named separately:

| Component | Covers | Changes, for example, when |
|---|---|---|
| **Topology** | The machine's structure and what hardware advertises | A card is added |
| **Firmware** | What firmware reserves and describes | A firmware setting changes a reservation |
| **Operational** | What was switched on or off while discovery ran | Interrupt remapping was off for a device |
| **Discovery** | The tool, kernel and environment that looked, what they could see, and every derived fact | Another kernel ran discovery |

A combined identity covers the four and the platform label, and it is the one that plans and decisions compare. Any change in any component therefore ends a decision. The components only help to explain what changed. One cause can show up in several of them: a new kernel may also reveal more of the topology. The [resource model](../specifications/resource-model.md#which-change-touches-which-identity) has a tested table of changes and components.
