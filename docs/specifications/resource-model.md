# Resource model

This document specifies how OpenPAR describes a machine, checks a plan against that description, and decides whether a runtime's claims are sufficient. It also specifies the text formats and identities involved. The code is the authority: `crates/core`, `crates/plan`, `crates/sim`, `crates/capture` and `crates/ctl`. The formats are development formats and may change.

**Status.** Everything here is implemented and works offline, on files. Nothing in it touches hardware. Passing every check means that a plan is consistent with a *description* of a machine. It is not permission to launch, not evidence about a runtime, and not evidence that any hardware enforces a boundary. Nothing in the repository executes a resolved plan. Admission for hardware is impossible today, for the reasons given in [Admission](#admission). OpenPAR's privileged code is separate and has run only under QEMU TCG with OVMF firmware.

For an introduction to the ideas, read [partitioning](../concepts/partitioning.md), [inventories](../concepts/inventories.md) and [evidence](../concepts/evidence.md) first.

## Crates

| Crate | Role | Properties |
|---|---|---|
| `openpar-core` | Normalizes inventories, checks ownership, decides admission | `no_std`, no allocation, no I/O, no unsafe code |
| `openpar-plan` | Places resources, computes identities | `no_std` with `alloc`, no unsafe code. Not trusted: the core checks every placement |
| `openpar-digest` | SHA-256 | No unsafe code |
| `openpar-sim` | A model runtime that exercises the capability contract | `no_std` with `alloc`, no unsafe code |
| `openpar-capture` | Turns recorded facts into an inventory. Its `linux` module is the only part that knows Linux file names | No unsafe code |
| `openparctl` | File formats and command line | No unsafe code |

Three core types can only be obtained by passing the checks that their names describe: `Inventory`, `ValidatedPlan` and `Admitted`. The core sorts and merges in buffers that its caller lends.

## Commands

```text
openparctl [--json] [--work STEPS] [--legacy-completeness] COMMAND
  simulate INVENTORY INTENT           place resources and describe the result
  resolve INVENTORY INTENT            write the resolved plan
  verify INVENTORY PLAN [INTENT]      check a resolved plan against an inventory
  admit INVENTORY INTENT PROFILE      also check runtime capabilities
  rehearse INVENTORY INTENT [DEFECT]  run the model backend
  decide INVENTORY INTENT PROFILE     admit, and write a record of what was judged
  revalidate DECISION INVENTORY INTENT PROFILE [HOLDER:ROLE=FILE...]
                                      check that a recorded decision still holds
  assess INVENTORY [PROFILE]          report what is known and what is missing
  canonical INVENTORY                 write an inventory in canonical form
  identify FILE                       name the content of any file
  extract [--legacy-capture] CAPTURE-DIRECTORY
                                      turn a Linux capture into portable facts
  provenance CAPTURE-DIRECTORY [OTHER-CAPTURE]
                                      say how a capture was made, and whether
                                      two come from the same boot
  import [--legacy-inventory | --construction 3] FACTS PLATFORM-LABEL
                                      turn facts into an inventory,
                                      of format 4, or of format 2 or 3 for
                                      replay
  diff INVENTORY-A INVENTORY-B        compare two inventories, component by
                                      component; exit 0 identical, 2 different,
                                      3 incomparable, 1 invalid input
```

From a source checkout, using the synthetic fixtures:

```sh
cargo run -q --locked -p openparctl -- simulate fixtures/server.inv fixtures/two.plan
cargo run -q --locked -p openparctl -- admit fixtures/server.inv fixtures/plan/restartable.plan fixtures/profile/model.profile
cargo run -q --locked -p openparctl -- import fixtures/capture/laptop-uniform.facts synthetic
cargo run -q --locked -p openparctl -- diff fixtures/diff/base.inv fixtures/diff/device-removed.inv
```

Options come before the command. Exit status 0 means accepted and 1 means refused or not understood; `diff` adds 2 and 3, see [Comparing inventories](#comparing-inventories). Reports go to standard output. In text form reasons go to standard error, each with its code first, then its category in brackets if it has one, then an explanation. The same input gives the same output.

With `--json` every line on standard output is an object. A reason has `code`, `explanation` and `detail`, and, as far as they apply, `category`, `partition`, `resource`, `conflicting_owner`, `through`, `dependency`, `capability` and `evidence`. The last object is `{"type":"result","accepted":...}`.

`simulate` refuses an intent that has `require` rows (`E_PROFILE_REQUIRED`), because only `admit` can judge them. `resolve` does not judge them and writes the plan.

## Inventory

An inventory describes one machine. It is untrusted input until it is normalized, and it stays an unauthenticated statement afterwards.

| Item | Meaning |
|---|---|
| Platform | A label for the described machine. Admission compares it with the profile |
| Granule | Allocation unit in bytes, a power of two. A property of the target |
| SMT state | On, off or unknown. Unknown is refused, because disabled SMT hides siblings |
| Processor | 32-bit identifier with its core, socket, node and kind of core. Identifiers may have gaps |
| Core | Unique across the machine. Its processors always have one owner. Its kind is uniform, performance, efficiency or unknown |
| Node | Declared explicitly. May have no processors or no memory |
| Memory | Usable extents, each on one node |
| Reserved | Extents that no plan may use: `firmware`, `device-dma`, `device` or `other` |
| PCI functions | Segment, bus, device and function; class; the bridge above; whether firmware relies on the function's DMA; whether its interrupt messages pass hardware that can filter them. Bridges belong to the platform and cannot be claimed |
| Completeness of the device list | `pci complete` or `pci unknown` |
| Dependency domains | Sets of resources that depend on each other in one way |
| Caches | Which core uses which cache |
| Virtual functions | The physical function of each virtual one, and how many are enabled |
| Facts | Named platform properties, with their source from format 3 on |

Normalization sorts everything, merges touching memory extents on one node, merges touching or overlapping reservations that have the same reason, drops rows that only say unknown, and names each dependency domain and cache by its lowest member. Equivalent descriptions give equal inventories. If there is any contradiction, normalization reports it and returns no inventory. One mistake can cause several reports.

Normalization cannot detect a processor or device that discovery left out without saying so, a topology that is wrong but consistent, or a reservation that firmware did not report. The model has no representation for kinds of memory, for memory bandwidth, for cache allocation classes, or for a monitor that mediates virtual functions.

### Dependency domains

| Kind | Members | Applies to | Required |
|---|---|---|---|
| `dma` | Can reach each other, or cannot be told apart, by DMA | Devices | For each device of a partition |
| `interrupt` | Share interrupt delivery or the means to restrict it | Devices | For each device of a partition |
| `reset` | Are reset or disturbed when one of them is reset | Devices | For each device of a partition |
| `power` | Lose or change power together | Devices, cores, nodes | Only if a partition asks for `separate power` |
| `failure` | Fail together | Devices, cores, nodes | Only if a partition asks for `separate failure` |

No kind is derived from another. A membership that is missing is *unknown*. A membership can also be `unisolated`, which means known to have no boundary. Each states its basis: `inferred`, `reported` or `observed`.

For the first three kinds, every endpoint in the domain of a claimed device has to belong to the same partition. A member that nobody owns counts as a conflict, because nobody answers for it. The DMA and reset boundaries of *neighbors* have to be known as well. A neighbor is an endpoint of the same segment whose path reaches the root bus at the same place, or whose path is unknown. For interrupts there is no neighbor rule, since a shared line does not follow from a device's place.

For power and failure only other partitions count. If any partition asks for separation, these domains have to be known for the resources of all partitions.

### Virtual functions

A virtual function names a physical function that has to be listed, on the same segment, not virtual itself, and have virtual functions enabled. If the device list is complete, the number listed has to equal the number enabled. A physical function and all its virtual functions need one owner, even if each has a DMA domain of its own. OpenPAR enables no function and assigns no device; this is a check of descriptions.

### Caches

Cores that share a cache at one level also have to share every cache recorded further out. `simulate`, `verify` and `admit` list caches that several partitions share. That is information and refuses nothing. The absence of such a line proves nothing, because caches that were not recorded are not mentioned.

## Canonical topology

An inventory of format 4 names each core, die and socket by the **smallest processor identifier among the processors listed in it**. Discovery writes the hardware thread identifier (APIC or x2APIC identifier) as the processor identifier. The membership, meaning which processors share a core, is what the discovery environment reported. Only the names are canonical.

The reason is that environments number dies and cores differently. In format 3 a core identifier was packed from the environment's own package, die and core numbers, so the same core could have two names and one machine two topology identities.

- `cpu ID core CORE socket SOCKET ...`: `CORE` and `SOCKET` are such names.
- `cpu-die ID DIE`: one row for each listed processor.
- `numbering ID number N package P die D core C`: how the environment numbered the processor. This is provenance. It belongs to the discovery component and names nothing.

The core checks that every core, die and socket has the name of its smallest member, that every processor has exactly one die, that a core lies in one die and a die in one socket (`E_TOPOLOGY_NOT_CANONICAL`), and that the environment's numbers, where given, group the processors exactly as the names do and name no two processors alike (`E_NUMBERING_CONTRADICTORY`).

Limits:

- A name rests on the smallest *listed* processor. If that one is missing, the group gets another name. `diff` calls such a difference incomparable when either processor list may be incomplete.
- An `offline` row of format 4 holds the environment's own processor number, which is not a hardware identifier.
- On a kernel that reports no die, the extractor puts every core of a package in die 0.
- An intent or plan that names cores explicitly uses the names of one inventory. It has to be written or resolved again for an inventory of another format.

## Completeness and placement

`simulate`, `resolve`, `verify`, `admit`, `decide`, `revalidate` and `rehearse` place resources or check a placement. They ask first whether anything may be placed on the inventory at all. Plan validation in the core applies the same rule (`Inventory::placeable`), so a front end cannot skip it.

1. If the inventory says `processors unknown`, everything is refused with `E_PROCESSORS_INCOMPLETE`. A processor that is not listed could be the sibling of any core.
2. Otherwise `processor-enumeration`, `core-topology`, `smt-topology` and `memory` each have to be stated as `observed`. Each one that is `declared`, `derived`, `incomplete`, `unsupported`, `not-observed` or not stated is refused with `E_COVERAGE_INSUFFICIENT`.

**A UEFI inventory is never placed.** The UEFI probe derives the topology of all processors from the description of the bootstrap processor, and says so: its `core-topology` and `smt-topology` are `derived` or `not-observed`, never `observed`. Such an inventory can still be assessed and compared. See [firmware discovery](firmware-discovery.md).

### Legacy semantics

Formats from before completeness was recorded are read differently. The core calls this `Grounds::Legacy`: the inventory is placed *as declared*, and nothing counts as observed.

| Inventory | Rule 2 |
|---|---|
| Format 2 | Does not apply. The format cannot state completeness |
| Format 3 without any effective `completeness` row | Does not apply |
| Format 3 with at least one effective `completeness` row | Applies to all four aspects |
| Format 4 | Always applies, unless it has no effective `completeness` row *and* `--legacy-completeness` is given |

Rule 1 applies to every inventory of format 3 or 4, also under legacy semantics.

Three limitations follow, and users should know them:

- **An explicit `unknown` is dropped when the file is read.** A format 3 inventory whose only completeness rows say `unknown` has no effective row. It is therefore placed like one that states nothing. In format 4 the same rows lead to a refusal, because there an unstated aspect refuses.
- **`--legacy-completeness` applies to every command that places,** including `admit` and `decide`. It exists to reproduce results from before completeness was recorded.
- **It leaves no mark.** Neither a resolved plan nor a decision record says that it was made under legacy semantics. The same command without the option refuses the inventory, but a reader of the record alone cannot tell.

`import --legacy-inventory` refuses facts that format 2 could not represent honestly: an offline processor, or any stated completeness in which one of the four aspects is missing or not `observed`.

## Intent, placement and plan

An intent asks for resources for *holders*: the monitor, partitions, and `held` holders, which keep resources out of use on purpose. A plan needs exactly one monitor claim and at least one partition. A partition needs at least one core and some memory. The monitor needs memory, always stated explicitly. A held claim needs something: cores, memory or devices.

`monitor dedicated` gives the monitor cores of its own. `monitor resident` means that it runs only on partition cores and claims none; it then cannot promise a node or a kind of core.

Cores and memory can be requested exactly or by amount. Devices are always named, never chosen. Locality is `any`, `single-node` or `node N`. It is checked again after placement. A holder can ask for one kind of core, and a partition for separate power or failure domains.

The planner first takes exact requests, then requests for a fixed node, then for a single node, then the rest, by holder within each group. A single-node request whose cores or memory are partly exact counts as one for a fixed node. It takes the lowest-numbered cores by node and identifier, and memory in address order, preferring one extent that is large enough. The search is greedy. It does not look at power or failure domains, which are only checked afterwards.

A refusal says whether it is proven:

| Category | Meaning |
|---|---|
| `InvalidRequest` | Wrong in itself, or names something that cannot be claimed |
| `InsufficientResources` | Proven by adding up: the machine, a node or a kind of core has less than was asked of it |
| `UnsatisfiableConstraints` | The named resources, or any choice open to the request, cannot meet a constraint |
| `NoPlacementFound` | The greedy search found nothing. A placement may exist, and exact requests can state it |
| `UnsupportedCapability` | The runtime or machine is known not to provide something, or was seen to fail |
| `InsufficientEvidence` | Something that has to be known is not known well enough |
| `BudgetExhausted` | The check did not finish. It says nothing about the request |

Reasons about a faulty description of a machine have no category, because they do not answer a request.

A validated plan accounts for every core, byte and endpoint: monitor, partitions, held, unassigned, and for memory also reserved.

`verify` checks a resolved plan against an inventory. Any difference of the inventory identity refuses it (`E_INVENTORY_DRIFT`). Given the intent as well, the plan has to be exactly what that intent resolves to (`E_INTENT_DRIFT`, `E_PLAN_ALTERED`).

## Admission

Admission asks whether the claims of a runtime, stated in a *profile*, are enough for a validated plan. Support and evidence are separate questions.

- **Support** is `supported`, `conditional` on named conditions, `unsupported` or `unknown`.
- **Method** of an observation is `documented`, `source-reviewed`, `built`, `simulated` or `hardware-observed`. None implies another.
- **Outcome** is `passed`, `failed` or `inconclusive`.

The capabilities are `exclusive-cpu`, `private-memory`, `dma-remapping`, `interrupt-remapping`, `independent-launch`, `independent-shutdown`, `operator-relaunch`, `guest-reboot`, `fault-containment`, `device-reset-containment` and `host-independence`.

| Needed by | Capabilities |
|---|---|
| Every partition | `exclusive-cpu`, `private-memory` |
| A partition with a device | `dma-remapping`, `interrupt-remapping`, `device-reset-containment` |
| The platform, if any endpoint is listed or the device list may be incomplete | `dma-remapping`, `interrupt-remapping` |
| Whatever a `require` row names | That capability |

| Rule | Effect |
|---|---|
| Runtime, revision, configuration or platform differ from the target | Refused |
| Capability unsupported, unknown or not mentioned | Refused |
| Conditional with an unmet condition, or with no condition named | Refused |
| Any failed observation, whoever reports it | Refused, even if another passed |
| No passing observation by a method that the stage accepts | Refused |
| Such an observation exists but its record is not trusted | Refused |
| Device list incomplete | Refused |
| An endpoint whose interrupts are not known to be filtered, owned or not | Refused |
| An endpoint that no partition owns, without a known DMA boundary | Refused |
| Machine above a stated limit, or a needed feature absent or unknown | Refused |

There are two stages. Their rules are fixed in the core, and `fixtures/golden/policy.txt` shows them as text.

| | Simulation | Hardware |
|---|---|---|
| Accepted methods | `simulated`, `hardware-observed` | `hardware-observed` |
| Trusted records | Made by the model in this process, or as for hardware | Origin `laboratory`, authenticated, about this platform, current |
| Weakest basis of a device's DMA and interrupt boundary | `inferred` | `reported` |
| Weakest basis of a device's reset boundary | `inferred` | `observed` |
| Conditions that an intent assumes | Accepted | Refused |

**Hardware admission is impossible today.** A trusted record needs an authentication value that no code outside the core's own tests can construct. No mechanism for authenticating a record is implemented. Even a hardware admission would be necessary and not sufficient, since nothing executes a plan. `openparctl` uses the simulation stage only.

Simulated evidence is never read from a file. `admit` produces it by running the model on the plan at hand, and only for the profile scope `model`, revision `1`, configuration `two-partitions`. A file that claims the origin `model` is refused with `E_EVIDENCE_UNVERIFIED`. So no real runtime can be admitted even for simulation. The model tests the contract and is not evidence about any runtime. `rehearse` runs all its trials, optionally with one named defect that the matching trial has to notice.

Further limits: a profile is tied to a machine only by a label, so two machines with one label are the same to it. The basis of power and failure domains is not judged by any stage. A basis of `observed` in an inventory file is a statement like any other.

### What a needed feature may rest on

A profile's `needs` rows name platform features. From inventory format 3 on, three more rules apply, all in the core:

- A declared fact never becomes a feature, so it cannot meet a need.
- A feature that was observed as a `runtime-observation` cannot meet a need. It shows how the discovery environment ran (`E_FEATURE_OTHER_SYSTEM`).
- A derived feature meets a need only if its rule reproduces it from the inventory's own observations (`E_FEATURE_UNDERIVED`).

In format 2 features have no source, and these three rules do not apply.

## Derived facts

`rederive` in `crates/core/src/layers.rs` holds the rules. A premise counts only if the inventory has it as an *observation of the stated category*. Declarations and other derived facts are never premises.

| Premise | Category |
|---|---|
| `interrupt-remapping-advertised` | firmware description |
| `interrupt-remapping-detected` | hardware advertisement |
| `interrupt-remapping-active` | runtime observation |

The premises *contradict* each other if firmware says no while the registers or the running system say yes.

| Derived fact | Yes | No | Unknown | Meaning |
|---|---|---|---|---|
| `interrupt-remapping` | Advertised and detected are both yes | No contradiction, and advertised or detected is no | The premises contradict each other, or too few are known | By description, the platform offers interrupt remapping. Not that it is on, works or contains anything |
| `interrupt-remapping-sources-agree` | No contradiction, advertised is known, and detected or active is known | The premises contradict each other | Too few are known | Only that firmware did not say no while another source said yes |
| `checked-processors`, `checked-memory`, `checked-segments` | | | | Comparisons with sources that an inventory does not hold. There is no rule, so a profile can never rely on them in format 3 or 4 |

**`interrupt-remapping-sources-agree` is narrower than its name.** If firmware says yes and a unit's register says no, it is still `yes`. The conflict shows up elsewhere: `interrupt-remapping` is `no`, and `assess` reports that the categories disagree. The Linux extractor also writes `yes` when none of the sources is known. The core accepts that row, because unknown premises contradict nothing, but the row cannot meet a need.

If the premises determine a value and the inventory states the opposite, the inventory is refused with `E_FACT_CONTRADICTORY`.

## Evidence required per capability

For three capabilities the core fixes which categories of evidence hardware execution would need (`NEEDS` in `crates/core/src/layers.rs`). `assess` prints the standing of each.

| Capability | Category | Facts that speak about it |
|---|---|---|
| `dma-remapping` | hardware advertisement | none recorded today |
| | firmware description | `vt-d` |
| | runtime observation | none recorded today |
| | physically qualified | none possible |
| `interrupt-remapping` | hardware advertisement | `interrupt-remapping-detected` |
| | firmware description | `interrupt-remapping-advertised` |
| | runtime observation | `interrupt-remapping-active`, `interrupt-remapping-coverage`, always of the discovery environment |
| | physically qualified | none possible |
| `device-reset-containment` | hardware advertisement | none recorded today |
| | physically qualified | none possible |

The standing of a category is `supports`, `contradicts`, `contradictory`, `declared-only`, `not-observed`, `other-system` or `unavailable`. Only observations of that category count. A capability would be qualified only if every listed category supports it, and `physically-qualified` is always `unavailable`. When one category supports a capability and another contradicts it, `assess` reports a conflict and resolves nothing.

## Identities

An identity is the SHA-256 digest of a canonical text, written `sha256:` and 64 hexadecimal digits. Equal meaning gives equal text: comments, row order and the cut of touching extents do not count. **A digest names content. It is not authentication, authorization or attestation, and not evidence that hardware was qualified.** Whoever can change a record can compute its new digest.

| Identity | Covers |
|---|---|
| `inventory` | The description of the machine, by the construction of its format |
| `intent` | Requests, target, requirements, assumptions and image digests |
| `plan` | The exact placement, with the digests of inventory and intent |
| `evidence` | The profile, with the observations that the model added |
| `policy` | The rules of the stage, and the sources that apply them |
| `admission` | The decision record, which lists the five above and any inventory components |
| `artifact` | The bytes of any other file |

`identify` recognizes inventories, intents and profiles and names them by meaning; it names any other file by its bytes. It calls a profile's digest `profile`, because the `evidence` of an admission can include observations made by the model.

Two machines with the same shape and label have the same inventory identity. No identity here says which physical machine, which boot or which build of the program was involved.

### Inventory constructions

| Construction | Inventory format | Identity |
|---|---|---|
| 2 | 2 | Digest of the canonical text |
| 3 | 3 | Four component identities and a combined one |
| 4 | 4 | As 3, with [canonical topology](#canonical-topology) names |

Under constructions 3 and 4 every part of the inventory is in exactly one component, except the platform label, which only the combined identity covers.

| Component | Covers |
|---|---|
| `topology` | Granule, SMT state, completeness of the processor and device lists, nodes, processors, dies, usable memory, the place of every PCI function (address, class, parent, bridge buses, physical function), dependency domains, caches, and facts about hardware advertisement |
| `firmware` | Reservations, whether firmware relies on each function's DMA, and facts about firmware description |
| `operational` | Processors switched off, whether each function's interrupts are remapped, how many virtual functions are enabled, and facts about runtime observation |
| `discovery` | Discovery settings, the environment's own numbering, problem classes, completeness per aspect, facts about the discovery environment, and every derived fact |

Declared facts are in the component of the category that they are about. The text of a component starts with `openpar-identity N COMPONENT`, where `N` is the construction. The combined identity is the digest of:

```text
openpar-identity N inventory
platform LABEL
topology sha256:HEX
firmware sha256:HEX
operational sha256:HEX
discovery sha256:HEX
```

Any change of any component changes the combined identity, and that is what plans and decisions compare. Identities of different constructions are never compared or converted.

### Which change touches which identity

The test `each_change_touches_the_documented_components` in `crates/ctl/src/diff_tests.rs` checks this table against the fixtures in `fixtures/diff/`. Each row compares a fixture with `base.inv`.

| Fixture | Change | Components that change | Combined |
|---|---|---|---|
| `reordered` | Same rows in another order | none | same |
| `renumbered` | DMA groups named differently | none | same |
| `label` | Another platform label | none | changes |
| `firmware` | A reservation is gone, a declared firmware setting differs | firmware | changes |
| `kernel` | Another kernel release, nothing else seen differently | discovery | changes |
| `tool` | Another discovery tool | discovery | changes |
| `provenance-unknown` | Discovery settings not recorded | discovery | changes |
| `kernel-sees-more` | Another kernel that also shows more of a device | discovery, operational, topology | changes |
| `operational` | Interrupt remapping off for one function while discovery ran | operational, topology | changes |
| `device-added` | One more PCI function | firmware, operational, topology | changes |
| `device-removed` | One PCI function less | firmware, operational, topology | changes |
| `incomplete` | Device list may be incomplete, one function missing | firmware, operational, topology | changes |
| `offline` | A processor is switched off | operational, topology | changes |
| `contradictory` | A hardware register says no where the base says yes | topology | changes |
| `declared` | A hardware fact is declared instead of observed | topology | changes |

One real change can be seen in several components. The comparison never says which change caused another.

### Policy identity

The policy text has two parts. Tables state what a stage accepts. The line `rules sha256:...` is a digest over the source files that decide:

- every file in `crates/core/src`, the files of `crates/plan/src`, the digest crate's listed sources, and the model in `crates/sim/src/lib.rs`;
- `main.rs` and `format.rs` of `crates/ctl/src`.

The sources are compiled into the program for this. Any change to one of them, a comment included, changes the policy identity and so ends earlier decisions. This is deliberate: whether two versions of the rules decide alike cannot be computed. `openpar-capture` is not covered, because its result is an inventory with an identity of its own. The digest names sources, not the compiler or its options, and a modified program can print any digest.

**For contributors:** `fixtures/golden/policy.txt` holds the policy text of both stages. Editing any of those sources changes it, and the golden test then fails. Run the tests with `OPENPAR_BLESS=1` to rewrite the golden files, then review the difference: an edit that should not change behavior should change only the `rules` lines.

```sh
OPENPAR_BLESS=1 cargo test --locked -p openparctl
git diff fixtures/golden
```

## Decisions and revalidation

`decide` writes the identities that an admission rested on. The record carries no authority. `revalidate` first checks that record and inventory have the same construction (`E_IDENTITY_CONSTRUCTION`). It then judges everything again from the present files, takes nothing over from the earlier decision, and compares every identity (`E_DECISION_STALE`). Images are given as `HOLDER:ROLE=FILE` and have to be exactly those that the intent names.

This is the offline part of what would have to hold at the moment of execution. The rest is **not implemented**: authenticating the record, reading the inventory from this machine in this boot, establishing which runtime will run, verifying conditions instead of assuming them, and keeping all of that unchanged between check and use.

## Comparing inventories

`diff A B` compares two inventories of one construction, component by component.

| Exit | Result | Meaning |
|---|---|---|
| 0 | `identical` | The combined identities are equal |
| 2 | `different` | They differ, and every difference could be classified |
| 3 | `incomparable` | The constructions differ, or an item could not have been seen or is not known on one side |
| 1 | | An inventory could not be read. `E_DIFF_INVALID` names which |

Revalidation is required whenever the result is not `identical`. Each item has a stable identifier, the component and a key that holds no changeable value, such as `topology device:0000:04:00.0` or `discovery setting:kernel`.

| Item | When |
|---|---|
| `changed` | Both sides have the row, with different content. `provenance` is added if only the source of a fact differs |
| `added`, `removed` | One side lacks the row and would have shown it |
| `moved-out`, `moved-in` | A fact is in another component on each side |
| `incomparable ... device-list-incomplete` | A function is missing where the device list may be incomplete |
| `incomparable ... processor-list-incomplete` | The same for processors and their caches, or a processor's place differs under construction 4 while a list may be incomplete |
| `incomparable ... not-observed-in-this-environment` | The aspect that the item belongs to was not observed or declared there |
| `incomparable ... unknown-on-one-side` | One side does not know the value. Unknown and unstated are the same |

Inventories of format 2 are compared in one part, `unclassified`, because their rows do not say where they come from. The text output leaves values out; `--json` includes them.

## Work budget

Placement, plan validation and admission share one budget of two numbers: steps of work and reasons to report. The default is 500,000,000 steps and 1,000 reasons for one command. `--work STEPS` changes the first.

Steps count one for each item that is looked at or compared. They are taken before the work is done and depend only on the input, so the same input needs the same number of steps on every host.

**A step is not a unit of time.** Steps differ in cost, and one can include a binary search. The budget bounds time only roughly and promises none. The default is a choice. It is not proven to suffice for every valid plan at the file limits: the check of claimed devices, for example, grows with the number of claimed devices times the number of listed devices.

| Outcome | Code | Meaning |
|---|---|---|
| Work used up | `E_BUDGET_EXHAUSTED` | Says nothing about the request, good or bad |
| Enough reasons | `E_REASONS_TRUNCATED` | The reasons before it stand; others may exist |

A check that stopped never gives a validated plan or an admission, and its last reason says that it stopped.

### What is not metered

Reading and normalizing an inventory, `import`, `canonical`, `identify`, `assess`, `diff` and `extract` do not use the budget, and `--work` has no effect on them. They are bounded only by the input limits. Known costs that grow with the square of the input:

- **`diff`** searches the topology rows again for each cache row that one side lacks.
- **Reading an inventory**, which `import` does with its own result, compares each `numbering` row with all processors, each `offline` row with all processors, and each PCI function with the list of functions in some of the device checks.

Large hostile files can therefore take a long time. Run these commands on untrusted input only where they can be stopped. `extract` has further restrictions, see [the capture format](capture-format.md#reading-a-capture-safely).

## File formats

One row per line. `#` starts a comment. Words are separated by white space. Integers are decimal or prefixed with `0x`, without a sign. Extents include the start and exclude the end. The first row names the kind and version; the order of the others does not matter. An unknown or malformed row is an error, and so is a second row of a kind that may appear only once. A *label* has 1 to 80 characters from `A-Z a-z 0-9 . _ -`.

`HOLDER` is `monitor`, `partition:N` or `held:N`. `ADDRESS` is a PCI address written in full, `SSSS:BB:DD.F` in hexadecimal. `MEMBER` is `core:N`, `node:N` or `device:ADDRESS`.

### Limits

| Limit | Value |
|---|---|
| File, also a facts file | 4 MiB |
| Processors, or cores named in one intent or plan | 65,536 |
| Nodes | 1,024 |
| Usable extents, reservations, extents named in one intent or plan | 4,096 each |
| Holders | 1,024 |
| PCI functions, or devices named in one intent or plan | 4,096 |
| Domain rows | 16,384 |
| Cache rows | 393,216 |
| `feature`, `problem`, and a profile's `needs` rows | 256 each |
| `discovery` rows, `completeness` rows other than `unknown` | 22 each |
| `require` rows, `assume` rows | 4,096 each |
| `image` rows | 1,024 |
| `support` rows, `observed` rows | 64, 1,024 |
| Conditions for one capability | 16 |
| Rows of a facts file | 200,000 |
| Reasons shown | 1,000 |

A file above 4 MiB is refused with `E_LIMIT`. A row above a limit is refused with `E_PARSE` and its line.

### Inventory

```text
openpar-inventory 2
platform LABEL
granule BYTES
smt on|off|unknown
node N
cpu ID core ID socket ID node N kind uniform|performance|efficiency|unknown
memory START END node N
reserved START END firmware|device-dma|device|other
pci complete|unknown
device ADDRESS class HHHHHH parent root|unknown|ADDRESS firmware-dma yes|no|unknown remapped yes|no|unknown
       [virtual-of ADDRESS | virtual-functions N]
bridge ADDRESS secondary N subordinate N class ... (as device)
domain dma|interrupt|reset|power|failure NAME|unknown|unisolated MEMBER inferred|reported|observed
cache LEVEL data|instruction|unified BYTES NAME core:N
feature LABEL yes|no|unknown
```

`platform`, `granule`, `smt` and `pci` are required, once each. A device row is one line. The name of a domain or cache only groups its rows. Cache levels are 1 to 8.

Format 3 keeps these rows except `feature`, and adds:

```text
openpar-inventory 3
processors complete|unknown               required
offline N
feature LABEL yes|no|unknown observed CATEGORY
feature LABEL yes|no|unknown derived
feature LABEL yes|no|unknown declared CATEGORY by LABEL on LABEL via LABEL
discovery SETTING LABEL
problem LABEL
completeness ASPECT unknown|observed|declared|derived|incomplete|unsupported|not-observed
```

Format 4 adds two rows, and names cores and sockets as [Canonical topology](#canonical-topology) says:

```text
openpar-inventory 4
cpu-die ID DIE
numbering ID number N|unknown package P die D core C
```

- `CATEGORY` is `hardware-advertisement`, `firmware-description`, `discovery-environment` or `runtime-observation`. The word `physically-qualified` is understood and always refused (`E_FACT_UNQUALIFIABLE`).
- `SETTING` is `tool-version`, `script`, `revision`, `revision-basis`, `kernel`, `exit-status`, `completeness`, `environment`, `firmware-vendor`, `firmware-revision` or `artifact`. The value `unknown` is the same as no row. `environment` is `linux` or `uefi`, and a `uefi` inventory cannot have a `kernel`.
- `ASPECT` is `processor-enumeration`, `processor-capabilities`, `core-topology`, `smt-topology`, `cache-topology`, `numa`, `memory`, `pci`, `remapping-description`, `hardware-capabilities` or `operational-state`.
- `pci complete` means complete as far as the discovery environment enumerates. It is not a claim about every device that is physically present.

`canonical` writes an inventory in canonical form, which is itself valid input. `import` writes format 4, `import --construction 3` format 3 and `import --legacy-inventory` format 2; the older two exist to reproduce earlier results. The facts format that `import` reads is specified in [the capture format](capture-format.md#facts).

### Intent

```text
openpar-intent 2
target runtime LABEL revision LABEL configuration LABEL
monitor dedicated|resident
claim HOLDER cores ID|FIRST-LAST ...      or  claim HOLDER core-count N
claim HOLDER memory START END             or  claim HOLDER memory-size BYTES
claim HOLDER device ADDRESS
claim HOLDER locality any|single-node|node N
claim HOLDER core-kind KIND
claim HOLDER separate power|failure
require platform|HOLDER CAPABILITY
assume platform|HOLDER CONDITION
image HOLDER ROLE sha256:HEX
```

`monitor` is required, and so is one `locality` row for every holder. `admit` also needs `target`. The rows `cores`, `memory`, `device`, `require`, `assume` and `image` can repeat.

### Plan

```text
openpar-plan 1
inventory sha256:HEX
intent sha256:HEX
monitor dedicated|resident
claim ...                                 as in an intent, without core-count and memory-size
```

`resolve` writes it. `inventory`, `intent` and `monitor` are required, and so is one `locality` row for every holder.

### Profile

```text
openpar-profile 3
runtime LABEL
revision LABEL
configuration LABEL
platform LABEL
limit processors|segments N
needs FEATURE
support CAPABILITY supported|unsupported|unknown|conditional CONDITION ...
observed CAPABILITY METHOD passed|failed|inconclusive origin declared|laboratory applies this-platform|other-platform|unknown freshness current|stale|unknown
```

An `observed` row needs a `support` row for the same capability. A profile has no field for integrity: what a file says about its own protection protects nothing. The origin `laboratory` is the format's word for a record that a tool made during a trial on hardware. In a file it is only a claim.

### Decision record

```text
openpar-admission 1                       for an inventory of format 2
inventory|intent|plan|evidence|policy sha256:HEX

openpar-admission 2                       for an inventory of format 3 or 4
construction 3|4
inventory|topology|firmware|operational|discovery|intent|plan|evidence|policy sha256:HEX
```

One row for each name.

## Error codes

Codes are stable. They are never reused or given another meaning. The category is shown in the second column; a dash means that the reason has none. A test requires every code to be listed here.

### Files and usage

| Code | Category | Meaning |
|---|---|---|
| `E_INTERNAL` | - | A reason had no known code. This is a defect in the tool. |
| `E_USAGE` | - | The command line was not understood. |
| `E_FILE` | - | A file could not be read. |
| `E_LIMIT` | - | Something is larger than this tool accepts or shows. |
| `E_SCHEMA_VERSION` | - | The file is of another kind or version. |
| `E_PARSE` | - | A row is unknown, malformed, repeated or over a limit, or a required row is missing. |
| `E_PROFILE_REQUIRED` | InsufficientEvidence | The intent asks for runtime capabilities, which need a profile to judge. |
| `E_EVIDENCE_UNVERIFIED` | InsufficientEvidence | Only a run of the model in this process speaks for the model. A file cannot. |
| `E_INVENTORY_DRIFT` | - | The machine is not described as it was when the plan was made. The plan has to be resolved again. |
| `E_PLAN_ALTERED` | - | The plan is not what this intent resolves to on this machine. A row was changed, added or removed. |
| `E_INTENT_DRIFT` | - | The plan was made from another intent. |
| `E_DECISION_STALE` | - | Something that the decision was based on has changed. It has to be made again. |
| `E_IDENTITY_CONSTRUCTION` | - | The record names another construction of identities than the inventory has. It is never read as if it were of this one: the decision has to be made again. |
| `E_DIFF_INVALID` | - | One of the two inventories cannot be read, so nothing was compared. |
| `E_IMAGE_MISSING` | - | No file was given for an image that the intent names. |
| `E_IMAGE_CHANGED` | - | The file is not the one that the intent names. |
| `E_IMAGE_UNEXPECTED` | - | The intent names no such image, or the file was given twice. |
| `E_REHEARSAL_FAILED` | - | The model did not behave as this capability demands. |
| `E_CAPTURE_INCOMPLETE` | - | The capture or facts lack something that an inventory needs, or were cut short. |
| `E_CAPTURE_DAMAGED` | - | A file of the capture is missing, new or changed since it was written. |
| `E_CAPTURE_CONTRADICTORY` | - | Two parts of the capture do not agree. |
| `E_CAPTURE_LEGACY` | - | The capture predates recorded provenance. It is read only when asked for explicitly. |

### Every metered check

| Code | Category | Meaning |
|---|---|---|
| `E_BUDGET_EXHAUSTED` | BudgetExhausted | The check used up the work that it was allowed and stopped. The request may be fine or not. |
| `E_REASONS_TRUNCATED` | - | Enough reasons were found. The check stopped, so there may be others. |

### Description of a machine

| Code | Category | Meaning |
|---|---|---|
| `E_LABEL_INVALID` | - | A name is empty, too long or has characters other than letters, digits, dot, underscore and hyphen. |
| `E_GRANULE_INVALID` | - | The allocation granule is not a power of two. |
| `E_BUFFER_TOO_SMALL` | - | The caller lent too little scratch space. |
| `E_CPUS_MISSING` | - | The inventory lists no processor. |
| `E_MEMORY_MISSING` | - | The inventory lists no usable memory. |
| `E_SMT_UNKNOWN` | - | It is not known whether SMT is on, so a hidden sibling cannot be ruled out. |
| `E_SMT_CONTRADICTION` | - | SMT is reported off, yet this core has more than one processor. |
| `E_NODE_DUPLICATE` | - | The node is listed twice. |
| `E_CPU_DUPLICATE` | - | The processor is listed twice. |
| `E_CPU_NODE_UNKNOWN` | - | The processor is on a node that is not listed. |
| `E_MEMORY_NODE_UNKNOWN` | - | The memory is on a node that is not listed. |
| `E_TOPOLOGY_AMBIGUOUS` | - | Two processors describe the same core differently. |
| `E_EXTENT_INVALID` | - | An extent of the inventory is empty, reversed or not aligned. |
| `E_MEMORY_OVERLAP` | - | Two usable extents overlap. |
| `E_DEVICE_INVALID` | - | The device address or class is out of range. |
| `E_DEVICE_DUPLICATE` | - | The device is listed twice. |
| `E_BRIDGE_INVALID` | - | The bridge forwards buses that are not above its own. |
| `E_PARENT_CONTRADICTORY` | - | Bus numbers do not agree with the bridge that is said to be above this device. |
| `E_DOMAIN_RESOURCE_UNKNOWN` | - | A dependency domain names a resource that is not listed. |
| `E_DOMAIN_MISPLACED` | - | This kind of dependency does not apply to this kind of resource. |
| `E_DOMAIN_CONTRADICTORY` | - | Two sources put the resource in different domains. |
| `E_FEATURE_DUPLICATE` | - | A platform feature is listed twice. |
| `E_FACT_CONTRADICTORY` | - | A fact, setting or aspect is stated twice, differently; or a derived fact is contradicted by its rule; or a `uefi` environment names a kernel. |
| `E_FACT_UNQUALIFIABLE` | - | Physically qualified behavior needs an authenticated record of a trial, and no file can be one. |
| `E_FACT_MISMATCH` | - | The platform features are not exactly the facts that were observed or derived. |
| `E_OFFLINE_LISTED` | - | The processor is listed, and also said to be switched off. |
| `E_ENVIRONMENT_UNKNOWN` | - | The discovery environment is neither linux nor uefi. |
| `E_TOPOLOGY_NOT_CANONICAL` | - | Under construction 4 each core, die and socket is named by the smallest processor identifier in it, each processor is in exactly one die, a core in one die and a die in one socket. Also given if the core receives dies for an inventory of format 3. |
| `E_NUMBERING_CONTRADICTORY` | - | The discovery environment's own numbers do not group the processors as the topology does, or name two processors alike. |
| `E_OFFLINE_COMPLETE` | - | Some processors are switched off, so the list of processors cannot be complete. |
| `E_CORE_KINDS_MIXED` | - | Some cores are said to be of the only kind, and some of another. |
| `E_CACHE_INVALID` | - | A cache has no level or size, or is used by a core that is not listed. |
| `E_CACHE_CONTRADICTORY` | - | The caches do not form a hierarchy, or two rows describe one cache differently. |
| `E_VIRTUAL_CONTRADICTORY` | - | A virtual function needs a physical function on its segment that is listed, has virtual functions and is not virtual itself. |
| `E_VIRTUAL_COUNT` | - | The physical function does not have as many virtual functions as it says. |
| `E_PROCESSORS_INCOMPLETE` | InsufficientEvidence | The list of processors may be incomplete, so a hidden sibling of a claimed core cannot be ruled out. |
| `E_COVERAGE_INSUFFICIENT` | InsufficientEvidence | Part of the machine that placement depends on was not observed in full: derived, incomplete, declared or not observed. |

### Structure of a plan

| Code | Category | Meaning |
|---|---|---|
| `E_MONITOR_MISSING` | InvalidRequest | The plan has no claim for the monitor. |
| `E_PARTITION_MISSING` | InvalidRequest | The plan has no partition. |
| `E_HOLDER_DUPLICATE` | InvalidRequest | Two claims have the same holder. |
| `E_CORES_NOT_CLAIMED` | InvalidRequest | The holder needs at least one core. |
| `E_MEMORY_NOT_CLAIMED` | InvalidRequest | The holder needs memory. |
| `E_RESIDENT_MONITOR_CORES` | InvalidRequest | A resident monitor runs on partition cores and cannot claim its own. |
| `E_RESIDENT_MONITOR_LOCALITY` | InvalidRequest | A resident monitor runs wherever partitions run, so it cannot promise a node or a kind of core. |
| `E_SEPARATION_NOT_APPLICABLE` | InvalidRequest | Only partitions can ask for separate power or failure domains. |

### Cores and memory

| Code | Category | Meaning |
|---|---|---|
| `E_CLAIM_EXTENT_INVALID` | InvalidRequest | A claimed extent is empty, reversed or not aligned. |
| `E_CORE_UNKNOWN` | InvalidRequest | The claimed core does not exist. |
| `E_CORE_REPEATED` | InvalidRequest | The holder names the core twice. |
| `E_CORE_CONFLICT` | InvalidRequest | Two holders claim the same core. |
| `E_MEMORY_OUTSIDE` | InvalidRequest | Part of the claimed memory is not usable memory. |
| `E_MEMORY_RESERVED` | InvalidRequest | The claimed memory is reserved. |
| `E_MEMORY_REPEATED` | InvalidRequest | The holder names the memory twice. |
| `E_MEMORY_CONFLICT` | InvalidRequest | Two holders claim the same memory. |
| `E_LOCALITY_BROKEN` | UnsatisfiableConstraints | The claim is not on one node, or not on the wanted one. |
| `E_CORE_KIND_BROKEN` | InsufficientEvidence or UnsatisfiableConstraints | The core is not of the wanted kind. |

### Devices and domains

| Code | Category | Meaning |
|---|---|---|
| `E_DEVICE_LIST_UNKNOWN` | InsufficientEvidence | The list of devices may be incomplete, so a device that shares a dependency with a claimed one could be missing from it. |
| `E_DEVICE_UNKNOWN` | InvalidRequest | The claimed device does not exist in the inventory. |
| `E_DEVICE_REPEATED` | InvalidRequest | The holder names the device twice. |
| `E_DEVICE_CONFLICT` | InvalidRequest | Two holders claim the same device. |
| `E_DEVICE_NOT_ASSIGNABLE` | InvalidRequest | Bridges belong to the platform and cannot be claimed. |
| `E_VIRTUAL_SPLIT` | UnsatisfiableConstraints | A physical function controls its virtual functions and resets them with itself. So they need one owner. |
| `E_DEVICE_FIRMWARE_DMA` | UnsatisfiableConstraints | Firmware relies on memory traffic of this device, which isolation would break. |
| `E_DEVICE_FIRMWARE_DMA_UNKNOWN` | InsufficientEvidence | It is not known whether firmware relies on memory traffic of this device. |
| `E_DOMAIN_UNKNOWN` | InsufficientEvidence | It is not known what else shares this dependency, so separation cannot be shown. |
| `E_DOMAIN_UNISOLATED` | UnsatisfiableConstraints | This resource is known to have no boundary of this kind. |
| `E_DOMAIN_SPLIT` | UnsatisfiableConstraints | The two resources depend on each other but do not have the same owner. |

### Allocation

| Code | Category | Meaning |
|---|---|---|
| `E_SIZE_INVALID` | InvalidRequest | The requested size is zero or not a multiple of the granule. |
| `E_CORES_EXHAUSTED` | InsufficientResources | All requests together need more cores than this part of the machine has. |
| `E_MEMORY_EXHAUSTED` | InsufficientResources | All requests together need more memory than this part of the machine has. |
| `E_NO_NODE_LARGE_ENOUGH` | UnsatisfiableConstraints | No single node has what this holder needs, even if the other movable requests were absent. |
| `E_NO_NODE_FITS` | NoPlacementFound | The planner found no single node with enough left. Another placement may exist. Exact requests can state it. |
| `E_PLACEMENT_NOT_FOUND` | NoPlacementFound | The planner found too little left for this holder. Another placement may exist. Exact requests can state it. |
| `E_SEPARATION_NOT_FOUND` | NoPlacementFound | The planner does not search for separate domains, and the place that it picked is not separate. Another placement may exist. Exact requests can state it. |

### Admission

| Code | Category | Meaning |
|---|---|---|
| `E_SCOPE_MISMATCH` | InsufficientEvidence | The claims are about another runtime, revision, configuration or platform. |
| `E_ASSERTION_DUPLICATE` | InsufficientEvidence | The profile makes two statements about the same capability. |
| `E_SUBJECT_UNKNOWN` | InvalidRequest | The requirement is about something that is not a partition of the plan. |
| `E_CAPABILITY_UNSUPPORTED` | UnsupportedCapability | The runtime is known not to provide this. |
| `E_CAPABILITY_UNKNOWN` | InsufficientEvidence | It is not known whether the runtime provides this. Unknown counts as no. |
| `E_CONDITION_MISSING` | InsufficientEvidence | Support is conditional, but the profile does not name a condition. |
| `E_CONDITION_UNMET` | InsufficientEvidence | Support depends on a condition that is not known to hold. |
| `E_EVIDENCE_INSUFFICIENT` | InsufficientEvidence | No passing observation is of a kind that counts here. Documents, source review and successful builds never do. |
| `E_OBSERVED_FAILURE` | UnsupportedCapability | It was seen to fail. A pass elsewhere does not cancel that. |
| `E_BASIS_TOO_WEAK` | InsufficientEvidence | The device boundary is known, but not well enough for this stage. |
| `E_LIMIT_EXCEEDED` | UnsupportedCapability | The machine is larger than the runtime can handle. |
| `E_FEATURE_ABSENT` | UnsupportedCapability | The runtime needs a platform feature that is absent. |
| `E_FEATURE_UNKNOWN` | InsufficientEvidence | The runtime needs a platform feature, and it is not known whether it is present. |
| `E_DEVICES_UNLISTED` | InsufficientEvidence | The list of devices may be incomplete. A device that is missing from it could reach every partition. |
| `E_DEVICE_UNCONTAINED` | InsufficientEvidence or UnsupportedCapability | It is not known that the hardware can keep this device away from memory or processors of others. |
| `E_EVIDENCE_UNTRUSTED` | InsufficientEvidence | A record says that it was seen to work. The record cannot be relied on here, because of where it comes from, what protects it, where it was made or how old it is. |
| `E_INVENTORY_UNTRUSTED` | InsufficientEvidence | Nothing shows that the inventory describes this machine as it is now. |
| `E_FEATURE_OTHER_SYSTEM` | InsufficientEvidence | The profile needs a feature that the inventory has only observed in the running discovery environment. That shows how that system ran, not what the runtime of the plan provides. |
| `E_FEATURE_UNDERIVED` | InsufficientEvidence | The profile needs a feature that the inventory states as derived, but its rule does not reproduce it from the inventory's own observations, or it has no rule. |
