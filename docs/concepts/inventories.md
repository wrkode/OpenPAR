# Inventories

An inventory is a text description of one machine: what it has, and what depends on what. Everything that OpenPAR plans rests on one. The row formats are in the [resource model](../specifications/resource-model.md#file-formats).

An inventory is a statement and not a measurement of the live machine. It is a file, nothing authenticates it, and the machine may have changed since.

## Where an inventory comes from

| Path | Status |
|---|---|
| A Linux capture, made by `tools/discover.sh`, then `extract` and `import` | Implemented, see [capture format](../specifications/capture-format.md) |
| The UEFI probe, which writes facts directly, then `import` | Experimental, run under emulation only, see [firmware discovery](../specifications/firmware-discovery.md). Such an inventory can be assessed and compared, but nothing is placed on it |
| Written directly, not collected | The synthetic fixtures under `fixtures/` |

Discovery writes *facts* in a common format. Importing draws a few documented conclusions from them. Then the core normalizes the result: it sorts it, merges what belongs together, and refuses contradictions. Equivalent descriptions give equal inventories.

## Processor topology

A processor, in the sense of the inventory, is one hardware thread. Processors belong to cores, cores to dies and sockets, and each processor is on one NUMA node.

The core is the unit of ownership, so it matters most that siblings are known. Anything that could hide one stops placement: an unknown SMT state, a processor that is switched off, or a list that may be incomplete.

Environments number the same hardware differently. From format 4 on, a core, die or socket is named by the smallest hardware thread identifier in it. Two environments that report the same membership then use the same names, and each one's own numbers are kept beside them as provenance. See [Canonical topology](../specifications/resource-model.md#canonical-topology).

Cores can be of different kinds, performance or efficiency. A holder can ask for one kind.

## Memory placement

Usable memory is a list of extents, each on one node. Reservations are listed separately with a reason, may overlap usable memory, and are never handed out. On import, usable memory shrinks and reservations grow to whole granules, so rounding never gives away a reserved byte.

A holder can ask for no locality, for any single node, or for a given node. Locality covers its cores and its memory. The model does not describe how fast memory is, or how much bandwidth partitions share.

## Device dependencies

Two devices that look separate can still affect each other. OpenPAR records five kinds of dependency. Each is a set of domains, and resources in one domain depend on each other.

| Kind | Question | Example |
|---|---|---|
| DMA | Can the hardware tell the memory traffic of these devices apart? | Functions that Linux puts in one IOMMU group |
| Interrupt | Do they share interrupt delivery or the means to restrict it? | Two devices on one interrupt line |
| Reset | Does resetting one disturb the other? | Everything below a bridge whose bus has to be reset |
| Power | Do they lose power together? | Parts fed by one supply |
| Failure | Do they fail together? | Parts that share a component |

**No kind follows from another.** Devices in separate DMA groups may still be reset together. Discovery never concludes power and failure domains. They have to be stated.

DMA, interrupt and reset boundaries are needed for every device that a partition owns. Power and failure domains matter only when a partition asks for separation.

Three answers are possible for a boundary, and they are not the same: a known domain, *no boundary* (`unisolated`), and *unknown*. Unknown is never read as "no dependency". Each known answer also states its basis: `inferred` from something else, `reported` by firmware or the operating system, or `observed` in a trial. That a device advertises a reset of its own is only `inferred`: it says what software may try, not what else is disturbed.

Two further facts can prevent a device from being assigned: firmware may rely on its DMA, and its interrupt messages may not pass hardware that can filter them.

`assess` summarizes what stands in the way:

```sh
cargo run -q --locked -p openparctl -- assess fixtures/diff/base.inv
```

## Completeness

An absent row proves something only if the list is complete. An inventory says so for the device list, for the processor list, and from format 3 on for eleven aspects one by one, such as core topology or memory. One aspect being complete says nothing about another. "Complete" is always relative to what the discovery environment can enumerate, not a claim about everything that is physically present. The [evidence](evidence.md#completeness) page has more.

## Identities

An inventory of format 3 or 4 has four component identities, `topology`, `firmware`, `operational` and `discovery`, and a combined one over the four and the platform label. Each is a digest of canonical text. Order, comments and arbitrary group numbers do not count. [Evidence](evidence.md#the-four-components-of-an-inventory-identity) explains why the inventory is cut this way.

An identity names a description. Two machines of the same shape with the same label have the same one. Nothing in OpenPAR can tell two physical machines apart, and an inventory does not say in which boot it was made.

## Drift

A machine changes: a card is moved, firmware is updated, a kernel sees more than its predecessor. A plan was checked against one inventory and fits only that one. If the combined identity differs, `verify` and `revalidate` refuse, even if the change looks harmless. Resolving the intent again may well give the same placement, but it is then a new plan and a new decision.

To see what changed, compare two inventories:

```sh
cargo run -q --locked -p openparctl -- diff fixtures/diff/base.inv fixtures/diff/device-removed.inv
```

`diff` lists differences by component and never says what caused them. When one side could not have seen an item, it calls the item incomparable, not removed.

Drift is found only between files. OpenPAR does not check a stored inventory against the live machine.
