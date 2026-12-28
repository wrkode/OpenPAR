# Roadmap

This page describes stages of capability, not dates. Nothing here is a commitment. Later stages depend on what the earlier ones show, and any of them can turn out to be the wrong idea.

Four words are used throughout:

- **Implemented**: exists, is tested on ordinary hosts, and is meant to be used as documented.
- **Experimental**: exists and runs, under software emulation only, with known gaps.
- **Planned**: intended, not implemented.
- **Exploratory**: an open question.

## 1. Resource modeling and validation

| Capability | State |
|---|---|
| Inventories, intents, plans, identities, bounded validation | Implemented |
| Device dependency domains (DMA, interrupt, reset, power, failure) | Implemented |
| Capability profiles and admission for simulation | Implemented |
| Collection of a description from Linux | Implemented |
| Comparison of descriptions and detection of drift | Implemented |
| Bounds on the cost of every command, not only of the deciding checks | Planned |
| An explicit "unknown" for completeness that every format keeps | Planned |

## 2. Experimental firmware handover

| Capability | State |
|---|---|
| UEFI discovery probe | Experimental |
| UEFI boot stage that validates a plan and leaves boot services | Experimental |
| Versioned handover contract between boot stage and monitor | Experimental |
| Behavior on firmware other than OVMF | Exploratory |

## 3. Processor initialization

| Capability | State |
|---|---|
| Starting, accounting for and parking the other processors | Experimental |
| x2APIC operation, more processors than the confirmation log holds | Planned |
| Taking a parked processor back into use | Exploratory. The conditions are written down, none is met |

## 4. Native partition execution

| Capability | State |
|---|---|
| Contracts for a partition record, memory layout, images and failure classes | Models only |
| Entering a guest with hardware virtualization | Planned |
| Handling every exit, with a defined outcome for each reason | Planned |
| A minimal set of virtual platform services for a Linux guest | Exploratory |

## 5. Independent guest lifecycle

| Capability | State |
|---|---|
| Lifecycle, containment, authority and recovery rules | Models only |
| Restarting one partition while another keeps running | Planned |
| Recovery after a failure whose extent is unknown | Exploratory |

## 6. Device isolation

| Capability | State |
|---|---|
| Refusing plans whose devices depend on each other | Implemented |
| Programming DMA and interrupt remapping | Planned |
| Assigning a physical device to a partition | Planned |

## 7. Hardware validation

| Capability | State |
|---|---|
| Independent human review of the privileged code | Planned, and required before it runs on any physical machine |
| Running the probe, then the boot stage and monitor, on a physical machine | Planned |
| Authenticated records of physical experiments | Exploratory |
| Hardware admission | Planned. Impossible today by construction |

## 8. Operational tooling

| Capability | State |
|---|---|
| `openparctl` for descriptions, plans and decisions | Implemented |
| A management channel to a running monitor | Exploratory |
| Packaging and releases | Planned, once there is something worth releasing |

## 9. Longer-term qualification

Whether OpenPAR can ever support a claim about isolation on particular hardware is open. It would need independent review, repeated physical experiments, authenticated evidence and people to maintain it. No such claim is made now.
