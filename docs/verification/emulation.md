# Emulation

Privileged code cannot be tested on the host, so it is run in an emulator and observed from outside. This document describes the runs, the tools that make and judge them, and what they cannot show.

## 1. Setting

Everything runs in QEMU with its software emulator, TCG, on a `q35` machine with OVMF firmware. No hardware virtualization is used. Every run gets a fresh copy of the firmware's variable store, a read-only virtual boot volume, no network and no host disk, and it ends after a time limit. The time limits can be changed through environment variables that the scripts read.

You need `qemu-system-x86_64`, Python 3 and the Rust targets described in [building](../development/building.md). The scripts look for OVMF beside QEMU's other data. Set `OVMF_CODE` and `OVMF_VARS` if it is elsewhere. The firmware and QEMU versions and digests are recorded in every run, because results hold only for them.

| Tool | Purpose |
|---|---|
| `tools/uefi/run.py` | boots the discovery probe on one of several machines |
| `tools/uefi/linux.py`, `tools/uefi/reconcile.py` | discovers the same machine under Linux, and classifies the differences |
| `tools/uefi/boot.py` | runs and judges the boot stage and monitor experiments |
| `tools/uefi/manifest.py` | summarizes a set of runs and their repeatability |
| `tools/uefi/campaign.py` | repeats experiments against a frozen baseline |

Continuous integration boots only the probe, on its smallest machine. The boot stage and the monitor are built there, but their experiments are run by hand.

## 2. Discovery

```sh
cargo build --locked --release -p openpar-probe --target x86_64-unknown-uefi
python3 -I tools/uefi/run.py --list
python3 -I tools/uefi/run.py target/x86_64-unknown-uefi/release/openpar-probe.efi OUTDIR smt --repeat 2
```

| Configuration | Machine |
|---|---|
| `minimal` | one processor, 256 MiB |
| `two-cores` | two cores, 2 GiB |
| `smt` | two cores with two threads each, 4 GiB |
| `eight-cores` | eight cores, 8 GiB, memory above 4 GiB |
| `numa` | two sockets, two NUMA nodes, 8 GiB |
| `iommu`, `no-iommu` | four cores, with and without an emulated Intel IOMMU |
| `pcie` | PCIe root ports, a PCIe-to-PCI bridge, devices below them |
| `dies` | two sockets of two dies, CPUID leaf `0x1f` |
| `sparse` | two sockets of three cores, so that APIC IDs have gaps |
| `reference`, `reference-dies` | the machines for the comparison with Linux |

A run is **VALID** only if the probe printed its result line, the emulator did not end or reset early, the evidence volume holds exactly the marker and `FACTS.TXT`, the marker is unchanged, and the facts are not cut and are as long as they say. VALID means that the run can be used. The probe's own verdict and problems are in the log and the facts.

The output directory holds the serial log, the facts, `artifact.facts` (the facts with the digest of the booted binary added) and `run.txt`. A run replaces an earlier directory of the same name, so choose a new one to keep results.

`tools/boot-probe.sh PROBE.efi LOG` runs `minimal` and also requires the probe's `PASS`.

## 3. The same machine under Linux

Two environments that describe one virtual machine show where a discovery path is wrong or blind. `linux.py` boots a Linux kernel on the machine of a configuration, runs `tools/discover.sh` there, and brings the capture out over the serial port. You provide the kernel and the initial RAM disk of a distribution's installation image. The tool downloads nothing. It also needs `zstd`, `cpio` and the Rust target `x86_64-unknown-linux-musl`.

```sh
python3 -I tools/uefi/linux.py KERNEL INITRD OUTDIR reference
openparctl extract OUTDIR/reference-linux/capture > linux.facts
openparctl import linux.facts reference > linux.inv
openparctl import OUTDIR/reference/FACTS.TXT reference > uefi.inv
python3 -I tools/uefi/reconcile.py target/debug/openparctl linux.inv uefi.inv
```

`reconcile.py` puts every item of `openparctl diff` into one class by fixed rules:

| Class | Meaning |
|---|---|
| `expected-observation` | one environment sees something the other cannot, or describes it differently |
| `expected-operational` | state that the running environment made itself, such as memory it reserved |
| `conflicting` | both state a property and differ |
| `incomparable` | unknown or not observable on one side |
| `unexplained` | no rule applies |
| `suspected-defect` | a rule names a likely defect of these tools. No rule does at present |

Neither side is preferred, and a class is not a judgement about which side is right. The two inventories always have different identities.

## 4. Boot stage and monitor experiments

An experiment is a directory with the input files, `EXPECTED.TXT` (the outcome and the machine) and, for the monitor, `BUILDS.TXT` (which builds it is defined for). Three host programs write them:

```sh
cargo run -p openpar-boot-stage --example boot-inputs -- INPUTS/boot
cargo run -p openpar-boot-stage --example entry-inputs -- INPUTS/entry MONITOR MONITOR_EXPERIMENTS
cargo run -p openpar-boot-stage --example processor-inputs -- INPUTS/processors MONITOR MONITOR_EXPERIMENTS
```

There are two builds of each program: the default one, and one with the feature `emulation-experiments`. Both land in the same place, so copy each before you build the next:

```sh
tools/monitor-build.sh 1.85.0
cp target/reproducible/x86_64-unknown-none/release/openpar-monitor monitor-default
tools/monitor-build.sh 1.85.0 emulation-experiments
cp target/reproducible/x86_64-unknown-none/release/openpar-monitor monitor-experiments
tools/boot-stage-build.sh 1.85.0
cp target/reproducible/x86_64-unknown-uefi/release/openpar-boot-stage.efi stage-default.efi
tools/boot-stage-build.sh 1.85.0 emulation-experiments
cp target/reproducible/x86_64-unknown-uefi/release/openpar-boot-stage.efi stage-experiments.efi
```

Then run the experiments of one boot-stage build at a time, by name:

```sh
python3 -I tools/uefi/boot.py stage-default.efi INPUTS/processors OUTDIR t4-four-processors --repeat 3
python3 -I tools/uefi/boot.py stage-experiments.efi INPUTS/processors OUTDIR f1-missing f4-duplicate
```

Without names the tool runs every directory of `INPUTS`. It does not read `BUILDS.TXT`, so experiments meant for the other build then end otherwise than expected. It refuses to write into an existing run directory.

Every run ends in one class: SUCCESS, REFUSED, EXPECTED-FAILURE, FAILED or INCONCLUSIVE. [Processor initialization, section 5](../specifications/processor-initialization.md#5-experiments-and-the-evidence-each-outcome-needs) states the evidence for each. A run is correct when its class is the expected one. The names below are identifiers and carry no other meaning.

Comments in the code and the safety records refer to an experiment by the start of its name: "experiment 7" is `07-stale-map-once`, and "C1" stands for the experiments whose names begin with `c1`.

### Boot stage

In these the monitor is the inert placeholder. All use the default build except where stated.

| Experiment | What is changed | Expected |
|---|---|---|
| `01a-no-manifest` to `01f-executable-monitor` | the manifest is missing, is an admission record, or has another purpose, admission, environment or monitor kind | REFUSED |
| `02-no-hypervisor` | the emulator hides the hypervisor bit | REFUSED |
| `03a-plan-digest`, `03b-inventory-digest`, `03c-monitor-digest` | a file does not match its digest | REFUSED |
| `04-ownership` | two partitions claim the same memory | REFUSED |
| `05a-processors`, `05b-memory` | the machine has another number of processors, or less memory, than the inventory says | REFUSED |
| `06-inert-exit` | nothing | SUCCESS: one exit attempt, then the halt. The printed block equals the one the host prepared |
| `07-stale-map-once` (experimental build) | the memory map changes before the first attempt | SUCCESS: the first attempt fails, the second succeeds |
| `08-stale-map-twice` (experimental build) | the memory map changes before both attempts | SUCCESS: both attempts fail and the boot stage halts with `exit-failed` |
| `08c-default-ignores-injection` | the injection file of the previous case, default build | SUCCESS: one attempt |

Overlapping entries in a firmware memory map are tested only on the host, because OVMF does not produce them.

### Monitor entry

| Experiment | Boot stage, monitor | What is changed | Expected |
|---|---|---|---|
| `c1-verified` | default, default | nothing | SUCCESS |
| `c1b-n1c-inert` | default, inert | a version 2 manifest names the placeholder | REFUSED by the boot stage |
| `c2a-block-corrupt`, `c2b-block-truncate` | experimental, default | one byte of the block altered, or one byte fewer handed over | REFUSED, `0x105` |
| `c2c-block-version-1` | experimental, default | a version 1 block | REFUSED, `0x102` |
| `c2d-boot-mismatch` | experimental, default | another boot instance in the register | REFUSED, `0x108` |
| `c2e-block-elsewhere` | experimental, default | the block's address moved by one page | REFUSED, `0x3` |
| `c2c-control-default` | default, default | an injection file is present | SUCCESS: ignored |
| `c3a-monitor-memory`, `c3b-startup-page` | experimental, default | the memory for the transfer is taken | REFUSED by the boot stage |
| `c3c-no-rdseed` | default, default | the processor has no `RDSEED` | REFUSED by the boot stage |
| `c4-heap-scrubbed` | experimental, default | the boot stage's heap is overwritten before the jump | SUCCESS |
| `c4-control`, `c4-control-default` | experimental or default, default | no overwriting | SUCCESS |
| `c5-exception` | experimental, experimental | an invalid opcode in the monitor | EXPECTED-FAILURE, vector 6 |

### Processors

Boot stage and monitor are of the same build here. The `t` and `o` cases use the default build.

| Experiment | What it covers | Expected |
|---|---|---|
| `t1-one-processor` | a plan needs a core for a partition | REFUSED by the boot stage |
| `t2-two-processors`, `t4-four-processors`, `t8-eight-processors` | ordinary machines | SUCCESS |
| `ts-sparse-identifiers`, `tt-smt`, `tm-two-sockets` | APIC IDs with gaps, threads, sockets | SUCCESS |
| `tp-partial-and-unavailable` | two unassigned processors, held, and two that are not enabled | SUCCESS |
| `f1-missing` | the last processor is never signalled | EXPECTED-FAILURE, missing |
| `f2-delayed` | it confirms after the prompt limit | SUCCESS, counted delayed |
| `f3-late` | it confirms after the deadline | EXPECTED-FAILURE, missing |
| `f4-duplicate` | it confirms twice | EXPECTED-FAILURE, duplicate |
| `f5-identity` | it reports another identity | EXPECTED-FAILURE, contradictory |
| `f6-contradictory-ownership` | one processor listed twice | REFUSED by the monitor, `0x112` |
| `f7-late-initialization` | all processors signalled back to back | SUCCESS |
| `f7-control`, `f7-control-default`, `fc-control-default` | no injection, or an injection file that the default build ignores | SUCCESS |
| `r1-interrupted-initialization` | an exception on a processor before it confirms | EXPECTED-FAILURE, missing |
| `r2-resource-exhaustion` | the heap is used up before the stacks | REFUSED by the monitor, `0x7` |
| `r3-log-overflow` | the last processor writes 71 records | EXPECTED-FAILURE, duplicate, with nine records lost |
| `o1` to `o6` | [observer faults](../specifications/processor-initialization.md#6-observer-faults) | SUCCESS for `o1`, INCONCLUSIVE for the others |

### Did the injection happen?

An experiment whose expected outcome equals its control's shows nothing unless the injection leaves a sign of its own. `EXPECTED.TXT` can therefore ask for one:

| Line | Sign |
|---|---|
| `injection concurrent`, `injection sequential` | confirmations arrived out of the order of the signals, or in it |
| `injection heap-scrubbed`, `injection heap-intact` | guest memory, read from outside after the halt, holds an 8 MiB run of the overwriting pattern, or none |

If the sign is not there, or appears in a control, the run is INCONCLUSIVE. A run of `f7-late-initialization` in which the processors happen to confirm in order therefore proves nothing and says so. The other experiments rely on their distinct outcomes.

Two gaps make this check accept too much. A word after `injection` that the harness does not know is treated like `heap-intact`. And a memory dump that is still incomplete after a minute is examined as it is, so `heap-intact` can be reported although part of memory was never read. Both affect `tools/uefi/boot.py` only, not the programs under test.

### Records

Each run directory holds `serial.log` and `run.txt`, which contains the expected and the actual class, what was observed at the halt, digests of the artifact and inputs, versions, and the emulator's command line. `python3 -I tools/uefi/manifest.py REVISION INPUTS OUTDIR` gathers them into `MANIFEST.json`. For each repeated experiment it checks for one artifact, one plan identity, one normalized accounting and a new boot instance every time.

## 5. Campaigns

`campaign.py` answers whether many runs of one frozen state behave alike. It works in three steps:

```sh
python3 -I tools/uefi/campaign.py freeze PLAN.json BASELINE.json
python3 -I tools/uefi/campaign.py run BASELINE.json OUTDIR success
python3 -I tools/uefi/campaign.py evaluate BASELINE.json OUTDIR success REPORT
```

A plan names a revision, the four artifacts, the input directories and the campaigns:

```json
{
  "revision": "HEAD",
  "toolchain": "1.85.0",
  "artifacts": {
    "boot-stage-default": "/tmp/campaign/stage-default.efi",
    "boot-stage-experiments": "/tmp/campaign/stage-experiments.efi",
    "monitor-default": "/tmp/campaign/monitor-default",
    "monitor-experiments": "/tmp/campaign/monitor-experiments"
  },
  "inputs": { "processors": "/tmp/campaign/inputs/processors" },
  "campaigns": {
    "success": [
      { "experiment": "t4-four-processors", "inputs": "processors", "count": 5, "build": "default" },
      { "experiment": "tt-smt", "inputs": "processors", "count": 5, "build": "default" }
    ],
    "failure": [
      { "experiment": "f1-missing", "inputs": "processors", "count": 2, "build": "experiments" }
    ]
  }
}
```

- `inputs` maps a name to a directory of experiments, and each entry of a campaign refers to that name. `build` selects the boot stage: `default` or `experiments`.
- Environment variables in the plan are expanded. `toolchain` is optional and only recorded.
- A campaign whose name starts with `success` is judged by the stricter criteria for successes. Any other is judged by whether each attempt ended in its expected class.

`freeze` needs a Git checkout with a clean working tree, so keep the plan, the baseline and the outputs outside it. It records the digests of all artifacts and inputs, the versions of the compiler, QEMU and OVMF, and the criteria. It refuses a plan whose sources differ between the named revision and the checkout, or that uses an experiment with the wrong boot-stage build. It does not rebuild the artifacts, so that they come from the named revision is the word of whoever wrote the plan.

`run` checks the digests before every attempt and leaves a record for each, whatever happens. It never repeats or replaces an attempt. One that was interrupted is recorded as interrupted.

`evaluate` writes a JSON and a Markdown report and exits with 0 only if every criterion holds. The criteria include complete records, unchanged artifacts, no harness failure, only expected classes, and consistent accounting. A success campaign also needs distinct boot instances and one normalized accounting per experiment. It is therefore only for experiments that end in a bring-up. The accounting check also requires that there are no more unavailable processors than unassigned ones. The monitor counts the two independently, so on a configuration with more unavailable processors the check would fail a correct run.

Repetition shows that a result is repeatable in this emulator. It is not a measure of reliability.

## 6. Tests without an emulator

`python3 -I tools/uefi/test_boot.py` and `python3 -I tools/uefi/test_campaign.py` feed the judging code with synthetic observations and records. They check that missing, contradictory or altered evidence is never called a success. `tools/check.sh` runs both.

## 7. What emulation cannot show

- **Hardware behavior.** Start-up timing, caches, memory ordering between processors, non-maskable and system management interrupts, and the real effect of INIT.
- **Firmware variety.** One firmware family has been used. How another one behaves after a failed exit, what it leaves processors doing, or what it reports wrongly is unknown.
- **Isolation.** No guest runs, and no virtualization or remapping hardware is programmed. The emulated IOMMU only provides a table for the probe to read.
- **Paths that never ran.** The x2APIC signalling path, the CPUID leaf 1 fallback, the halt for an unknown identity, exceptions other than vector 6, and the probe's export refusals.
- **Correctness.** A run that ends as expected shows that this input led to this observation once.
