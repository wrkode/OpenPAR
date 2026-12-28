# Verification

OpenPAR uses several kinds of checks, because each of them shows something different. This page says what they are, how to run them, and what they do not show.

## What each check shows

| Check | Shows | Does not show |
|---|---|---|
| Host tests | The safe logic behaves as the tests expect on the inputs they try | That the expectations are right; anything about privileged files |
| Golden files and replay | Output is the same on every host, compiler and optimization level, and changes are noticed | That the output is right |
| Deliberate faults | The tests notice each of a fixed list of wrong changes | That the tests would notice other defects. The list is maintained so that every fault is caught, so a full score is not a measure of quality |
| Bounded proofs (Kani) | A property holds for every input within the harness's bounds and assumptions | Anything beyond the bounds. Not every rule has a proof |
| Decision traceability | Every refusal outcome of the handover and bring-up logic is asserted by some test | Line, branch or path coverage. No structural coverage is measured |
| Inventory of `unsafe` code | The amount is within recorded ceilings, and every site has an explanation and a record of its premises | That any explanation is true |
| Emulated runs | The programs behaved as expected under QEMU's software emulation with one firmware | Anything about physical machines, hardware virtualization or real parallelism |
| Reproducible builds | Two builds from the same sources and compiler are the same bytes | That the compiler or the program is right |

Three things follow:

- The privileged files, which hold all `unsafe` code and assembly, are built only for bare-metal targets. **No host test, deliberate fault or proof touches them.** They rest on inspection and emulated runs.
- Tests, models and reference models come from the same reading of the requirements. A shared misreading would pass all of them.
- No independent human review has taken place.

## Tiers

```sh
tools/verify.sh fast         # while working
tools/verify.sh standard     # before opening a pull request
tools/verify.sh extended     # when a larger change is done
tools/verify.sh full         # everything that can be run on one machine
tools/verify.sh workstation  # the proofs that do not fit a hosted runner
```

| Tier | Contents |
|---|---|
| fast | Formatting, static checks, Clippy, and the tests of the packages a change touches, with their dependents |
| standard | `tools/check.sh` with current stable and with Rust 1.85, and an optimized replay. Needs a clean working copy |
| extended | standard, then the deliberate faults that the change can affect, and Kani when a proved crate changed |
| full | standard, all faults, all proofs, the probe built twice, and the benchmarks. This takes hours |
| workstation | The Kani harnesses marked `(workstation)` in `crates/*/verify/parts.txt`. Needs about 17 GB of memory |

`tools/ci/affected.py` decides what a change affects, by fixed rules. A file it does not know selects everything.

None of these tiers starts an emulator. Emulated experiments are separate; see [emulation](emulation.md).

## Continuous integration

- **`check.yml`** runs for every push and pull request: the ordinary checks with both compilers on Linux x86-64, and three emulated boots of the UEFI probe. A push that changes documentation only runs the checks of links and of repository hygiene. It needs no secrets and only read access to the repository, so it works for pull requests from forks.
- **`full.yml`** is started by hand: all faults in parts, the hosted Kani harnesses, timings, and a comparison of the UEFI programs and the monitor built on Linux and on macOS. Its results are in the logs; nothing is uploaded.
- **`kani-resources.yml`** is started by hand and measures the memory one proof needs.

A green ordinary run does not mean that the faults or proofs were run.

## Replay

`tools/replay.sh OPENPARCTL` runs the commands over the synthetic captures and compares a digest of each output with `fixtures/golden/replay.txt`. Many of these captures state no completeness, because the format did not have it when they were written. Placement on them is therefore requested with `--legacy-completeness`; the entries named `strict/` record that it is refused otherwise.

## Deliberate faults

`tools/faults/faults.py` lists changes that are wrong: a file, a text that occurs there exactly once, and its replacement. `tools/faults/run.py` puts each into a fresh copy of the sources and checks that a test fails.

```sh
python3 tools/faults/run.py --anchors                       # every fault still applies, in a second
python3 tools/faults/run.py /tmp/faults crates/core/src/plan.rs   # the faults of one file
```

A change that breaks an anchor has to update the fault, not delete it. A fault that no test notices means that a test is missing, or that the fault changes nothing observable.

## Fault times

`tools/faults/times.txt` holds the seconds each fault took in an earlier full run, and `tools/faults/caught.txt` the tests that noticed it. They only balance the parts of a run and decide which test is tried first; they are not results. `tools/ci/fault-times.py` rewrites the times from a run of `full.yml`.

## Kani: bounded proofs

[Kani](https://github.com/model-checking/kani) 0.68.0 checks harnesses in `crates/core/verify`, `crates/native-model/verify` and `crates/execution-model/verify`. They are compiled only under `cfg(kani)`. The bounds are small on purpose: for example, the ownership proofs use two partitions, one extent for each claim and no devices.

```sh
cd crates/core
cargo kani --exact --harness verify_extent::disjoint_is_the_definition
```

Each harness is named exactly once in a `parts.txt` file, which assigns it to a CI job; `tools/ci/kani-parts.py --check` enforces that. `tools/ci/kani-covers.py` fails a run in which a `kani::cover!` was not satisfied. Only some harnesses contain such a cover, so an assumption that makes a proof empty can still go unnoticed in the others.

### Kani: the ownership proof in two halves

`ownership_is_preserved` proves in one harness that a plan accepted by the validator gives each core and each byte to at most one holder. It needs more memory than a hosted runner has. The same statement is therefore also proved in two halves, `ownership_cores_are_exclusive` and `ownership_bytes_are_exclusive`. Together they claim the same as the whole for the same bounds, because the property is a conjunction and both halves use the same assumptions. The whole harness is kept.

### Kani resources

A hosted runner has a little less than 8 GB of usable memory. Harnesses that come close to that are marked `(workstation)`: an earlier run on a runner was ended from outside without any message from Kani. `tools/verify.sh workstation` runs them one at a time and writes a record for each with the commit, tool versions, time and peak memory. A full run on GitHub alone is therefore not complete: the workstation harnesses are still owed.

## Performance checks

`cargo run --release --locked -p openpar-plan --example bench` times normalization, planning and validation, and `tools/bench/frontend.py` times the commands on large synthetic inputs. They are for comparison between revisions. No timing is guaranteed.

## Recording a result

Say which revision was checked, with which command and compiler, on what kind of host, and what was not run. "All checks passed" without that is not a result.
