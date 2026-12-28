# Unsafe code policy

This policy says where `unsafe` Rust and assembly may be, how much there is, and how each site's argument is kept. It also says what the tools behind it cannot establish.

**No independent human review of any unsafe site has taken place.** The records described below come from inspection of the source by the project itself.

## 1. Rules

1. `unsafe` code may appear only in the three files that [privileged boundaries](../architecture/privileged-boundaries.md) names. Assembly may appear only in those of the boot stage and the monitor.
2. Every `unsafe` block, `unsafe` item and `global_asm!` has a `SAFETY` comment of its own that says why it is sound, not what it does.
3. No new `unsafe` outside a declared component. A new component needs its files and boundary declared, here and in the tools, in the change that introduces it.
4. Decisions belong in safe code. Before adding an `unsafe` block, look for a way to keep it to the one operation that needs it.
5. No code is moved, merged or reformatted to make a figure smaller.

`tools/check.sh` enforces the first rule by searching the sources, and the presence of the comments with `python3 -I tools/unsafe-metrics.py --explained`. The other rules rest on review.

## 2. Components and how they are measured

A component is the set of files that run with one privilege. Its own files are the denominator of its share, and nothing else is: not the workspace, not tests, not the safe crates it links. Adding unprivileged code elsewhere therefore cannot improve a figure.

| Component | Files |
|---|---|
| `probe-firmware-interface` | `crates/probe/src/firmware.rs` |
| `probe-all` | `crates/probe/src` |
| `native-model` | `crates/native-model/src` |
| `boot-stage-safe-logic` | `crates/boot-stage/src/lib.rs` |
| `boot-stage-firmware-interface` | `crates/boot-stage/src/firmware.rs` |
| `boot-stage-complete` | `lib.rs`, `firmware.rs` and `main.rs` of the boot stage |
| `monitor-safe-logic` | `crates/monitor/src/lib.rs` |
| `monitor-privileged-interface` | `crates/monitor/src/arch`, `crates/monitor/src/main.rs` |
| `monitor-complete` | `crates/monitor/src` |

`python3 -I tools/unsafe-metrics.py` prints for each:

| Measure | Definition |
|---|---|
| `lines` | lines that are neither blank nor only a comment |
| `unsafe-lines` | such lines inside `unsafe` blocks, `unsafe` functions and implementations, and `global_asm!` |
| `share` | `unsafe-lines` divided by `lines` |
| `blocks` | `unsafe { ... }` |
| `items` | named `unsafe fn`, `unsafe impl`, `unsafe trait`, `unsafe extern` blocks, and `global_asm!` |
| `safety` | `SAFETY` comments |

Further views:

| Option | Shows |
|---|---|
| `--builds` | what is in both builds, and what only in the experimental one |
| `--classes` | sites by what they do |
| `--surface` | privileged surface that the counts leave out |
| `--self-test` | the tool on synthetic sources |

`python3 -I tools/unsafe-delta.py BASE` compares the working copy with a revision and lists every site that was added, removed or changed.

## 3. The objective

The objective is that at most 2 percent of a component's lines are `unsafe`.

The privileged interfaces exceed it by their nature. They are thin files whose purpose is to hold these operations, and some of the work, such as starting a processor, is assembly. At present about 5 percent of the probe's interface, 14 percent of the boot stage's and 34 percent of the monitor's lines are `unsafe`. The complete boot stage is at about 5 percent and the complete monitor at about 20 percent, so they exceed it too. Run the tool for exact figures.

The objective is kept because it asks the right question of every change. It is not a measure of safety. The absolute number of sites matters more than the share, and one wrong site is enough.

## 4. Ceilings

`tools/unsafe-ceilings.txt` holds an upper limit for each component: `unsafe` lines, blocks and items. `python3 -I tools/unsafe-metrics.py --check tools/unsafe-ceilings.txt`, run by `tools/check.sh`, fails if a component exceeds any of them, or is not listed.

To raise a ceiling, change the file in the same pull request as the code. Explain why the code cannot be safe and why the operation is needed. A maintainer has to approve it before it is merged. If a change removes `unsafe` code, lower the ceiling with it.

A ceiling bounds the amount. It says nothing about whether the code is right.

## 5. Assumption records

A safety argument has premises: who calls the function, what was initialized before, which other processor may run, what firmware guarantees. A change far away can break a premise and leave the site and its comment untouched. So:

**When a premise changes, reassess the argument, even if its own text did not change.**

`tools/unsafe-sites.txt` has one record for each site in the three privileged files. A record holds:

- the site: file, function and ordinal;
- `depends`: the files and functions whose change could break the argument;
- the argument, field by field: preconditions, ownership, lifetime, concurrency, initialization, context, interruptibility, callers, environment, failure and evidence;
- `reviewed`: how it was last assessed;
- `status`: `recorded`, `accepted` or `suspended`;
- two hashes: one of the site's text, one of everything it depends on.

`python3 -I tools/unsafe-delta.py --assumptions tools/unsafe-sites.txt`, run by `tools/check.sh`, fails if a site has no record, a record has no site, a field is empty, or a hash no longer matches.

When it reports a site:

1. Read the change against every field of the record, not only the site.
2. If the argument still holds, update the fields that changed and the `reviewed` line. If it does not hold, it is a defect: fix the code, or set the status to `suspended` and open an issue.
3. Ask what else could reach this site now, and add missing `depends` entries.
4. Only then run the same command with `--update`, which rewrites the hashes.

Every record has the status `recorded` at present. None is `accepted`.

## 6. What automation cannot establish

- **Whether an argument is true.** A wrong or stale explanation passes every check here.
- **Whether a reassessment took place.** `--update` refreshes the hashes of every record at once, not only of the site you looked at, and nothing ties it to an actual reassessment. Reviewers should ask for the reasoning whenever hashes change.
- **Whether the dependencies are complete.** A premise that nobody recorded is not watched. A `depends` entry can name a file or a function only. It cannot name a static, a constant, a type's layout or a build flag, except by naming the whole file that contains it.
- **What macros expand to.** The tools read text. A macro that expands to `unsafe` would count once, wherever it is defined. No privileged file defines one at present.
- **Safe wrappers.** A safe function that passes a port, a register or an address to one privileged instruction makes each of its callers privileged in effect. The monitor has several (`out`, `inp`, `rdmsr`, `send_ipi`). Their callers are not counted.
- **Foreign interfaces.** Foreign blocks, functions called from assembly, runtime hooks and firmware function pointer types are listed by `--surface`, but have no count, ceiling or record.
- **The compiler, the standard library and the emulator.** Their own unsafe code is not measured.

The checks make somebody look at the right place. The looking is still to be done, and an independent review by a person with firmware and processor experience is the most useful contribution to this part of the project.
