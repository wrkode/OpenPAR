# Development workflow

## The usual loop

```sh
git switch -c my-change
# edit
tools/verify.sh fast
git commit -s
tools/check.sh
```

`tools/verify.sh fast` compares with the merge base of `origin/main` and tests only what the change can affect. `tools/verify.sh standard` needs a clean working copy and runs what CI runs with both compilers, except the emulated probe boots and the sign-off check. `tools/pre-push.sh` can be installed as a Git hook.

## What a change needs

| Change | Also needed |
|---|---|
| Any behavior | A test that fails without the change, and the specification updated |
| A rule in `openpar-core` or `openpar-plan` | A deliberate fault for the new rule, the policy golden re-recorded, and the resource model updated |
| A new error code | An entry in the [resource model](../specifications/resource-model.md); a test checks that every code is there. Codes are never reused |
| A file format | A new version. Older versions keep their meaning or are refused; they are never read as something else |
| A model or its invariants | The proofs of that crate, run locally if they are marked `(workstation)` |
| Handover or bring-up decisions | A row in [traceability](../verification/traceability.md), and an assertion for every new outcome |
| Privileged code, or anything its safety arguments depend on | The [unsafe code policy](unsafe-policy.md), and emulated runs of the cases it affects |
| A new dependency | A design decision first. `tools/check.sh` fails when a package appears |

## Golden files

Expected outputs are in `fixtures/golden`, `crates/*/tests/scenarios` and `crates/native-model/tests/progress-scenarios`. To rewrite them after an intended change:

```sh
OPENPAR_BLESS=1 cargo test --workspace --locked
git diff fixtures crates
```

Read the difference before you commit it. A golden file that changes without a reason you can name is a finding.

`fixtures/golden/policy.txt` contains a digest of the sources that hold the rules of admission. It changes with every edit of those files, comments included. That is intended: a decision names the rules it was made under. `tools/replay.sh target/debug/openparctl --write` prints a new list for `fixtures/golden/replay.txt`; review it, then replace the file.

## Fixtures

Every fixture is synthetic and says so in its first lines. If a real machine shows a problem, build the smallest made-up input that has the same problem. Never cut one from a capture.

## Deliberate faults

When you add a rule, add a fault that breaks it to `tools/faults/faults.py` and run it:

```sh
python3 tools/faults/run.py /tmp/faults --working-copy path/to/file.rs
```

When code moves, move its faults with it.

## Commits

One subject per commit, a short summary line, the reason in the body, and a `Signed-off-by` line. History on `main` is not rewritten.
