## What and why

<!-- What was wrong or missing, and what this change does about it. Link the issue if there is one. -->

## How it was checked

<!-- Commands and results. Say what is not covered. -->

## Checklist

- [ ] Every commit has a `Signed-off-by` line (`git commit -s`).
- [ ] `tools/check.sh` passes.
- [ ] A corrected defect has a test that fails without the change.
- [ ] Documentation and specifications match the new behavior.
- [ ] No data from a real machine is included, in fixtures, tests or logs.
- [ ] Material from elsewhere is named with its origin and license, or there is none.
- [ ] No check, deliberate fault or proof was removed or weakened, or the reason is explained above.

<!-- Only for changes to unsafe code, assembly or what their safety arguments depend on: -->
- [ ] The rules in `docs/development/unsafe-policy.md` were followed, including the assumption records.
