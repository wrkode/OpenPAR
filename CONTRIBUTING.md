# Contributing to OpenPAR

Thank you for considering a contribution. OpenPAR is young and experimental, so bug reports, questions about unclear documentation and small focused changes are as useful as features.

## Before you start

- Look at the [limitations](docs/limitations/README.md) and the [roadmap](ROADMAP.md). A missing feature may be missing on purpose.
- For anything larger than a small fix, open an issue first and describe the problem. This saves work when a change does not fit the design.
- Security problems do not belong in public issues. See [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line with your name and an address you can be reached at:

```sh
git commit -s
```

By adding it you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): in short, that you wrote the change or have the right to submit it under the project's license. There is no contributor license agreement. Contributions are accepted under the [Apache License, Version 2.0](LICENSE).

If a change contains or adapts material from elsewhere, say so in the pull request, with its origin and license. Do not submit code copied from projects whose license is not compatible with Apache-2.0, and do not submit text, tables or figures copied from processor manuals or other restricted documents. Refer to the public document and section instead.

You are responsible for what you submit, whatever tools you used to write it: you must understand the change and be able to explain it in review.

## Never submit data from a real machine

A capture made with `tools/discover.sh` identifies the machine it came from: serial numbers, addresses and firmware tables can be in it. Never attach a capture, or anything cut from one, to an issue, a fixture or a test. If a real machine showed you a problem, write a synthetic fixture that has the same problem.

## Making a change

1. Fork the repository and create a branch from `main`.
2. Make the change, with a test that fails without it.
3. Run the checks:

   ```sh
   tools/verify.sh fast    # while working
   tools/check.sh          # before opening the pull request
   ```

4. Open a pull request. Explain what was wrong, what the change does and how you checked it.

[The development workflow](docs/development/workflow.md) describes the tiers of checks, how golden files are updated and what a change to each part needs.

## What reviewers look for

- **One subject per change.** Do not mix a fix with unrelated cleanup.
- **Evidence.** A corrected defect comes with a test that shows it. Say what the evidence does not show.
- **Unknown stays unknown.** Missing information must lead to a refusal or an explicit unknown, never to a guess in favor of the plan.
- **No new dependencies** without a discussion first. The workspace has no third-party crates, and `tools/check.sh` fails when one appears.
- **No weakened checks.** If a test, a deliberate fault or a proof has to change or go, explain why in the pull request.
- **Documentation that matches.** If behavior changes, the specification changes in the same pull request.

## Privileged code

`unsafe` code and assembly are allowed in three files only, listed in [privileged boundaries](docs/architecture/privileged-boundaries.md). A change there, or to anything its safety arguments depend on, also has to follow the [unsafe code policy](docs/development/unsafe-policy.md): an explanation for every site, updated assumption records, and no silent growth. Privileged code is developed under emulation only. Do not run it on a physical machine.

## Style

- Rust: `cargo fmt` and Clippy without warnings, on current stable. The minimum supported version is 1.85.
- Comments say why, not what. Keep them true when the code changes.
- Commit messages: a short summary line, then the reason.
- Documentation: plain English, short sentences, no promotional language.
