# Security policy

## State of the project

OpenPAR is experimental. It has had no independent security review. There are no supported releases, and nothing in this repository should be relied on to isolate workloads. The boot stage and the monitor are for software emulation only.

Reports are still welcome, because errors are cheaper to fix now.

## Reporting a vulnerability

Please do not describe a vulnerability in a public issue, pull request or discussion.

The preferred way is GitHub's private vulnerability reporting: on the repository page, open **Security** and choose **Report a vulnerability**. If that button is not there, private reporting is not enabled at the moment. In that case open an issue that says only that you have a security report and would like a private contact, without any detail, and a maintainer will arrange one.

A useful report contains the revision, what you did, what happened, what you expected, and why it matters. Do not include captures or logs from a real machine unless you have removed what identifies it.

## What is in scope

- A plan that violates a documented ownership or admission rule and is accepted.
- Input that makes `openparctl` or a parser crash, run without bound or use memory without bound, beyond what the [limitations](docs/limitations/README.md) already describe.
- Two different contents with the same OpenPAR identity.
- Anything that would let a file claim to be authenticated or admitted for hardware.
- Memory errors in the privileged code of the probe, the boot stage or the monitor.

## What is not a vulnerability here

- The absence of a feature that the documentation says does not exist, such as isolation on hardware.
- Limitations that are documented.
- Behavior of QEMU, OVMF, the Rust toolchain or other projects. Report those to the projects concerned.

## What to expect

A maintainer will confirm a report and discuss it with you before anything is published. OpenPAR is maintained as time allows, so there are no guaranteed response times. If you want to be credited in the fix, say how.
