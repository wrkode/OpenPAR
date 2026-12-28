// SPDX-License-Identifier: Apache-2.0
//! Entry of the monitor. Every privileged operation is in `arch/`, the
//! declared privileged interface; the decisions are in the library, which
//! forbids unsafe code.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(not(target_os = "none"))]
fn main() {
    eprintln!("Build for x86_64-unknown-none; the boot stage loads this under QEMU with OVMF.");
    std::process::exit(1);
}

#[cfg(target_os = "none")]
mod arch;
