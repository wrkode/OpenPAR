// SPDX-License-Identifier: Apache-2.0
//! UEFI entry of the boot stage. Every firmware call and every unsafe
//! operation is in `firmware.rs`, the declared firmware interface; the
//! decisions are in the library, which forbids unsafe code.
#![cfg_attr(target_os = "uefi", no_std, no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("Build for x86_64-unknown-uefi; this program runs only under QEMU with OVMF.");
    std::process::exit(1);
}

#[cfg(target_os = "uefi")]
mod firmware;
