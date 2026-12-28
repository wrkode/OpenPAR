// SPDX-License-Identifier: Apache-2.0
//! UEFI entry of the probe. Every firmware call and every unsafe operation is
//! in `firmware.rs`, the firmware interface; this file only declares it.
#![cfg_attr(target_os = "uefi", no_std, no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("Build for a UEFI target, for example x86_64-unknown-uefi.");
    std::process::exit(1);
}

#[cfg(target_os = "uefi")]
mod firmware;
