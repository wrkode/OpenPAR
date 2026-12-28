// SPDX-License-Identifier: Apache-2.0
//! Abstract exit events: decoding and handling.
//!
//! An exit is the moment a guest stops and the monitor runs. Here it is a
//! record of numbers, [`RawExit`], whose reason codes are labelled with the
//! basic exit reasons of the Intel SDM. Nothing reads a processor control
//! structure; nothing here is a VMX implementation. The point is the shape of
//! the handler a monitor would need:
//!
//! - [`decode`] is total: every one of the 2^32 reason values decodes, an
//!   unknown one to [`Exit::Unknown`].
//! - [`handle`] is total: every exit has exactly one [`Outcome`], computed in
//!   bounded work from the exiting partition's own table and nothing else.
//! - An outcome names no partition. The caller applies it to the partition
//!   that exited, so a handler cannot direct an effect at another partition.
//! - Only these reach beyond the partition, as [`Outcome::Platform`]: an
//!   inconsistency of the monitor's own tables, a refused entry whose cause is
//!   the monitor's own state or is not known, and a machine check that cannot
//!   be attributed to the partition's memory. None can be caused by guest
//!   instructions alone in a correct monitor.
//!   Everything a guest can cause stays in its partition.
//! - Unknown exits fail closed: the partition fails, the monitor goes on.
use crate::mapping::{Access, Table, Translation};
use crate::scope::Containment;

/// What hardware would report, reduced to the fields the handler reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct RawExit {
    /// Basic exit reason in the low 16 bits; bit 31 marks a failed entry.
    pub reason: u32,
    /// Reason-specific detail: the hypercall number, the value written to a
    /// port, the exception vector.
    pub detail: u64,
    /// Guest-physical address for memory exits and machine checks.
    pub address: u64,
    /// Port for I/O exits.
    pub port: u16,
    /// Register index for MSR exits.
    pub msr: u32,
    /// Whether the access was a write.
    pub write: bool,
    /// Whether the access was an instruction fetch.
    pub fetch: bool,
}

/// Reason labels, after the Intel SDM's basic exit reasons. Labels only.
pub mod reason {
    pub const EXCEPTION: u32 = 0;
    pub const EXTERNAL_INTERRUPT: u32 = 1;
    pub const TRIPLE_FAULT: u32 = 2;
    pub const INIT: u32 = 3;
    pub const INTERRUPT_WINDOW: u32 = 7;
    pub const CPUID: u32 = 10;
    pub const HLT: u32 = 12;
    pub const VMCALL: u32 = 18;
    pub const CONTROL_REGISTER: u32 = 28;
    pub const IO: u32 = 30;
    pub const RDMSR: u32 = 31;
    pub const WRMSR: u32 = 32;
    pub const INVALID_GUEST_STATE: u32 = 33;
    pub const MSR_LOADING: u32 = 34;
    pub const MACHINE_CHECK_AT_ENTRY: u32 = 41;
    pub const EPT_VIOLATION: u32 = 48;
    pub const EPT_MISCONFIGURATION: u32 = 49;
    pub const PREEMPTION_TIMER: u32 = 52;
    /// Bit 31 of the reason: the entry into the guest failed.
    pub const ENTRY_FAILED: u32 = 1 << 31;
}

/// Exception vector of a machine check.
pub const MACHINE_CHECK_VECTOR: u64 = 18;

/// Hypercall numbers of the model's guest interface.
pub mod hypercall {
    pub const REBOOT: u64 = 0;
    pub const SHUTDOWN: u64 = 1;
    pub const CONSOLE: u64 = 2;
}

/// Emulated platform devices: the few a guest needs to boot and stop.
pub mod port {
    /// First of the eight registers of the emulated serial port.
    pub const SERIAL: u16 = 0x3f8;
    /// Reset control register. Writing [`super::RESET_VALUES`] asks for a
    /// reboot.
    pub const RESET: u16 = 0xcf9;
    /// Shutdown register.
    pub const SHUTDOWN: u16 = 0x604;
}
/// Values written to the reset control register that ask for a reboot.
pub const RESET_VALUES: [u64; 2] = [0x6, 0xe];
/// Value written to the shutdown register that asks for power off.
pub const SHUTDOWN_VALUE: u64 = 0x2000;

/// A decoded exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Exception {
        vector: u64,
        address: u64,
    },
    ExternalInterrupt,
    TripleFault,
    Init,
    InterruptWindow,
    Cpuid,
    Hlt,
    Hypercall {
        number: u64,
    },
    ControlRegister,
    Io {
        port: u16,
        write: bool,
        value: u64,
    },
    Msr {
        index: u32,
        write: bool,
    },
    /// The processor refused to enter the guest with the state the monitor gave
    /// it.
    EntryFailed {
        reason: u32,
    },
    MachineCheck {
        address: u64,
    },
    Memory {
        address: u64,
        access: Access,
    },
    TablesInconsistent {
        address: u64,
    },
    PreemptionTimer,
    Unknown {
        reason: u32,
    },
}

/// Total. Bounded work.
pub fn decode(raw: RawExit) -> Exit {
    use reason::*;
    let basic = raw.reason & 0xffff;
    if raw.reason & ENTRY_FAILED != 0 {
        return match basic {
            MACHINE_CHECK_AT_ENTRY => Exit::MachineCheck {
                address: raw.address,
            },
            _ => Exit::EntryFailed { reason: basic },
        };
    }
    // Bits 16 to 30 are not reasons. A reason that uses them is unknown.
    if raw.reason & 0x7fff_0000 != 0 {
        return Exit::Unknown { reason: raw.reason };
    }
    match basic {
        EXCEPTION if raw.detail == MACHINE_CHECK_VECTOR => Exit::MachineCheck {
            address: raw.address,
        },
        EXCEPTION => Exit::Exception {
            vector: raw.detail,
            address: raw.address,
        },
        EXTERNAL_INTERRUPT => Exit::ExternalInterrupt,
        TRIPLE_FAULT => Exit::TripleFault,
        INIT => Exit::Init,
        INTERRUPT_WINDOW => Exit::InterruptWindow,
        CPUID => Exit::Cpuid,
        HLT => Exit::Hlt,
        VMCALL => Exit::Hypercall { number: raw.detail },
        CONTROL_REGISTER => Exit::ControlRegister,
        IO => Exit::Io {
            port: raw.port,
            write: raw.write,
            value: raw.detail,
        },
        RDMSR | WRMSR => Exit::Msr {
            index: raw.msr,
            write: basic == WRMSR,
        },
        MACHINE_CHECK_AT_ENTRY => Exit::MachineCheck {
            address: raw.address,
        },
        EPT_VIOLATION => {
            let mut access = Access::READ;
            if raw.write {
                access = Access::WRITE;
            }
            if raw.fetch {
                access = Access::EXECUTE;
            }
            Exit::Memory {
                address: raw.address,
                access,
            }
        }
        EPT_MISCONFIGURATION => Exit::TablesInconsistent {
            address: raw.address,
        },
        PREEMPTION_TIMER => Exit::PreemptionTimer,
        _ => Exit::Unknown { reason: raw.reason },
    }
}

/// An emulated device the guest used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Device {
    Serial,
    Cpuid,
    ControlRegister,
    Msr,
    /// A port nobody emulates: reads see all ones, writes vanish.
    Unclaimed,
}

/// A fault delivered back to the guest, which then handles it itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum GuestFault {
    /// General protection: a refused MSR access.
    GeneralProtection,
    /// Invalid opcode: an unknown hypercall.
    InvalidOpcode,
    /// An exception the monitor did not ask to see, given back unchanged.
    Reflected { vector: u64 },
}

/// A lifecycle operation that the guest asks for, on itself only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum GuestRequest {
    Reboot,
    Shutdown,
}

/// Why a partition failed or the platform has to be recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Cause {
    TripleFault,
    /// An access outside the partition's memory, or with a permission it does
    /// not have.
    OutsideMemory {
        address: u64,
    },
    /// An exit that the model does not know. Fails closed.
    Unhandled {
        reason: u32,
    },
    /// Entry refused because of the partition's own guest state: attributable,
    /// so the partition fails; the monitor reports a defect of its own too.
    EntryFailed {
        reason: u32,
    },
    /// Entry refused because of state only the monitor builds (its MSR load
    /// lists): the monitor's integrity is in doubt.
    MonitorIntegrity {
        reason: u32,
    },
    /// Entry refused for a reason the monitor cannot attribute. Unknown
    /// containment is never taken as partition-local.
    EntryUnknown {
        reason: u32,
    },
    /// A machine check in the partition's own memory.
    MachineCheck {
        address: u64,
    },
    /// A machine check that cannot be attributed to the partition.
    MachineCheckUnattributed {
        address: u64,
    },
    /// The monitor's own tables are wrong.
    TablesInconsistent {
        address: u64,
    },
    /// A violation where the table says the access is allowed. Only a wrong
    /// table can cause it.
    TablesStale {
        address: u64,
    },
}

/// What happens after one exit. None of the variants names a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Outcome {
    /// Return to the guest.
    Resume,
    Emulate(Device),
    Inject(GuestFault),
    Request(GuestRequest),
    /// The exiting partition has failed. The platform continues.
    Fail(Cause),
    /// The platform's guarantees are in doubt: inconsistent tables, an
    /// unattributed machine check, a failure of the monitor's own state, or a
    /// refused entry for an unknown reason.
    Platform(Cause),
}

/// Who may touch an MSR, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsrScope {
    /// Affects only the core that writes it.
    Core,
    /// Affects every core of a package, so other partitions too.
    Package,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsrPolicy {
    /// Reads and writes go to the hardware register.
    PassThrough,
    /// Reads see a value the monitor chooses; writes are refused.
    ReadOnly,
    /// The monitor keeps a per-partition copy.
    Emulate,
    Deny,
}

/// The model's MSR table, sorted by index. Every index not listed is denied.
pub const MSRS: [(u32, MsrScope, MsrPolicy); 10] = [
    (0x10, MsrScope::Core, MsrPolicy::Emulate), // time stamp counter
    (0x1b, MsrScope::Core, MsrPolicy::Emulate), // APIC base
    (0x3a, MsrScope::Core, MsrPolicy::ReadOnly), // feature control
    (0x199, MsrScope::Package, MsrPolicy::ReadOnly), // performance control
    (0x1a0, MsrScope::Package, MsrPolicy::ReadOnly), // miscellaneous enables
    (0x277, MsrScope::Core, MsrPolicy::PassThrough), // page attributes
    (0x610, MsrScope::Package, MsrPolicy::Deny), // package power limit
    (0xc000_0080, MsrScope::Core, MsrPolicy::Emulate), // extended features
    (0xc000_0100, MsrScope::Core, MsrPolicy::PassThrough), // FS base
    (0xc000_0101, MsrScope::Core, MsrPolicy::PassThrough), // GS base
];

pub fn msr_policy(index: u32) -> MsrPolicy {
    match MSRS.binary_search_by_key(&index, |m| m.0) {
        Ok(at) => MSRS[at].2,
        Err(_) => MsrPolicy::Deny,
    }
}

/// Total over every exit. Reads only the exiting partition's table.
pub fn handle(exit: Exit, table: &Table) -> Outcome {
    use Outcome::*;
    match exit {
        Exit::ExternalInterrupt
        | Exit::Init
        | Exit::InterruptWindow
        | Exit::Hlt
        | Exit::PreemptionTimer => Resume,
        Exit::TripleFault => Fail(Cause::TripleFault),
        Exit::Exception { vector, .. } => Inject(GuestFault::Reflected { vector }),
        Exit::Cpuid => Emulate(Device::Cpuid),
        Exit::ControlRegister => Emulate(Device::ControlRegister),
        Exit::Hypercall { number } => match number {
            hypercall::REBOOT => Request(GuestRequest::Reboot),
            hypercall::SHUTDOWN => Request(GuestRequest::Shutdown),
            hypercall::CONSOLE => Emulate(Device::Serial),
            _ => Inject(GuestFault::InvalidOpcode),
        },
        Exit::Io { port, write, value } => io(port, write, value),
        Exit::Msr { index, write } => match (msr_policy(index), write) {
            (MsrPolicy::PassThrough | MsrPolicy::Emulate, _) => Emulate(Device::Msr),
            (MsrPolicy::ReadOnly, false) => Emulate(Device::Msr),
            (MsrPolicy::ReadOnly, true) | (MsrPolicy::Deny, _) => {
                Inject(GuestFault::GeneralProtection)
            }
        },
        Exit::EntryFailed { reason } => match reason {
            reason::INVALID_GUEST_STATE => Fail(Cause::EntryFailed { reason }),
            reason::MSR_LOADING => Platform(Cause::MonitorIntegrity { reason }),
            _ => Platform(Cause::EntryUnknown { reason }),
        },
        Exit::MachineCheck { address } => match table.translate(address, Access::NONE) {
            Translation::Host(_) => Fail(Cause::MachineCheck { address }),
            _ => Platform(Cause::MachineCheckUnattributed { address }),
        },
        Exit::Memory { address, access } => match table.translate(address, access) {
            // Static tables never change, so an allowed access cannot exit.
            Translation::Host(_) => Fail(Cause::TablesStale { address }),
            Translation::Unmapped | Translation::Denied => Fail(Cause::OutsideMemory { address }),
        },
        Exit::TablesInconsistent { address } => Platform(Cause::TablesInconsistent { address }),
        Exit::Unknown { reason } => Fail(Cause::Unhandled { reason }),
    }
}

fn io(port: u16, write: bool, value: u64) -> Outcome {
    use Outcome::*;
    match port {
        p if (port::SERIAL..port::SERIAL + 8).contains(&p) => Emulate(Device::Serial),
        port::RESET if write && RESET_VALUES.contains(&value) => Request(GuestRequest::Reboot),
        port::SHUTDOWN if write && value == SHUTDOWN_VALUE => Request(GuestRequest::Shutdown),
        _ => Emulate(Device::Unclaimed),
    }
}

/// Whether an exit can only come from the monitor or the hardware, never from
/// guest instructions alone, given a correct monitor.
pub fn beyond_the_guest(exit: Exit) -> bool {
    match exit {
        Exit::TablesInconsistent { .. } | Exit::MachineCheck { .. } => true,
        Exit::EntryFailed { reason } => reason != reason::INVALID_GUEST_STATE,
        _ => false,
    }
}

/// How far an outcome's effects are known to reach. `None` for outcomes that
/// are not failures.
pub fn containment(outcome: Outcome, part: crate::authorization::Part) -> Option<Containment> {
    match outcome {
        Outcome::Fail(_) => Some(Containment::Partitions(crate::scope::Parts::one(part))),
        Outcome::Platform(cause) => Some(match cause {
            Cause::TablesInconsistent { .. } | Cause::MonitorIntegrity { .. } => {
                Containment::MonitorIntegrity
            }
            Cause::MachineCheckUnattributed { .. } => Containment::Platform,
            _ => Containment::Unknown,
        }),
        _ => None,
    }
}
