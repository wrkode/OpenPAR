// SPDX-License-Identifier: Apache-2.0
//! One text for each meaning. Equal content gives equal bytes, so hashing this
//! text identifies content. It identifies nothing else: a digest is neither a
//! signature nor a permission nor evidence about a machine.
//!
//! The text of an inventory or plan is also valid input, so that it can be
//! read, compared and replayed.
use crate::{
    Completeness, Device, Extent, Inventory, Locality, MonitorCpu, Parent, Role, Smt, ValidatedPlan,
};
use core::fmt::{self, Display, Write};

/// Names that may appear in canonical text. They cannot contain separators, so
/// no name can imitate another row.
pub fn is_label(s: &str) -> bool {
    let fine = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    !s.is_empty() && s.len() <= 80 && s.bytes().all(fine)
}

impl Inventory<'_> {
    /// The inventory of format 2 in canonical form. Its digest is the
    /// identity of construction 2, which records made before format 3 name.
    pub fn canonical(&self, out: &mut dyn Write) -> fmt::Result {
        writeln!(out, "openpar-inventory 2")?;
        self.body(out, None)
    }

    /// The rows that both formats share. Format 3 adds the completeness of
    /// the processor list and writes its facts itself, with their sources.
    pub(crate) fn body(&self, out: &mut dyn Write, layered: Option<Completeness>) -> fmt::Result {
        writeln!(out, "platform {}", self.platform())?;
        writeln!(out, "granule {}", self.granule())?;
        writeln!(out, "smt {}", self.smt_name())?;
        if let Some(processors) = layered {
            let processors = match processors {
                Completeness::Complete => "complete",
                Completeness::Unknown => "unknown",
            };
            writeln!(out, "processors {processors}")?;
        }
        for node in self.nodes() {
            writeln!(out, "node {node}")?;
        }
        self.cpu_rows(out)?;
        for m in self.memory() {
            let e = m.extent;
            writeln!(out, "memory {:#x} {:#x} node {}", e.start, e.end, m.node)?;
        }
        for r in self.reserved() {
            let e = r.extent;
            writeln!(out, "reserved {:#x} {:#x} {}", e.start, e.end, r.kind)?;
        }
        let pci = match self.pci() {
            Completeness::Complete => "complete",
            Completeness::Unknown => "unknown",
        };
        writeln!(out, "pci {pci}")?;
        for d in self.devices() {
            device(out, d)?;
        }
        self.domain_rows(out)?;
        self.cache_rows(out)?;
        if layered.is_none() {
            for f in self.features() {
                writeln!(out, "feature {} {}", f.name, f.state)?;
            }
        }
        Ok(())
    }

    pub(crate) fn smt_name(&self) -> &'static str {
        match self.smt() {
            Smt::Off => "off",
            Smt::On => "on",
            Smt::Unknown => "unknown",
        }
    }

    pub(crate) fn cpu_rows(&self, out: &mut dyn Write) -> fmt::Result {
        for c in self.cpus() {
            write!(
                out,
                "cpu {} core {} socket {} node {}",
                c.id, c.core, c.socket, c.node
            )?;
            writeln!(out, " kind {}", c.kind)?;
        }
        Ok(())
    }

    pub(crate) fn domain_rows(&self, out: &mut dyn Write) -> fmt::Result {
        for m in self.memberships() {
            let (kind, resource, basis) = (m.kind, m.resource, m.basis);
            writeln!(out, "domain {kind} {} {resource} {basis}", m.domain)?;
        }
        Ok(())
    }

    pub(crate) fn cache_rows(&self, out: &mut dyn Write) -> fmt::Result {
        for c in self.caches() {
            let (kind, bytes) = (c.kind.name(), c.bytes);
            writeln!(
                out,
                "cache {} {kind} {bytes} core:{} core:{}",
                c.level, c.name, c.core
            )?;
        }
        Ok(())
    }
}

fn device(out: &mut dyn Write, d: &Device) -> fmt::Result {
    match d.role {
        Role::Endpoint => write!(out, "device {}", d.address)?,
        Role::Bridge {
            secondary,
            subordinate,
        } => write!(
            out,
            "bridge {} secondary {secondary} subordinate {subordinate}",
            d.address
        )?,
    }
    write!(out, " class {:06x} parent ", d.class)?;
    match d.parent {
        Parent::Root => write!(out, "root")?,
        Parent::Bridge(b) => write!(out, "{b}")?,
        Parent::Unknown => write!(out, "unknown")?,
    }
    write!(out, " firmware-dma {}", d.firmware_dma)?;
    write!(out, " remapped {}", d.remapped)?;
    if let Some(physical) = d.physical {
        write!(out, " virtual-of {physical}")?;
    }
    if d.virtuals > 0 {
        write!(out, " virtual-functions {}", d.virtuals)?;
    }
    writeln!(out)
}

impl ValidatedPlan<'_> {
    /// The resolved placement, tied to the inventory and intent that it was
    /// made from by their digests.
    pub fn canonical(
        &self,
        out: &mut dyn Write,
        inventory: &dyn Display,
        intent: &dyn Display,
    ) -> fmt::Result {
        writeln!(out, "openpar-plan 1")?;
        writeln!(out, "inventory {inventory}")?;
        writeln!(out, "intent {intent}")?;
        let monitor = match self.monitor() {
            MonitorCpu::Dedicated => "dedicated",
            MonitorCpu::Resident => "resident",
        };
        writeln!(out, "monitor {monitor}")?;
        for c in self.claims() {
            let holder = c.holder();
            for core in c.cores() {
                writeln!(out, "claim {holder} cores {core}")?;
            }
            // Touching extents are one extent, however they were written.
            let mut pending: Option<Extent> = None;
            for &e in c.memory() {
                match &mut pending {
                    Some(p) if p.end == e.start => p.end = e.end,
                    _ => {
                        if let Some(p) = pending.replace(e) {
                            writeln!(out, "claim {holder} memory {:#x} {:#x}", p.start, p.end)?;
                        }
                    }
                }
            }
            if let Some(p) = pending {
                writeln!(out, "claim {holder} memory {:#x} {:#x}", p.start, p.end)?;
            }
            for d in c.devices() {
                writeln!(out, "claim {holder} device {d}")?;
            }
            let wants = c.wants();
            writeln!(out, "claim {holder} locality {}", wants.locality)?;
            if let Some(kind) = wants.core_kind {
                writeln!(out, "claim {holder} core-kind {kind}")?;
            }
            if wants.separate_power {
                writeln!(out, "claim {holder} separate power")?;
            }
            if wants.separate_failure {
                writeln!(out, "claim {holder} separate failure")?;
            }
        }
        Ok(())
    }
}

impl Display for Locality {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::SingleNode => f.write_str("single-node"),
            Self::Node(n) => write!(f, "node {n}"),
        }
    }
}
