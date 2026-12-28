// SPDX-License-Identifier: Apache-2.0
//! The origins found in one pass over the devices, for the
//! lent scratch of plan validation, are those of `Inventory::origin`, which
//! walks each path; for every device of inventories with chains, branches,
//! bridges and multi-function endpoints on the root bus, and unknown parents.
use crate::inventory::Inventory;
use crate::{
    Completeness, Core, CoreId, Cpu, CpuId, Device, Extent, Known, Memory, NodeId, Parent,
    PciAddress, RawInventory, Role, Smt,
};

fn at(bus: u8, device: u8, function: u8) -> PciAddress {
    PciAddress::new(0, bus, device, function)
}

fn bridge(address: PciAddress, secondary: u8, subordinate: u8, parent: Parent) -> Device {
    Device {
        address,
        class: 0x06_0400,
        role: Role::Bridge {
            secondary,
            subordinate,
        },
        parent,
        firmware_dma: Known::No,
        remapped: Known::Yes,
        ..Device::default()
    }
}

fn endpoint(address: PciAddress, parent: Parent) -> Device {
    Device {
        address,
        class: 0x02_0000,
        role: Role::Endpoint,
        parent,
        firmware_dma: Known::No,
        remapped: Known::Yes,
        ..Device::default()
    }
}

fn compare(mut devices: Vec<Device>) {
    let mut cpus = [Cpu {
        id: CpuId(0),
        core: CoreId(0),
        node: NodeId(0),
        ..Cpu::default()
    }];
    let mut memory = [Memory {
        extent: Extent::new(0, 1 << 30),
        node: NodeId(0),
    }];
    let mut nodes = [NodeId(0)];
    let mut core_table = [Core::default(); 1];
    let raw = RawInventory {
        platform: "p",
        granule: 4096,
        smt: Smt::Off,
        nodes: &mut nodes,
        cpus: &mut cpus,
        memory: &mut memory,
        core_table: &mut core_table,
        pci: Completeness::Complete,
        devices: &mut devices,
        ..RawInventory::default()
    };
    let inventory: Inventory = raw.normalize(&mut |f| panic!("{f}")).unwrap();
    let mut out = vec![Some(at(99, 9, 9)); inventory.origins_needed()];
    assert!(inventory.origins_into(&mut out, || true));
    for (d, &o) in inventory.devices().iter().zip(&out) {
        assert_eq!(o, inventory.origin(d), "{}", d.address);
    }
    // Refused work stops it; a short buffer is refused.
    let mut left = 2;
    let mut take = || {
        left -= 1;
        left >= 0
    };
    assert_eq!(inventory.origins_into(&mut out, &mut take), out.len() <= 2);
    if !out.is_empty() {
        assert!(!inventory.origins_into(&mut out[1..], || true));
    }
}

#[test]
fn one_pass_gives_the_walked_origins() {
    // A chain of 40 bridges, two endpoints at its end.
    let mut chain = vec![];
    let mut parent = Parent::Root;
    for bus in 0..40 {
        chain.push(bridge(at(bus, 0, 0), bus + 1, 40, parent));
        parent = Parent::Bridge(at(bus, 0, 0));
    }
    chain.push(endpoint(at(40, 1, 0), parent));
    chain.push(endpoint(at(40, 1, 1), parent));
    compare(chain);

    // Two root bridges with subtrees, a multi-function endpoint on the root
    // bus, an endpoint below a nested bridge, and one whose parent is unknown.
    let a = at(0, 1, 0);
    let b = at(0, 2, 0);
    let a1 = at(1, 0, 0);
    let a2 = at(2, 0, 0);
    compare(vec![
        bridge(a, 1, 3, Parent::Root),
        bridge(b, 4, 4, Parent::Root),
        endpoint(at(0, 3, 0), Parent::Root),
        endpoint(at(0, 3, 1), Parent::Root),
        bridge(a1, 2, 3, Parent::Bridge(a)),
        endpoint(at(1, 1, 0), Parent::Bridge(a)),
        bridge(a2, 3, 3, Parent::Bridge(a1)),
        endpoint(at(3, 0, 0), Parent::Bridge(a2)),
        endpoint(at(3, 0, 1), Parent::Bridge(a2)),
        endpoint(at(4, 0, 0), Parent::Bridge(b)),
        endpoint(at(9, 0, 0), Parent::Unknown),
    ]);

    compare(vec![]);
}
