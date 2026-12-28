// SPDX-License-Identifier: Apache-2.0
//! The binary inventory and plan encodings.
use openpar_core::*;
use openpar_native_model::bundle::*;

fn inventory() -> InventoryBundle {
    InventoryBundle {
        platform: "synthetic".into(),
        granule: 4096,
        smt: Smt::Off,
        nodes: vec![0],
        cpus: (0..3)
            .map(|i| Cpu {
                id: CpuId(i),
                core: CoreId(i),
                socket: SocketId(0),
                node: NodeId(0),
                kind: CoreKind::Uniform,
            })
            .collect(),
        memory: vec![Memory {
            extent: Extent::new(1 << 25, 1 << 29),
            node: NodeId(0),
        }],
        reserved: vec![Reserved {
            extent: Extent::new(1 << 25, (1 << 25) + 4096),
            kind: ReservedKind::Firmware,
        }],
    }
}
fn plan() -> PlanBundle {
    PlanBundle {
        monitor: MonitorCpu::Dedicated,
        claims: vec![
            ClaimBundle {
                holder: Holder::Monitor,
                cores: vec![CoreId(0)],
                memory: vec![Extent::new(1 << 26, (1 << 26) + (1 << 24))],
            },
            ClaimBundle {
                holder: Holder::Partition(1),
                cores: vec![CoreId(1)],
                memory: vec![Extent::new(1 << 27, 1 << 28)],
            },
        ],
    }
}

#[test]
fn encodings_round_trip_and_validate() {
    let (i, p) = (inventory(), plan());
    assert_eq!(decode_inventory(&encode_inventory(&i)), Ok(i.clone()));
    assert_eq!(decode_plan(&encode_plan(&p)), Ok(p.clone()));
    assert_eq!(validate(&i, &p, |v| v.partitions().count()), Ok(1));
}

#[test]
fn every_truncation_and_corruption_of_the_frame_is_refused() {
    for bytes in [encode_inventory(&inventory()), encode_plan(&plan())] {
        for n in 0..bytes.len() {
            assert!(decode_inventory(&bytes[..n]).is_err() && decode_plan(&bytes[..n]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode_inventory(&longer).is_err() && decode_plan(&longer).is_err());
        let mut magic = bytes.clone();
        magic[0] ^= 1;
        assert_eq!(
            decode_inventory(&magic).err().or(decode_plan(&magic).err()),
            Some(BundleError::Magic)
        );
    }
    let mut big = encode_plan(&plan());
    big[9..13].copy_from_slice(&((LIMIT as u32) + 1).to_le_bytes());
    assert_eq!(decode_plan(&big), Err(BundleError::TooLong));
}

#[test]
fn core_refusals_come_back_as_findings() {
    let mut p = plan();
    p.claims[1].memory = p.claims[0].memory.clone();
    let f = validate(&inventory(), &p, |_| ()).unwrap_err();
    assert!(f.count >= 1 && !f.codes.is_empty());
    let mut i = inventory();
    i.cpus.push(i.cpus[0]);
    assert!(
        validate(&i, &plan(), |_| ()).is_err(),
        "an inconsistent inventory is refused"
    );
}
