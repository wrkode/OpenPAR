// SPDX-License-Identifier: Apache-2.0
//! Bounded proofs of the contracts outside the record: the authority mapping,
//! failure classification, image placement and observation freshness.
use crate::image::{place, sound, Image, PAGE};
use crate::layout::Range;
use crate::observation::{Observer, Seen};
use crate::restart::*;
use crate::scope::{established, intended, Class, CAUSES};

fn pick<T: Copy, const N: usize>(all: [T; N]) -> T {
    let i: usize = kani::any();
    kani::assume(i < N);
    all[i]
}

#[kani::proof]
fn mechanisms_follow_authority_and_resource_health() {
    let t = pick(TRIGGERS);
    let a = pick(AUTHORITIES);
    let health: [Health; 4] = [
        pick([
            Health::Established,
            Health::PendingRevalidation,
            Health::Quarantined,
        ]),
        pick([
            Health::Established,
            Health::PendingRevalidation,
            Health::Quarantined,
        ]),
        pick([
            Health::Established,
            Health::PendingRevalidation,
            Health::Quarantined,
        ]),
        pick([
            Health::Established,
            Health::PendingRevalidation,
            Health::Quarantined,
        ]),
    ];
    let quarantined = health.contains(&Health::Quarantined);
    match decide(t, a, &health) {
        Decision::Mechanism(Mechanism::A) => {
            assert!(health == [Health::Established; 4]);
            assert!(matches!(
                (t, a),
                (Trigger::Boot, Authority::Plan)
                    | (Trigger::OperatorRestart, Authority::Restart)
                    | (Trigger::GuestReboot, Authority::GuestSelf)
                    | (Trigger::GuestCrash, Authority::Recovery)
            ));
        }
        Decision::Mechanism(Mechanism::B) => {
            assert!(!quarantined && health != [Health::Established; 4]);
            assert!(t == Trigger::GuestCrash && a == Authority::Recovery);
        }
        Decision::Mechanism(Mechanism::C) => {
            assert!(t == Trigger::Reassignment && a == Authority::Reconfiguration)
        }
        Decision::Mechanism(Mechanism::D) => {
            assert!(t == Trigger::Reclamation && a == Authority::Reclamation)
        }
        Decision::Refused(_) => {}
    }
}

#[kani::proof]
fn containment_is_never_promoted() {
    let c = pick(CAUSES);
    let e: bool = kani::any();
    let got = established(c, e);
    assert!(got >= intended(c));
    assert!(got != Class::PartitionLocal || (e && intended(c) == Class::PartitionLocal));
}

#[kani::proof]
#[kani::unwind(4)]
fn every_placement_is_sound() {
    let mib = 1u64 << 20;
    let r0: Range = Range {
        guest: kani::any(),
        bytes: kani::any(),
    };
    let r1: Range = Range {
        guest: kani::any(),
        bytes: kani::any(),
    };
    kani::assume(r0.guest <= (1 << 40) && r0.bytes <= (1 << 34) && r0.bytes > 0);
    kani::assume(
        r1.guest > r0.guest + r0.bytes
            && r1.guest <= (1 << 41)
            && r1.bytes <= (1 << 34)
            && r1.bytes > 0,
    );
    let ranges = [r0, r1];
    let image = Image {
        protocol: kani::any(),
        kernel_64: kani::any(),
        relocatable: kani::any(),
        preferred: kani::any(),
        kernel_bytes: kani::any(),
        kernel_align: kani::any(),
        initrd_bytes: kani::any(),
        initrd_max: kani::any(),
        cmdline_bytes: kani::any(),
        cmdline_max: kani::any(),
        cmdline_nul_inside: kani::any(),
        min_memory: kani::any(),
        processors: kani::any(),
        devices: kani::any(),
    };
    kani::assume(image.kernel_bytes <= 256 * mib && image.initrd_bytes <= 256 * mib);
    kani::assume(image.cmdline_bytes <= 4 * PAGE && image.preferred <= (1 << 42));
    if let Ok(p) = place(&image, &ranges, kani::any()) {
        assert!(sound(&image, &ranges, &p));
        kani::cover!(
            p.initial_ram_disk.is_some() && p.kernel >= r1.guest,
            "a placement in the second range"
        );
    }
}

#[kani::proof]
fn only_current_and_newer_observations_are_accepted() {
    let mut o = Observer {
        epoch: kani::any(),
        last: kani::any(),
    };
    let before = o;
    let (current, epoch, sequence): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    match o.observe(current, epoch, sequence) {
        Seen::Accepted => {
            assert!(epoch == current);
            assert!(before.epoch != current || before.last.map_or(true, |l| sequence > l));
            assert!(o.epoch == current && o.last == Some(sequence));
        }
        _ => assert!(o == before),
    }
}
