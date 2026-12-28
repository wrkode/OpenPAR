// SPDX-License-Identifier: Apache-2.0
//! Firmware tables and maps that say again what Linux has already said. They
//! are used to compare, never to fill a gap.
//!
//! Each comparison has one of three ends. The two agree. They contradict each
//! other, and then the capture is refused. Or one of them is missing, and then
//! nothing was compared. Missing is not a contradiction and not an agreement.
use std::collections::BTreeSet;

use openpar_tables::MadtEntry;

/// APIC identifiers of the processors that firmware enabled, from the MADT. A
/// processor may be listed as a local APIC and again as a local x2APIC. The
/// highest identifier of each form means everybody and is no processor.
pub(super) fn processors(data: &[u8]) -> Option<BTreeSet<u64>> {
    let (mut narrow, mut wide) = (BTreeSet::new(), BTreeSet::new());
    let mut twice = false;
    openpar_tables::madt(data, &mut |e| {
        if let MadtEntry::Processor {
            apic,
            enabled: true,
            x2apic,
            ..
        } = e
        {
            let (found, everybody) = if x2apic {
                (&mut wide, 0xffff_ffff)
            } else {
                (&mut narrow, 0xff)
            };
            if apic != everybody && !found.insert(u64::from(apic)) {
                twice = true;
            }
        }
    })
    .ok()?;
    if twice {
        return None;
    }
    narrow.extend(wide);
    Some(narrow)
}

/// Where configuration space of a range of buses is, from the MCFG table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Window {
    pub segment: u64,
    pub first: u64,
    pub last: u64,
}

pub(super) fn windows(data: &[u8]) -> Option<Vec<Window>> {
    let mut all = vec![];
    let mut reversed = false;
    let parsed = openpar_tables::mcfg(data, &mut |w| {
        all.push(Window {
            segment: w.segment,
            first: w.first,
            last: w.last,
        })
    });
    match parsed {
        Ok(()) => {}
        Err(openpar_tables::Error::Entry) => reversed = true,
        Err(_) => return None,
    }
    all.sort_unstable_by_key(|w| (w.segment, w.first, w.last));
    // Sorted, so a window can only overlap the one before it.
    let apart = |p: &[Window]| p[0].segment != p[1].segment || p[0].last < p[1].first;
    let fine = !reversed && all.windows(2).all(apart);
    fine.then_some(all)
}

/// Parts of `inner` that lie in none of `outer`. Ends are exclusive.
pub(super) fn outside(inner: &[(u64, u64)], outer: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted = outer.to_vec();
    sorted.sort_unstable();
    // Joined where they overlap or touch, so the ends rise too.
    let mut joined: Vec<(u64, u64)> = vec![];
    for (from, to) in sorted {
        match joined.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => joined.push((from, to)),
        }
    }
    let mut left = vec![];
    for &(mut at, end) in inner {
        let first = joined.partition_point(|&(_, to)| to <= at);
        for &(from, to) in joined[first..].iter().take_while(|&&(from, _)| from < end) {
            if from > at {
                left.push((at, from));
            }
            at = at.max(to);
        }
        if at < end {
            left.push((at, end));
        }
    }
    left
}
