# SPDX-License-Identifier: Apache-2.0
"""Known faults: file, text that occurs exactly once there, and what to put in
its place. Each is wrong in a way that some test has to notice. A fault that
changes nothing observable does not belong here."""

# Has to be caught, or the suite itself does not work.
POSITIVE = ("crates/core/src/extent.rs", "(both.start < both.end).then_some(both)", "None")

FAULTS = [
    (
        'crates/core/src/plan.rs',
        'if at > 0 && c.cores[at - 1] == core {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        '} else if inventory.core(core).is_none() {',
        '} else if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'if !inventory.covers(extent) {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'for r in inventory.reserved() {',
        'for r in &inventory.reserved()[..0] {',
    ),
    (
        'crates/core/src/plan.rs',
        'earlier.cores.binary_search(&core).is_ok()',
        'false',
    ),
    (
        'crates/core/src/plan.rs',
        'if let Some(extent) = a.overlap(*b) {',
        'if let Some(extent) = a.overlap(*b).filter(|_| false) {',
    ),
    (
        'crates/core/src/plan.rs',
        'if found != wanted {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        '(c.wants.locality != Locality::Any || c.wants.core_kind.is_some())',
        'c.wants.core_kind.is_some()',
    ),
    (
        'crates/core/src/plan.rs',
        'claims.sort_unstable();',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        'cores.sort_unstable();',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        'self.monitor == MonitorCpu::Dedicated, true',
        'false, true',
    ),
    (
        'crates/core/src/inventory.rs',
        'if smt == Smt::Unknown {',
        'if false {',
    ),
    (
        'crates/core/src/inventory.rs',
        'if smt == Smt::Off {',
        'if false {',
    ),
    (
        'crates/core/src/inventory.rs',
        '(core.socket, core.node, core.kind) != (cpu.socket, cpu.node, cpu.kind)',
        '(core.node, core.kind) != (cpu.node, cpu.kind)',
    ),
    (
        'crates/core/src/inventory.rs',
        '.filter(|p| p[0].id == p[1].id)',
        '.filter(|p| p[0] == p[1])',
    ),
    (
        'crates/core/src/inventory.rs',
        'if w.overlap(m.extent).is_some() {',
        'if false {',
    ),
    (
        'crates/core/src/inventory.rs',
        'Some(w) if w.end >= m.extent.end => w,',
        '',
    ),
    (
        'crates/core/src/inventory.rs',
        'a.node == b.node && a.extent.end == b.extent.start',
        'a.extent.end == b.extent.start',
    ),
    (
        'crates/core/src/inventory.rs',
        'a.kind == b.kind && b.extent.start <= a.extent.end',
        'a.kind == b.kind && b.extent.start < a.extent.end',
    ),
    (
        'crates/core/src/inventory.rs',
        'if !granule.is_power_of_two() {',
        'if granule == 0 {',
    ),
    (
        'crates/core/src/extent.rs',
        'self.start < self.end && (self.start | self.end)',
        'self.start <= self.end && (self.start | self.end)',
    ),
    (
        'crates/core/src/extent.rs',
        '(both.start < both.end).then_some(both)',
        '(both.start <= both.end).then_some(both)',
    ),
    (
        'crates/core/src/extent.rs',
        '.filter(|b| b.start <= at)',
        '.filter(|b| b.start < at)',
    ),
    (
        'crates/core/src/capability.rs',
        'if profile.scope != case.target {',
        'if profile.scope.runtime != case.target.runtime {',
    ),
    (
        'crates/core/src/capability.rs',
        'm.subject == requirement.subject',
        'true',
    ),
    (
        'crates/core/src/capability.rs',
        '(m.trust == Trust::Verified || case.stage == Stage::Simulation)',
        'true',
    ),
    (
        'crates/core/src/capability.rs',
        'if machine != case.target.platform {',
        'if false {',
    ),
    (
        'crates/core/src/capability.rs',
        'if !known(requirement.subject) {',
        'if false {',
    ),
    (
        'crates/core/src/capability.rs',
        'Self::Hardware => matches!(evidence, Evidence::HardwareObserved),',
        'Self::Hardware => matches!(evidence, Evidence::HardwareObserved | Evidence::Built),',
    ),
    (
        'crates/core/src/capability.rs',
        'if spoken.count() > 1 {',
        'if false {',
    ),
    (
        'crates/core/src/capability.rs',
        'owner.is_some() && Capability::BASELINE.contains(&capability)',
        'false',
    ),
    (
        'crates/plan/src/lib.rs',
        'requests.sort_by_key(|r| r.holder);',
        '',
    ),
    (
        'crates/plan/src/lib.rs',
        'pinned.is_none_or(|p| p == f.node) && count',
        'count',
    ),
    (
        'crates/plan/src/lib.rs',
        'if count > free.0 || bytes > free.1 {',
        'if count > free.0 || bytes >= free.1 {',
    ),
    (
        'crates/plan/src/lib.rs',
        'reasons.len() <= MAX_REASONS',
        'true',
    ),
    (
        'crates/plan/src/lib.rs',
        'Some(last) if last.end == e.start && last.start < last.end && e.start < e.end => {',
        'Some(last) if false && last.end == e.start => {',
    ),
    (
        'crates/plan/src/lib.rs',
        '(Locality::Node(_), _) | (Locality::SingleNode, Some(_)) => 0,',
        '(Locality::Node(_), _) => 0, (Locality::SingleNode, Some(_)) => 1,',
    ),
    (
        'crates/plan/src/lib.rs',
        'if count > free.0 || bytes > free.1 {',
        'if false {',
    ),
    (
        'crates/plan/src/lib.rs',
        '.filter(|c| named.binary_search(&c.id).is_err())',
        '',
    ),
    (
        'crates/sim/src/lib.rs',
        'g.running = !broken;',
        'g.running = true;',
    ),
    (
        'crates/sim/src/lib.rs',
        'if holders.len() < 2 {',
        'if false {',
    ),
    (
        'crates/sim/src/lib.rs',
        '&& is.generation == was.generation',
        '',
    ),
    (
        'crates/sim/src/lib.rs',
        'if claims.clone().any(|c| c.cores().len() == cores.len()) {',
        'if false {',
    ),
    (
        'crates/ctl/src/main.rs',
        'file.scope[..3] == MODEL',
        'true',
    ),
    (
        'crates/ctl/src/main.rs',
        'if !known {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        '&& inventory.pci() == Completeness::Unknown',
        '&& false',
    ),
    (
        'crates/core/src/plan.rs',
        'if earlier.devices.binary_search(&device).is_ok() {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'if found.role != Role::Endpoint {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'if !owned && isolation {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'if counts || earlier_only {',
        'if counts {',
    ),
    (
        'crates/core/src/plan.rs',
        'if counts || earlier_only {',
        'if earlier_only {',
    ),
    (
        'crates/core/src/plan.rs',
        'if inventory.device(a).is_some_and(bridge) {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        '(c.wants.separate_power, DomainKind::Power),',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        '(c.wants.separate_failure, DomainKind::Failure),',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        'found.kind != wanted',
        'false',
    ),
    (
        'crates/core/src/domain.rs',
        'if !(device.bus < secondary && secondary <= subordinate) {',
        'if secondary > subordinate {',
    ),
    (
        'crates/core/src/domain.rs',
        'if let Some(bridge) = devices.iter().find(above) {',
        'if let Some(bridge) = devices.iter().find(above).filter(|_| false) {',
    ),
    (
        'crates/core/src/domain.rs',
        'Role::Bridge { subordinate: s, .. } => s <= subordinate,',
        'Role::Bridge { .. } => true,',
    ),
    (
        'crates/core/src/domain.rs',
        'if let Some(other) = devices.iter().find(tangled) {',
        'if let Some(other) = devices.iter().find(tangled).filter(|_| false) {',
    ),
    (
        'crates/core/src/domain.rs',
        '&& !(below && s < secondary || above && secondary < s)',
        '',
    ),
    (
        'crates/core/src/domain.rs',
        'if secondary <= device.bus && device.bus <= subordinate)',
        'if secondary == device.bus)',
    ),
    (
        'crates/core/src/domain.rs',
        'at.segment == device.segment\n',
        'true\n',
    ),
    (
        'crates/core/src/domain.rs',
        '|| d.class >= 1 << 24',
        '',
    ),
    (
        'crates/core/src/inventory.rs',
        '&& (here.is_none() || there.is_none() || here == there)',
        '&& here == there',
    ),
    (
        'crates/core/src/inventory.rs',
        '&& (here.is_none() || there.is_none() || here == there)',
        '',
    ),
    (
        'crates/core/src/inventory.rs',
        '&& d.address.segment == of.address.segment',
        '',
    ),
    (
        'crates/core/src/inventory.rs',
        '                        function: 0,\n',
        '',
    ),
    (
        'crates/core/src/inventory.rs',
        'let features = &features[..stated];',
        'let features = &features[..];',
    ),
    (
        'crates/core/src/inventory.rs',
        'if features.windows(2).any(|p| p[0].name == p[1].name) {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'if own {\n                    continue;',
        'if true {\n                    continue;',
    ),
    (
        'crates/core/src/capability.rs',
        'if contained != Known::Yes {',
        'if contained == Known::No {',
    ),
    (
        'crates/core/src/capability.rs',
        'if contained != Known::Yes {',
        'if contained == Known::Unknown {',
    ),
    (
        'crates/core/src/capability.rs',
        'dma.filter(|m| m.basis >= enough)',
        'dma.filter(|_| true)',
    ),
    (
        'crates/core/src/capability.rs',
        '(DomainKind::Interrupt, d.remapped)]',
        '(DomainKind::Interrupt, Known::Yes)]',
    ),
    (
        'crates/core/src/capability.rs',
        '[Self; 2] = [Self::DmaRemapping, Self::InterruptRemapping];',
        '[Self; 1] = [Self::DmaRemapping];',
    ),
    (
        'crates/core/src/domain.rs',
        'if !kind.applies_to(resource) ||',
        'if ',
    ),
    (
        'crates/core/src/domain.rs',
        '} else if !exists(resource) {',
        '} else if false {',
    ),
    (
        'crates/core/src/domain.rs',
        'if seen.domain == row.domain {',
        'if true {',
    ),
    (
        'crates/core/src/domain.rs',
        'rows[last].basis = seen.basis.max(row.basis);',
        'rows[last].basis = seen.basis.min(row.basis);',
    ),
    (
        'crates/core/src/domain.rs',
        'Some((kind, known, first)) if (kind, known) == (m.kind, label) => first,',
        'Some((_, known, first)) if known == label => first,',
    ),
    (
        'crates/core/src/domain.rs',
        'if row.domain == Domain::Unknown {',
        'if false {',
    ),
    (
        'crates/core/src/domain.rs',
        'pub const ISOLATION: [Self; 3] = [Self::Dma, Self::Interrupt, Self::Reset];',
        'pub const ISOLATION: [Self; 3] = [Self::Dma, Self::Interrupt, Self::Dma];',
    ),
    (
        'crates/core/src/canonical.rs',
        's.len() <= 80 &&',
        '',
    ),
    (
        'crates/core/src/canonical.rs',
        's.bytes().all(fine)',
        'true',
    ),
    (
        'crates/core/src/canonical.rs',
        'write!(out, " class {:06x} parent ", d.class)?;',
        'write!(out, " class 000000 parent ")?;',
    ),
    (
        'crates/core/src/canonical.rs',
        'writeln!(out, "inventory {inventory}")?;',
        'let _ = inventory;',
    ),
    (
        'crates/core/src/canonical.rs',
        'writeln!(out, "intent {intent}")?;',
        'let _ = intent;',
    ),
    (
        'crates/core/src/canonical.rs',
        'Some(p) if p.end == e.start => p.end = e.end,',
        '',
    ),
    (
        'crates/core/src/canonical.rs',
        'if wants.separate_failure {',
        'if false {',
    ),
    (
        'crates/core/src/capability.rs',
        'allowed.filter(|a| *a < found)',
        'allowed.filter(|a| *a <= found)',
    ),
    (
        'crates/core/src/capability.rs',
        '&& Capability::FOR_DEVICES.contains(&capability)',
        '&& false',
    ),
    (
        'crates/core/src/capability.rs',
        '(Self::Hardware, DomainKind::Reset) => Basis::Observed,',
        '',
    ),
    (
        'crates/core/src/capability.rs',
        '.filter(|b| *b < wanted)',
        '.filter(|_| false)',
    ),
    (
        'crates/plan/src/identity.rs',
        'requests.sort_by_key(|r| r.holder);',
        '',
    ),
    (
        'crates/plan/src/identity.rs',
        'if !target.chain(conditions).chain(roles).all(|n| is_label(n)) {',
        'if false {',
    ),
    (
        'crates/plan/src/identity.rs',
        'for e in join(&extents) {',
        'for e in &extents {',
    ),
    (
        'crates/plan/src/identity.rs',
        'for i in sorted(&self.images) {',
        'for i in sorted(&self.images[..0]) {',
    ),
    (
        'crates/plan/src/identity.rs',
        'for r in sorted(&self.requirements) {',
        'for r in self.requirements.clone() {',
    ),
    (
        'crates/plan/src/identity.rs',
        '("evidence", self.evidence),',
        '("evidence", self.policy),',
    ),
    (
        'crates/plan/src/lib.rs',
        'if !proven.is_empty() {',
        'if false {',
    ),
    (
        'crates/plan/src/lib.rs',
        'if cores > has.0 {',
        'if cores >= has.0 {',
    ),
    (
        'crates/plan/src/lib.rs',
        'if bytes > has.1 {',
        'if bytes >= has.1 {',
    ),
    (
        'crates/plan/src/lib.rs',
        'Locality::SingleNode => *pinned,',
        'Locality::SingleNode => Some(NodeId(0)),',
    ),
    (
        'crates/plan/src/lib.rs',
        'Some(_) => self.cores(kind) + self.cores(Some(CoreKind::Unknown)),',
        'Some(_) => self.cores(kind),',
    ),
    (
        'crates/plan/src/lib.rs',
        'if stuck(resource) && other.is_none_or(stuck) {',
        'if stuck(resource) {',
    ),
    (
        'crates/plan/src/lib.rs',
        'if stuck(resource) && other.is_none_or(stuck) {',
        'if true {',
    ),
    (
        'crates/plan/src/lib.rs',
        'if stuck(resource) && other.is_none_or(stuck) {',
        'if false {',
    ),
    (
        'crates/plan/src/lib.rs',
        '&& !self.free.iter().any(large)',
        '',
    ),
    (
        'crates/capture/src/lib.rs',
        'complete.then_some(top).ok_or(())',
        'Ok(top)',
    ),
    (
        'crates/capture/src/linux.rs',
        '.filter(|_| grouped)',
        '',
    ),
    (
        'crates/ctl/src/main.rs',
        'part && *now != then',
        'part && false',
    ),
    (
        'crates/capture/src/lib.rs',
        '.into_iter().rev().find(',
        '.into_iter().find(',
    ),
    (
        'crates/capture/src/lib.rs',
        '("function" | "bus", Ok(Some(bridge))) => {',
        '("bus", Ok(Some(bridge))) => {',
    ),
    (
        'crates/capture/src/lib.rs',
        '("function", Ok(None)) => Ok(Some((own, "inferred"))),',
        '("function", Ok(_)) => Ok(Some((own, "reported"))),',
    ),
    (
        'crates/capture/src/lib.rs',
        '("unknown", _) | ("yes", "unknown") => Ok(None),',
        '("unknown", _) => Ok(None), ("yes", "unknown") => Ok(Some((own.clone(), "reported"))),',
    ),
    (
        'crates/capture/src/lib.rs',
        'up(start).map(|s| (s, down(end)))',
        'Some((down(start), down(end)))',
    ),
    (
        'crates/capture/src/lib.rs',
        'up(end).map(|e| (down(start), e))',
        'Some((down(start), down(end)))',
    ),
    (
        'crates/capture/src/lib.rs',
        'if stated.contains(&(kind, member.as_str())) {',
        'if false {',
    ),
    (
        'crates/capture/src/lib.rs',
        '&& !fields.contains_key(name)',
        '',
    ),
    (
        'crates/capture/src/lib.rs',
        'let fits = package < 1 << 8 && die < 1 << 6 && core < 1 << 18;',
        'let fits = true;',
    ),
    (
        'crates/capture/src/linux.rs',
        'Some(0) => "none",',
        'Some(_) => "none",',
    ),
    (
        'crates/capture/src/linux.rs',
        '_ if !t.remapping => "no",',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        'None | Some(Some(false)) => "no",',
        'None => "no", Some(Some(false)) => "yes",',
    ),
    (
        'crates/capture/src/linux.rs',
        'None | Some(Some(false)) => "no",',
        'None => "yes", Some(Some(false)) => "no",',
    ),
    (
        'crates/capture/src/linux.rs',
        'Some(None) => "unknown",',
        'Some(None) => "yes",',
    ),
    (
        'crates/capture/src/linux.rs',
        '.filter(|n| present.contains(n)) {',
        '.filter(|_| true) {',
    ),
    (
        'crates/core/src/capability.rs',
        '_ if owned => Known::Yes,',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        '(false, true) => "unknown",',
        '(false, true) => "no",',
    ),
    (
        'crates/capture/src/linux.rs',
        'table.lost.insert(segment);',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        'lost.extend(strays.map(|(s, _)| s.segment));',
        'let _ = strays;',
    ),
    (
        'crates/capture/src/linux.rs',
        'let mut complete = sound && !names.is_empty();',
        'let mut complete = sound;',
    ),
    (
        'crates/capture/src/linux.rs',
        'let mut complete = sound && !names.is_empty();',
        'let mut complete = !names.is_empty();',
    ),
    (
        'crates/capture/src/linux.rs',
        '.filter(|w| function(w).is_some())',
        '.filter(|_| false)',
    ),
    (
        'crates/capture/src/linux.rs',
        'let o = &o.replace(\'-\', "_");',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        'for n in named.difference(&seen).filter(|n| !offline.contains(n)) {',
        'for n in named.difference(&seen).filter(|_| false) {',
    ),
    (
        'crates/capture/src/linux.rs',
        'below: buses.filter(|_| scope.subtree),',
        'below: buses,',
    ),
    (
        'crates/capture/src/linux.rs',
        'self.segment == f.segment\n            && (',
        'true\n            && (',
    ),
    (
        'crates/capture/src/linux.rs',
        'has("af_flr") || has("pm")',
        'has("af_flr") || has("pm") || has("acpi") || has("device_specific")',
    ),
    (
        'crates/capture/src/linux.rs',
        '} else if t.is_empty() {',
        '} else if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        '|| name.contains("E820")',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        '"off" | "forceoff" | "notsupported"',
        '"off" | "forceoff" | "notsupported" | "notimplemented"',
    ),
    (
        'crates/capture/src/linux.rs',
        '            _ => "unknown",\n        };\n        if let Some((secondary',
        '            _ => "root",\n        };\n        if let Some((secondary',
    ),
    (
        'crates/capture/src/lib.rs',
        'Ok(lines_known.then(||',
        'Ok(true.then(||',
    ),
    (
        'crates/capture/src/lib.rs',
        'Some(n) => Ok(Some((format!("group-{n}"), "reported"))),',
        'Some(_) => Ok(Some((format!("group-{}", get("dma-group")), "reported"))),',
    ),
    (
        'crates/ctl/src/format.rs',
        'remapped: known(remapped)?,',
        'remapped: known(remapped).map(|_| Known::Yes)?,',
    ),
    (
        'crates/ctl/src/main.rs',
        'if plan.claim(i.holder).is_none() {',
        'if false {',
    ),
    (
        'crates/ctl/src/main.rs',
        'if wanted.images[..at].iter().any(same) {',
        'if false {',
    ),
    (
        'crates/ctl/src/main.rs',
        'if twice ||',
        'if',
    ),
    (
        'crates/ctl/src/main.rs',
        'Some((_, found)) if *found == want => {}',
        'Some(_) if true => {}',
    ),
    (
        'crates/ctl/src/main.rs',
        'if found != file.inventory {',
        'if false {',
    ),
    (
        'crates/ctl/src/main.rs',
        'if found != Some(file.intent) {',
        'if false {',
    ),
    (
        'crates/ctl/src/main.rs',
        'reasons.push("E_PLAN_ALTERED".into());',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        'for other in before {',
        'for other in &before[..0] {',
    ),
    (
        'crates/core/src/plan.rs',
        'let before = if tidy { &[] } else { &c.memory[..at] };',
        'let before: &[Extent] = &[];',
    ),
    (
        'crates/core/src/plan.rs',
        'for earlier in &claims[..i] {\n            check_pair',
        'for earlier in &claims[i.saturating_sub(1)..i] {\n            check_pair',
    ),
    (
        'crates/core/src/plan.rs',
        'let to = c.cores.partition_point(|id| id <= high);',
        'let to = c.cores.partition_point(|id| id < high);',
    ),
    (
        'crates/core/src/plan.rs',
        'let from = c.cores.partition_point(|id| id < low);',
        'let from = c.cores.partition_point(|id| id <= low);',
    ),
    (
        'crates/core/src/plan.rs',
        'Known::Yes => meter.report(Finding::DeviceFirmwareDma { holder, device }),',
        'Known::Yes => {}',
    ),
    (
        'crates/core/src/plan.rs',
        'Known::Unknown => meter.report(Finding::DeviceFirmwareDmaUnknown { holder, device }),',
        'Known::Unknown => {}',
    ),
    (
        'crates/core/src/plan.rs',
        'check_peers(inventory, claims, meter);\n}',
        '}',
    ),
    (
        'crates/core/src/plan.rs',
        '|| self.cores.iter().any(runs)',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        'if separate && !matches!(holder, Holder::Partition(_)) {',
        'if false {',
    ),
    (
        'crates/core/src/plan.rs',
        'found.physical == Some(o.address) || o.physical == Some(device)',
        'found.physical == Some(o.address)',
    ),
    (
        'crates/core/src/plan.rs',
        'found.physical == Some(o.address) || o.physical == Some(device)',
        'o.physical == Some(device)',
    ),
    (
        'crates/core/src/plan.rs',
        'meter.passed().then_some(ValidatedPlan {',
        '(!meter.stopped() || true).then_some(ValidatedPlan {',
    ),
    (
        'crates/core/src/extent.rs',
        'memory.partition_point(|m| m.extent.end <= e.start)',
        'memory.partition_point(|m| m.extent.end <= e.start + 4096)',
    ),
    (
        'crates/core/src/extent.rs',
        'memory.partition_point(|m| m.extent.start < e.end)',
        'memory.partition_point(|m| m.extent.start + 4096 < e.end)',
    ),
    (
        'crates/core/src/extent.rs',
        'p[0].end <= p[1].start',
        'true',
    ),
    (
        'crates/core/src/budget.rs',
        'self.clean && !self.stopped',
        'self.clean',
    ),
    (
        'crates/core/src/budget.rs',
        'self.clean && !self.stopped',
        '!self.stopped',
    ),
    (
        'crates/core/src/budget.rs',
        'self.work = left.unwrap_or(0);',
        'self.work = left.unwrap_or(self.work);',
    ),
    (
        'crates/core/src/budget.rs',
        '(self.sink)(T::TRUNCATED);',
        '',
    ),
    (
        'crates/core/src/budget.rs',
        '(self.sink)(T::EXHAUSTED);',
        '',
    ),
    (
        'crates/core/src/budget.rs',
        '        if self.stopped {\n            return;\n        }\n',
        '',
    ),
    (
        'crates/core/src/capability.rs',
        'Support::Unknown => return meter.report(Refusal::Unknown { requirement, cause }),',
        'Support::Unknown => {}',
    ),
    (
        'crates/core/src/capability.rs',
        'Support::Unsupported => return meter.report(Refusal::Unsupported { requirement, cause }),',
        'Support::Unsupported => {}',
    ),
    (
        'crates/core/src/capability.rs',
        'Support::Conditional([]) => meter.report(Refusal::ConditionMissing { requirement, cause }),',
        'Support::Conditional([]) => {}',
    ),
    (
        'crates/core/src/capability.rs',
        'meter.report(Refusal::DevicesUnlisted);',
        '{}',
    ),
    (
        'crates/core/src/capability.rs',
        'Known::No => meter.report(Refusal::FeatureAbsent { feature }),',
        'Known::No => {}',
    ),
    (
        'crates/core/src/capability.rs',
        'Known::Unknown => meter.report(Refusal::FeatureUnknown { feature }),',
        'Known::Unknown => {}',
    ),
    (
        'crates/core/src/capability.rs',
        '(Origin::Laboratory, Level::Authenticated)',
        '(Origin::Laboratory, _)',
    ),
    # The level of a record has to follow what it holds.
    (
        'crates/core/src/provenance.rs',
        'Self::Direct => Level::Direct,',
        'Self::Direct => Level::Authenticated,',
    ),
    (
        'crates/core/src/provenance.rs',
        'Self::Authenticated(_) => Level::Authenticated,',
        'Self::Authenticated(_) => Level::Direct,',
    ),
    (
        'crates/core/src/capability.rs',
        '(Origin::Laboratory, Level::Authenticated)',
        '(_, Level::Authenticated)',
    ),
    (
        'crates/core/src/capability.rs',
        '(Origin::Model, Level::Direct)',
        '(Origin::Model, _)',
    ),
    (
        'crates/core/src/capability.rs',
        'let model = matches!(self, Self::Simulation)\n            && matches!',
        'let model = matches!',
    ),
    (
        'crates/core/src/capability.rs',
        'if p.applies != Applicability::ThisPlatform {',
        'if false {',
    ),
    (
        'crates/core/src/capability.rs',
        'if p.freshness != Freshness::Current {',
        'if p.freshness == Freshness::Stale {',
    ),
    (
        'crates/core/src/capability.rs',
        'if case.stage == Stage::Hardware {\n        if let Err(lacking)',
        'if false {\n        if let Err(lacking)',
    ),
    (
        'crates/core/src/capability.rs',
        'Err(what) => lacking = Some(lacking.map_or(what, |other| what.min(other))),',
        'Err(_) => return,',
    ),
    (
        'crates/core/src/capability.rs',
        'last.is_none_or(|l| *o > l)).min()',
        'last.is_none_or(|l| *o > l)).max()',
    ),
    (
        'crates/core/src/capability.rs',
        'write!(out, " integrity {}", p.integrity.name())?;',
        '',
    ),
    (
        'crates/core/src/capability.rs',
        'writeln!(out, "rules {rules}")?;',
        'let _ = rules;',
    ),
    (
        'crates/core/src/domain.rs',
        '&& p.physical.is_none()',
        '',
    ),
    (
        'crates/core/src/domain.rs',
        '&& p.virtuals > 0',
        '',
    ),
    (
        'crates/core/src/domain.rs',
        'p.address.segment == device.segment\n                    && p.role == Role::Endpoint',
        'p.address.segment == device.segment',
    ),
    (
        'crates/core/src/domain.rs',
        'if listed > enabled || listed < enabled && pci == Completeness::Complete {',
        'if listed > enabled {',
    ),
    (
        'crates/core/src/domain.rs',
        'if listed > enabled || listed < enabled && pci == Completeness::Complete {',
        'if listed != enabled {',
    ),
    (
        'crates/core/src/inventory.rs',
        'if count(CoreKind::Uniform) > 0 && special > 0 {',
        'if false {',
    ),
    (
        'crates/core/src/cache.rs',
        'if place(&p[0]) == place(&p[1]) && p[0].name != p[1].name {',
        'if false {',
    ),
    (
        'crates/core/src/cache.rs',
        'if f.bytes != row.bytes {',
        'if false {',
    ),
    (
        'crates/core/src/cache.rs',
        'if a != b {',
        'if false {',
    ),
    (
        'crates/core/src/cache.rs',
        '!exists(core) ||',
        '',
    ),
    (
        'crates/core/src/cache.rs',
        '|| row.bytes == 0',
        '',
    ),
    (
        'crates/core/src/cache.rs',
        'row.name = u64::from(f.core.0);',
        '',
    ),
    (
        'crates/core/src/canonical.rs',
        'write!(out, " virtual-of {physical}")?;',
        'let _ = physical;',
    ),
    (
        'crates/core/src/canonical.rs',
        'write!(out, " virtual-functions {}", d.virtuals)?;',
        '',
    ),
    (
        'crates/core/src/canonical.rs',
        'write!(out, " remapped {}", d.remapped)?;',
        '',
    ),
    (
        'crates/plan/src/identity.rs',
        'RULES.iter().chain(RULES_HERE)',
        'RULES_HERE.iter()',
    ),
    (
        'crates/plan/src/identity.rs',
        'RULES.iter().chain(RULES_HERE)',
        'RULES.iter().chain(&RULES_HERE[1..])',
    ),
    (
        'crates/plan/src/lib.rs',
        'if !budget.take(u64::try_from(steps).unwrap_or(u64::MAX)) {',
        'if false {',
    ),
    (
        'crates/capture/src/lib.rs',
        'if label.is_empty() || label.len() > 80 || !label.bytes().all(fits) {',
        'if false {',
    ),
    (
        'crates/capture/src/lib.rs',
        '_ => wrong.push(bad(r, "result")),',
        '_ => {}',
    ),
    (
        'crates/capture/src/linux.rs',
        '    undamaged(directory, version, &mut wrong);\n    let release',
        '    let release',
    ),
    (
        'crates/capture/src/linux.rs',
        'if !same {',
        'if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        '} else if !name.is_some_and(|n| listed.contains(n)) {',
        '} else if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        'if let Some(name) = names.find(|n| hiding.contains(n)) {',
        'if let Some(name) = names.find(|_| false) {',
    ),
    (
        'crates/capture/src/linux.rs',
        'if node_of.insert(n, node).is_some() {',
        'if node_of.insert(n, node).is_some() && false {',
    ),
    (
        'crates/capture/src/linux.rs',
        '|| !s.subtree && found.all(|o| o.buses.is_some())',
        '',
    ),
    (
        'crates/capture/src/linux.rs',
        'data[..16] != [0xff; 16]',
        'data[..2] != [0xff; 2]',
    ),
    (
        'crates/capture/src/linux.rs',
        'data[..16] != [0xff; 16]',
        'data.len() > 1',
    ),
    (
        'crates/capture/src/linux.rs',
        'for id in enabled.symmetric_difference(&ours).filter(news) {',
        'for id in ours.difference(&enabled).filter(news) {',
    ),
    (
        'crates/capture/src/linux.rs',
        'for id in enabled.symmetric_difference(&ours).filter(news) {',
        'for id in enabled.difference(&ours).filter(news) {',
    ),
    (
        'crates/capture/src/linux.rs',
        'if !inside {',
        'if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        'if kind == "System RAM" {\n                    firmware',
        'if true {\n                    firmware',
    ),
    (
        'crates/capture/src/linux.rs',
        '.and_then(|p| all.get(p)).unwrap_or(f);',
        '.and_then(|_| None).unwrap_or(f);',
    ),
    (
        'crates/capture/src/linux.rs',
        'let first = parts(&shared).and_then(|l| l.iter().map(|p| p.0).min());',
        'let first = parts(&shared).map(|_| n);',
    ),
    (
        "crates/tables/src/lib.rs",
        "    let entries = data[44..].chunks_exact(16);\n    if !entries.remainder().is_empty() {",
        "    let entries = data[44..].chunks_exact(16);\n    if false {",
    ),
    (
        'crates/capture/src/tables.rs',
        'p[0].segment != p[1].segment || p[0].last < p[1].first',
        'true',
    ),
    (
        'crates/capture/src/tables.rs',
        'sorted.sort_unstable();',
        '',
    ),
    (
        'crates/capture/src/tables.rs',
        'if from > at {',
        'if false {',
    ),
    (
        'crates/capture/src/tables.rs',
        'if at < end {',
        'if false {',
    ),
    (
        'crates/ctl/src/format.rs',
        'forged |= origin == Origin::Model;',
        '',
    ),
    (
        'crates/ctl/src/format.rs',
        '..Provenance::DECLARED',
        '..Provenance::MODEL',
    ),
    (
        'crates/ctl/src/main.rs',
        'if left.take(steps as u64) {',
        'if left.take(steps as u64) || true {',
    ),
    (
        'crates/ctl/src/main.rs',
        'file.scope[..3] == MODEL',
        'file.scope[0] == MODEL[0]',
    ),
    (
        'crates/ctl/src/assess.rs',
        'if all.insert(o) {',
        'if false && all.insert(o) {',
    ),
    (
        'crates/ctl/src/assess.rs',
        'None => false,',
        'None => continue,',
    ),
    (
        'crates/sim/src/lib.rs',
        'include_str!("lib.rs")',
        '""',
    ),
    (
        'crates/plan/src/identity.rs',
        '.chain(RULES_HERE)',
        '',
    ),
    (
        'crates/ctl/src/main.rs',
        'let last = reasons.pop().filter(|r| r.unfinished());',
        'let last = reasons.pop().filter(|_| false);',
    ),
    (
        'crates/ctl/src/main.rs',
        'Some(Err(findings)) => Err(findings),',
        '',
    ),
    (
        "crates/capture/src/tables.rs",
        "apic != everybody && ",
        "(apic != everybody || true) && ",
    ),
    (
        'crates/capture/src/linux.rs',
        '.filter(news)',
        '',
    ),
    (
        'crates/ctl/src/assess.rs',
        '!led || d.remapped != Known::Yes',
        '!led',
    ),
    (
        'crates/ctl/src/assess.rs',
        'users.iter().filter(|(_, h)| h.len() > 1)',
        'users.iter().filter(|_| false)',
    ),
    (
        'crates/core/src/finding.rs',
        'Self::BudgetExhausted => Category::BudgetExhausted,',
        'Self::BudgetExhausted => Category::BudgetExhausted,\n            Self::DomainSplit { .. } => Category::NoPlacementFound,',
    ),
    (
        'crates/digest/src/lib.rs',
        'rotate_right(7)',
        'rotate_right(8)',
    ),
    (
        'crates/digest/src/lib.rs',
        '0x428a2f98',
        '0x428a2f99',
    ),
    (
        'tools/heartbeat.py',
        'not (lost or duplicates or damaged or foreign or gaps)',
        'not (duplicates or damaged or foreign or gaps)',
    ),
    (
        'tools/heartbeat.py',
        'not (lost or duplicates or damaged or foreign or gaps)',
        'not (lost or damaged or foreign or gaps)',
    ),
    (
        'tools/heartbeat.py',
        'not (lost or duplicates or damaged or foreign or gaps)',
        'not (lost or duplicates or foreign or gaps)',
    ),
    (
        'tools/heartbeat.py',
        'not (lost or duplicates or damaged or foreign or gaps)',
        'not (lost or duplicates or damaged or gaps)',
    ),
    (
        'tools/heartbeat.py',
        'not (lost or duplicates or damaged or foreign or gaps)',
        'not (lost or duplicates or damaged or foreign)',
    ),
    (
        'tools/heartbeat.py',
        'not (late or overlap or stalls or unsure or short)',
        'not (overlap or stalls or unsure or short)',
    ),
    (
        'tools/heartbeat.py',
        'not (late or overlap or stalls or unsure or short)',
        'not (late or stalls or unsure or short)',
    ),
    (
        'tools/heartbeat.py',
        'not (late or overlap or stalls or unsure or short)',
        'not (late or overlap or unsure or short)',
    ),
    (
        'tools/heartbeat.py',
        'not (late or overlap or stalls or unsure or short)',
        'not (late or overlap or stalls or short)',
    ),
    (
        'tools/heartbeat.py',
        'not (late or overlap or stalls or unsure or short)',
        'not (late or overlap or stalls or unsure)',
    ),
    (
        'tools/heartbeat.py',
        'and waited <= args.start_within',
        '',
    ),
    (
        'tools/heartbeat.py',
        '(restarts, boots) == (args.expect_restarts, args.expect_reboots)',
        'restarts + boots == args.expect_restarts + args.expect_reboots',
    ),
    (
        'tools/heartbeat.py',
        '(switch if kind == "switch" else limit)',
        'max(switch, limit)',
    ),
    (
        'tools/heartbeat.py',
        'gap(last_new, clock(), "until-end")',
        'pass',
    ),
    (
        'tools/heartbeat.py',
        'crc != struct.pack("!I", zlib.crc32(body))',
        'False',
    ),
    (
        'tools/discover.sh',
        'umask 077\n',
        '',
    ),
    (
        'tools/discover.sh',
        'echo "capture did not finish" >"$out/problems.txt"',
        ': >"$out/problems.txt"',
    ),
    (
        'tools/discover.sh',
        '*/vpd | */rom |',
        '*/rom |',
    ),
    (
        'tools/discover.sh',
        '| *serial* |',
        '|',
    ),
    (
        'tools/discover.sh',
        '| */ppin)',
        ')',
    ),
    (
        'tools/discover.sh',
        "        --) break ;;\n        *) echo 'withheld' ;;",
        '        --) break ;;\n        *) echo "withheld:$option" ;;',
    ),
    (
        'tools/discover.sh',
        'grep -q "[\\"\']" "$root/proc/cmdline"',
        'false',
    ),
    (
        'tools/discover.sh',
        'anonymize "$out/links.txt" "$out/missing.txt" "$out/files/proc/interrupts"',
        'anonymize "$out/links.txt" "$out/missing.txt"',
    ),
    (
        'tools/discover.sh',
        'problem "memory addresses are hidden"',
        ':',
    ),
    (
        'tools/discover.sh',
        'problem "a kernel option can hide processors"',
        ':',
    ),
    (
        'tools/discover.sh',
        'problem "some processors are offline, so their place is unknown"',
        ':',
    ),
    (
        'tools/discover.sh',
        'if (i == 16) {',
        'if (0) {',
    ),
    (
        'tools/discover.sh',
        'if (n < 4096) print',
        'if (0) print',
    ),
    (
        'tools/discover.sh',
        '|| echo "PCI configuration could not be judged"',
        '',
    ),
    (
        'tools/discover.sh',
        'command -v "$tool" >/dev/null ||',
        'true ||',
    ),
    (
        'tools/discover.sh',
        '[ ! -e "$path" ] || problem "a file exists but could not be copied"',
        ':',
    ),
    (
        'crates/capture/src/linux.rs',
        'let same = inside\n            && plain',
        'let same = plain',
    ),
    (
        'crates/core/src/plan.rs',
        'if m.resource != resource {\n                return;',
        'if false {\n                return;',
    ),
    # Interrupt remapping sources, grouping and provenance of captures.
    (
        'crates/capture/src/linux.rs',
        '"device-isolation" => isolation = true,\n            _ => sound = false,',
        '"device-isolation" => isolation = true,\n            _ => {}',
    ),
    (
        'crates/capture/src/linux.rs',
        '.map_or("unclassified", |(_, class)| class)',
        '.map_or("device-isolation", |(_, class)| class)',
    ),
    (
        'crates/capture/src/linux.rs',
        'if given.isolation != ungrouped {',
        'if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        'let contradict = advertised == "no" && (detected == "yes" || active == "yes");',
        'let contradict = false;',
    ),
    (
        'crates/capture/src/linux.rs',
        '("yes", "yes") => "yes",',
        '("yes", _) => "yes",',
    ),
    (
        'crates/capture/src/linux.rs',
        'if exit_status != expected.0 || completeness != expected.1 {',
        'if false {',
    ),
    (
        'crates/capture/src/linux.rs',
        'Some("openpar-linux-capture 1") if options.legacy => 1,',
        'Some("openpar-linux-capture 1") if true => 1,',
    ),
    (
        'crates/capture/src/linux.rs',
        '("recorded", true) | ("unavailable", false) => {}',
        '_ if true => {}',
    ),
    (
        'crates/capture/src/linux.rs',
        '                if a == b {\n                    "yes"',
        '                if a == b || !a.is_empty() {\n                    "yes"',
    ),
    (
        'crates/ctl/src/assess.rs',
        '        found.other_platform = Some(platform.clone());',
        '',
    ),
    (
        'crates/ctl/src/assess.rs',
        '(true, false) => format!("outside, {}", r.over.join(", ")),',
        '(true, false) => String::from("within the limits that the profile states"),',
    ),
    (
        'crates/ctl/src/assess.rs',
        '1 => "blocked for every plan, 1 reason above".into(),',
        '',
    ),
    (
        'crates/ctl/src/assess.rs',
        'if i.feature("remapping-units-visible") == Known::No {',
        'if false {',
    ),
    (
        'tools/discover.sh',
        'if [ -s "$out/problems.txt" ]; then status=3 complete=problems; else status=0 complete=complete; fi',
        'status=0 complete=complete',
    ),
    (
        'tools/discover.sh',
        'take_boot >"$out/protected/boot-id" || rm -f "$out/protected/boot-id"',
        'take_boot >"$out/files/boot-id" || true',
    ),
    (
        "crates/core/src/layers.rs",
        "            report(Finding::FactUnqualifiable);",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "                report(Finding::OfflineListed { cpu });",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "if !offline.is_empty() && processors == Completeness::Complete {",
        "if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "        if facts.windows(2).any(|p| p[0].name == p[1].name) {",
        "        if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "        if !same {",
        "        if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "        !matches!(self.source, Source::Declared { .. })",
        "        true",
    ),
    (
        "crates/core/src/layers.rs",
        "            Self::RuntimeObservation => Component::Operational,",
        "            Self::RuntimeObservation => Component::Discovery,",
    ),
    (
        "crates/core/src/layers.rs",
        "            Self::FirmwareDescription => Component::Firmware,",
        "            Self::FirmwareDescription => Component::Topology,",
    ),
    (
        "crates/core/src/layers.rs",
        "                writeln!(out, \"processors {}\", completeness(layers.processors))?;",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "                    writeln!(out, \"device {} firmware-dma {}\", d.address, d.firmware_dma)?;",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "                    writeln!(out, \"device {} remapped {}\", d.address, d.remapped)?;",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "        _ if need.evidence == Evidence::RuntimeObservation && (yes || no) => Standing::OtherSystem,",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "    if need.evidence == Evidence::PhysicallyQualified {",
        "    if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "    needs.peek().is_some() && needs.all(",
        "    needs.all(",
    ),
    (
        "crates/core/src/layers.rs",
        "need.facts.contains(&f.name) && f.source.evidence() == Some(need.evidence);",
        "need.facts.contains(&f.name);",
    ),
    (
        "crates/core/src/layers.rs",
        "        .filter(|f| matches!(f.source, Source::Observed(_)));",
        "        .filter(|_| true);",
    ),
    (
        "crates/core/src/layers.rs",
        "        let kept = dedup(offline);",
        "        let kept = offline.len();",
    ),
    (
        "crates/core/src/layers.rs",
        "    of(Standing::Supports) && of(Standing::Contradicts)",
        "    false",
    ),
    (
        "crates/core/src/canonical.rs",
        "        if layered.is_none() {",
        "        if true {",
    ),
    (
        "crates/plan/src/identity.rs",
        "        writeln!(out, \"platform {}\", inventory.platform())?;",
        "",
    ),
    (
        "crates/plan/src/identity.rs",
        "        writeln!(out, \"discovery {discovery}\")",
        "        Ok(())",
    ),
    (
        "crates/plan/src/identity.rs",
        "                writeln!(f, \"construction {}\", l.construction.number())?;",
        "",
    ),
    (
        # The gate of the core.
        'crates/core/src/inventory.rs',
        '        if layers.processors() == Completeness::Unknown {\n            sink(Finding::ProcessorsIncomplete);',
        '        if false {\n            sink(Finding::ProcessorsIncomplete);',
    ),
    (
        "crates/ctl/src/main.rs",
        "        if found != before.construction() {",
        "        if false {",
    ),
    (
        "crates/ctl/src/format.rs",
        "                .filter(|(_, _, s)| !matches!(s, SourceFile::Declared { .. }))",
        "                .filter(|_| true)",
    ),
    (
        "crates/ctl/src/format.rs",
        "        Some(n) => Construction::numbered(n)\n",
        "        Some(n) => Construction::numbered(n).or(Some(Construction::Four))\n",
    ),
    (
        "crates/ctl/src/diff.rs",
        "    if device && without.pci == Completeness::Unknown {",
        "    if false {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "    } else if id.starts_with(\"fact:\")\n",
        "    } else if false && id.starts_with(\"fact:\")\n",
    ),
    (
        "crates/ctl/src/diff.rs",
        "let only_source = id.starts_with(\"fact:\") && state(p) == state(q);",
        "let only_source = false;",
    ),
    (
        "crates/ctl/src/diff.rs",
        "    } else if incomparable {",
        "    } else if false {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "    if a.construction != b.construction {",
        "    if false {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "            format!(\"domain:{}:{}\", field(1), field(3)),",
        "            format!(\"domain:{}\", field(1)),",
    ),
    (
        "crates/capture/src/lib.rs",
        "    (\"interrupt-remapping-active\", \"observed runtime-observation\"),",
        "    (\"interrupt-remapping-active\", \"observed hardware-advertisement\"),",
    ),
    (
        "crates/capture/src/lib.rs",
        "            if value != \"unknown\" {",
        "            if true {",
    ),
    (
        "crates/capture/src/lib.rs",
        "                    let _ = writeln!(out, \"offline {n}\");",
        "",
    ),
    (
        "crates/capture/src/linux.rs",
        "                    out.push_str(&p.settings());",
        "",
    ),
    (
        "crates/ctl/src/format.rs",
        "            layers.facts.dedup();",
        "",
    ),
    (
        "crates/core/src/layers.rs",
        "let known = discovery.partition_point(|s| s.1 != \"unknown\");",
        "let known = discovery.len();",
    ),
    (
        "crates/ctl/src/diff.rs",
        "(Some(p), None) if in_b.contains_key(id) => Item::Change {",
        "(Some(p), None) if false => Item::Change {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "|| id.starts_with(\"domain:\") && id.contains(\":core:\");",
        "|| false;",
    ),
    (
        # The gate of the core.
        'crates/core/src/capability.rs',
        '                meter.report(Refusal::FeatureOtherSystem { feature });',
        '',
    ),
    (
        "crates/tables/src/lib.rs",
        "    if !sums_to_zero(data) {",
        "    if false {",
    ),
    (
        "crates/tables/src/lib.rs",
        "            enabled: flags & 1 != 0,\n            online_capable: flags & 2 != 0,",
        "            enabled: true,\n            online_capable: flags & 2 != 0,",
    ),
    (
        "crates/tables/src/lib.rs",
        "        if w.first > w.last {",
        "        if false {",
    ),
    (
        "crates/tables/src/lib.rs",
        "                if base > limit {",
        "                if false {",
    ),
    (
        "crates/tables/src/lib.rs",
        "    if !sums_to_zero(all) {",
        "    if false {",
    ),
    (
        "crates/tables/src/lib.rs",
        "        if length < 8 || length % 2 != 0 {",
        "        if false {",
    ),
    (
        "crates/probe/src/discover.rs",
        "    matches!(kind, 1..=4 | 7)",
        "    matches!(kind, 7)",
    ),
    (
        "crates/probe/src/discover.rs",
        "&& pci.errors == 0",
        "",
    ),
    (
        "crates/probe/src/discover.rs",
        ".map_or(0, |at| at + 1);",
        ".map_or(body.len(), |_| body.len());",
    ),
    (
        "crates/probe/src/discover.rs",
        "        (None, None) if complete => {",
        "        (None, None) => {",
    ),
    (
        "crates/probe/src/discover.rs",
        "match (dmar_read && !steps_unresolved, held) {",
        "match (dmar_read, held) {",
    ),
    (
        "crates/probe/src/discover.rs",
        "Ok(()) if bsp.is_none() || listed_bsp => enumerated = true,",
        "Ok(()) => enumerated = true,",
    ),
    (
        "crates/capture/src/lib.rs",
        "r.fields[\"setting\"] == \"completeness\" && r.fields[\"value\"] == \"truncated\"",
        "false",
    ),
    (
        "crates/ctl/src/diff.rs",
        "        if ![\"observed\", \"declared\"].contains(state) {",
        "        if false {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "&& still_there(id, without)",
        "&& false",
    ),
    (
        "crates/ctl/src/diff.rs",
        "if (p == \"unknown\" || q == \"unknown\") && id.starts_with(\"device:\") =>",
        "if false =>",
    ),
    (
        "crates/core/src/layers.rs",
        "            if !ENVIRONMENTS.contains(value) {",
        "            if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "} else if *value == \"uefi\" && discovery.iter().any(|s| s.0 == Setting::Kernel) {",
        "} else if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "        if coverage.windows(2).any(|p| p[0].0 == p[1].0) {",
        "        if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "            (Known::Yes, Known::Yes) => Known::Yes,",
        "            (Known::Yes, _) => Known::Yes,",
    ),
    (
        "crates/core/src/layers.rs",
        "        Some(f) if f.source == Source::Observed(about) => f.state,",
        "        Some(f) => f.state,",
    ),
    (
        "crates/core/src/layers.rs",
        "        if contradicted {",
        "        if false {",
    ),
    (
        # The gate of the core.
        'crates/core/src/capability.rs',
        '                meter.report(Refusal::FeatureUnderived { feature });',
        '',
    ),
    (
        # The gate of the core.
        'crates/core/src/inventory.rs',
        '        for aspect in Aspect::PLACEMENT {',
        '        for aspect in Aspect::PLACEMENT.into_iter().filter(|_| false) {',
    ),
    (
        "crates/probe/src/discover.rs",
        "    if obs.configuration_truncated {",
        "    if false {",
    ),
    (
        "crates/probe/src/discover.rs",
        "                        if s.kind == 2 {",
        "                        if false {",
    ),
    (
        "crates/probe/src/discover.rs",
        "                    if read.is_err() {",
        "                    if false {",
    ),
    (
        "crates/probe/src/discover.rs",
        "                    if !named {",
        "                    if false {",
    ),
    (
        "crates/probe/src/discover.rs",
        "                    limited = true;",
        "",
    ),
    (
        "crates/capture/src/lib.rs",
        "let all = if of(\"offline\").next().is_some() || partial {",
        "let all = if of(\"offline\").next().is_some() {",
    ),
    (
        "crates/ctl/src/diff.rs",
        "        \"cpu\" | \"cpu-die\" => \"core-topology\",",
        "        \"cpu-none\" => \"core-topology\",",
    ),
    (
        "crates/ctl/src/diff.rs",
        "        \"cpu\" | \"offline\" | \"cpu-die\" | \"numbering\" => \"processor-enumeration\",\n        \"node\" => \"numa\",",
        "        \"cpu\" | \"offline\" | \"cpu-die\" | \"numbering\" => \"processor-enumeration\",",
    ),
    (
        "crates/probe/src/discover.rs",
        "                (true, true) => \"incomplete\",\n                (false, _) => \"derived\",",
        "                (true, true) => \"observed\",\n                (false, _) => \"derived\",",
    ),
    (
        "crates/capture/src/linux.rs",
        "                (true, true) => \"incomplete\",\n                (true, false) => \"observed\",",
        "                (true, true) => \"observed\",\n                (true, false) => \"observed\",",
    ),
    # Canonical topology (construction 4).
    (
        "crates/core/src/layers.rs",
        "        let fine = named(c.core.0, |m| m.core.0)\n            && named(c.socket.0, |m| m.socket.0)",
        "        let fine = named(c.socket.0, |m| m.socket.0)",
    ),
    (
        "crates/core/src/layers.rs",
        "            && named(c.socket.0, |m| m.socket.0)\n",
        "\n",
    ),
    (
        "crates/core/src/layers.rs",
        "            && place(CpuId(c.core.0)).is_some_and(|k| k.die == p.die)\n",
        "\n",
    ),
    (
        "crates/core/src/layers.rs",
        "            && cpu(p.die).is_some_and(|d| d.socket == c.socket);",
        ";",
    ),
    (
        "crates/core/src/layers.rs",
        "            && c.id >= p.die\n",
        "\n",
    ),
    (
        "crates/core/src/layers.rs",
        "                if a.0 == b.0 && a.1 != b.1 {",
        "                if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "                if a.1 == b.1 && a.0 != b.0 {",
        "                if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "        if number(&w[0]).is_some() && number(&w[0]) == number(&w[1]) {",
        "        if false {",
    ),
    (
        "crates/core/src/layers.rs",
        "    for p in places.iter().filter(|p| cpu(p.cpu).is_none()) {",
        "    for p in places.iter().filter(|_| false) {",
    ),
    (
        "crates/core/src/layers.rs",
        "                Construction::Four => places\n                    .iter()\n                    .any(|p| p.numbering.and_then(|n| n.number) == Some(cpu.0)),",
        "                Construction::Four => false,",
    ),
    (
        "crates/core/src/layers.rs",
        "        let construction = layers.construction.number();\n        writeln!(out, \"openpar-identity {construction} {}\", component.name())?;",
        "        writeln!(out, \"openpar-identity 3 {}\", component.name())?;",
    ),
    (
        "crates/core/src/layers.rs",
        "                for p in layers.places {\n                    writeln!(out, \"cpu-die {} {}\", p.cpu, p.die)?;\n                }\n                for m in self.memory() {",
        "                for m in self.memory() {",
    ),
    (
        "crates/core/src/layers.rs",
        "                for p in layers.places {\n                    numbering(out, p)?;\n                }\n                for p in layers.problems {",
        "                for p in layers.problems {",
    ),
    (
        "crates/capture/src/lib.rs",
        "            least(names.core.entry((p, d, c)).or_insert(id));",
        "            least(names.core.entry((p, 0, c)).or_insert(id));",
    ),
    (
        "crates/capture/src/lib.rs",
        "            least(names.die.entry((p, d)).or_insert(id));",
        "            least(names.die.entry((p, 0)).or_insert(id));",
    ),
    (
        "crates/capture/src/lib.rs",
        "        let socket = if canonical { names.package[&p] } else { p };",
        "        let socket = p;",
    ),
    (
        "crates/capture/src/lib.rs",
        "            let least = |name: &mut u64| *name = (*name).min(id);",
        "            let least = |name: &mut u64| *name = (*name).max(id);",
    ),
    (
        "crates/plan/src/identity.rs",
        "        let construction = layers.construction().number();\n        writeln!(out, \"openpar-identity {construction} inventory\")?;",
        "        writeln!(out, \"openpar-identity 3 inventory\")?;",
    ),
    (
        "crates/ctl/src/diff.rs",
        "                    if a_side.construction >= 4\n",
        "                    if a_side.construction >= 5\n",
    ),
    (
        "crates/ctl/src/main.rs",
        "        Ok(layers.map_or(2, |l| l.construction().number()))",
        "        Ok(layers.map_or(2, |_| 4))",
    ),
    # Firmware hardening.
    (
        "crates/probe/src/discover.rs",
        "            0xffff if function == 0 => break,",
        "            0xffff if function == 0 => continue,",
    ),
    (
        "crates/probe/src/discover.rs",
        "            0x0000 | 0x0001 => {\n                errors += 1;",
        "            0x0000 => {\n                errors += 1;",
    ),
    (
        "crates/probe/src/discover.rs",
        "        ) else {\n            errors += 1;\n            if function == 0 {\n                break;\n            }\n            continue;\n        };\n        let kind",
        "        ) else {\n            errors += 1;\n            continue;\n        };\n        let kind",
    ),
    (
        "crates/probe/src/discover.rs",
        "        if kind > 2 {",
        "        if kind > 0x7f {",
    ),
    (
        "crates/probe/src/discover.rs",
        "        let bridge = kind == 1 || kind == 2;",
        "        let bridge = kind == 1;",
    ),
    (
        "crates/probe/src/discover.rs",
        "        self.header == 1 || self.header == 2",
        "        self.header == 1",
    ),
    (
        "crates/probe/src/discover.rs",
        "        .any(|r| r.segment == segment && r.first <= last && first <= r.last)",
        "        .any(|r| r.segment == segment && r.first == first)",
    ),
    (
        "crates/probe/src/discover.rs",
        "                    if found.is_some() {\n                        return None;\n                    }",
        "",
    ),
    (
        "crates/probe/src/discover.rs",
        "    // No end tag within what was read: the list may go on.\n    None",
        "    found",
    ),
    (
        "crates/probe/src/discover.rs",
        "    let _ = writeln!(head, \"length bytes={}\", out.len());",
        "",
    ),
    (
        "crates/probe/src/discover.rs",
        "            let die = die.map_or(0, |(low, high)| part(*apic, low, high));",
        "            let die = 0;",
    ),
    (
        "crates/probe/src/discover.rs",
        "                \"cpu id={apic} package={pkg} die={die} core={core} node={node} kind={kind} number={i}\"",
        "                \"cpu id={i} package={pkg} die={die} core={core} node={node} kind={kind} number={i}\"",
    ),
    (
        "crates/capture/src/lib.rs",
        "    head.ends_with('\\n')\n        && rest",
        "    rest",
    ),
    (
        "crates/capture/src/lib.rs",
        "            l.starts_with(\"x-\")\n                || l.starts_with(\"discovery setting=artifact value=\") && l.split(' ').count() == 3",
        "            !l.is_empty()",
    ),
    (
        "crates/ctl/src/assess.rs",
        "    for f in facts.iter().filter(|f| f.state == Known::No) {",
        "    for f in facts.iter().filter(|f| f.state == Known::No && f.source == Source::Derived) {",
    ),
    # The lifecycle models (crates/native-model): each fault breaks one invariant or
    # one rule of the model that a test has to notice.
    (
        'crates/native-model/src/mapping.rs',
        '            if (HOLE.start..HOLE.end).contains(&guest) {',
        '            if false {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '                len = len.min(HOLE.start - guest);',
        '',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '            if end > GUEST_LIMIT {',
        '            if false {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '                    Translation::Host(m.host.start + (guest - m.guest))',
        '                    Translation::Host(m.host.start)',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '        let at = self.maps.partition_point(|m| m.guest_end() <= guest);',
        '        let at = self.maps.partition_point(|m| m.guest_end() < guest);',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '            Some(m) if m.guest <= guest => {',
        '            Some(m) => {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '                if m.access.allows(want) {',
        '                if true {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '        want.0 & !self.0 == 0 && want.0 & !7 == 0',
        '        want.0 & !self.0 == 0',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '    if n > out.len() {',
        '    if false {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '    matches!(holder, Holder::Partition(_))',
        '    true',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '        if self.devices.binary_search(&device).is_ok() {',
        '        if true {',
    ),
    (
        'crates/native-model/src/mapping.rs',
        '    pub const DEVICE: Self = Self(3);',
        '    pub const DEVICE: Self = Self(7);',
    ),
    (
        'crates/native-model/src/exit.rs',
        '        EXCEPTION if raw.detail == MACHINE_CHECK_VECTOR => Exit::MachineCheck {',
        '        EXCEPTION if false => Exit::MachineCheck {',
    ),
    (
        'crates/native-model/src/exit.rs',
        '    if raw.reason & 0x7fff_0000 != 0 {',
        '    if false {',
    ),
    (
        'crates/native-model/src/exit.rs',
        '    if raw.reason & ENTRY_FAILED != 0 {',
        '    if false {',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            Translation::Host(_) => Fail(Cause::MachineCheck { address }),',
        '            Translation::Host(_) => Platform(Cause::MachineCheckUnattributed { address }),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            Translation::Unmapped | Translation::Denied => Fail(Cause::OutsideMemory { address }),',
        '            Translation::Unmapped | Translation::Denied => Resume,',
    ),
    (
        'crates/native-model/src/exit.rs',
        '        Exit::TripleFault => Fail(Cause::TripleFault),',
        '        Exit::TripleFault => Resume,',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            (MsrPolicy::PassThrough | MsrPolicy::Emulate, _) => Emulate(Device::Msr),',
        '            (MsrPolicy::PassThrough | MsrPolicy::Emulate | MsrPolicy::Deny, _) => Emulate(Device::Msr),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '        Err(_) => MsrPolicy::Deny,',
        '        Err(_) => MsrPolicy::Emulate,',
    ),
    (
        'crates/native-model/src/exit.rs',
        '    (0x610, MsrScope::Package, MsrPolicy::Deny), // package power limit',
        '    (0x610, MsrScope::Package, MsrPolicy::PassThrough), // package power limit',
    ),
    (
        'crates/native-model/src/exit.rs',
        '        port::RESET if write && RESET_VALUES.contains(&value) => Request(GuestRequest::Reboot),',
        '        port::RESET if RESET_VALUES.contains(&value) => Request(GuestRequest::Reboot),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            _ => Inject(GuestFault::InvalidOpcode),',
        '            _ => Request(GuestRequest::Reboot),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '        Exit::Unknown { reason } => Fail(Cause::Unhandled { reason }),',
        '        Exit::Unknown { .. } => Resume,',
    ),
    (
        'crates/native-model/src/scope.rs',
        '            Domain::Unknown | Domain::Unisolated | Domain::Label(_)\n        ) {',
        '            Domain::Unknown | Domain::Unisolated | Domain::Label(_)\n        ) && false {',
    ),
    (
        'crates/native-model/src/scope.rs',
        '                None if matches!(m.resource, Resource::Node(_)) => {}',
        '                None => {}',
    ),
    (
        'crates/native-model/src/scope.rs',
        '                    Some(p) => parts = parts.with(p),',
        '                    Some(_) => {}',
    ),
    (
        'crates/native-model/src/scope.rs',
        '            || matches!(kind, DomainKind::Power | DomainKind::Failure);',
        '            || true;',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if a.plan != plan || a.boot != boot {',
        '        if a.plan != plan {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if now > a.until {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            if last == a {',
        '            if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            if a.nonce <= last.nonce {',
        '            if a.nonce < last.nonce {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if p.phase == Phase::Quarantined {\n            return Response::Refused(Quarantined);',
        '        if false {\n            return Response::Refused(Quarantined);',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if a.version != p.version {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if p.op.is_some() {\n            return Response::Refused(Busy);\n        }',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if p.phase != kind.from() {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        p.last = Some(a);',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                if !(platform && p.live && clear) {',
        '                if !(p.live && clear) {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                if !(platform && p.live && clear) {',
        '                if !(platform && clear) {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            Quiesce => p.running = false,',
        '            Quiesce => {}',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            Scrub => p.memory = 0,',
        '            Scrub => {}',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            Observe => p.uncertain = 0,',
        '            Observe => {}',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                p.epoch = p.epoch.wrapping_add(1);',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            p.phase = op.kind.to();',
        '            p.phase = op.kind.from();',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if step == Revalidate {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        p.uncertain |= step.touches();',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if op.kind == Kind::Recover {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            Scope::Parts(p) if p.is_empty() || p.0 & !known != 0 => Scope::Platform,',
        '            Scope::Parts(p) if p.is_empty() => Scope::Platform,',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            if parts.has(Part(i)) {',
        '            if true {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                self.platform = false;',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        // Reported again: never silently (docs/specifications/partition-operations.md).\n        sink(Event::Quarantined { part });',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '    p.op = None;\n    p.running = false;\n    p.uncertain |= uncertain & ALL;',
        '    p.op = None;\n    p.uncertain |= uncertain & ALL;',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            p.progress = p.progress.wrapping_add(1);',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if !p.running {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                if p.op.is_some() {\n                    return Response::Refused(Refusal::Busy);\n                }',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                    sink(Event::Defect { part });',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                self.fault(Scope::Platform, 0, work, sink);',
        '',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                Some(p) if p.running => {',
        '                Some(p) => {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                    p.live = matches;',
        '                    p.live = true;',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '                self.endpoint = up;',
        '                self.endpoint = true;',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if !self.endpoint {',
        '        if false {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '        if n == 0 || n > N || n > 16 {',
        '        if n == 0 || n > N {',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '            .is_some_and(|q| usize::from(op.step) <= q)',
        '            .is_some_and(|q| usize::from(op.step) < q)',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        'const RESTART: [Step; 6] = [Revalidate, Quiesce, ResetDevices, Scrub, Load, Launch];',
        'const RESTART: [Step; 5] = [Revalidate, Quiesce, ResetDevices, Load, Launch];',
    ),
    (
        'crates/native-model/src/lifecycle.rs',
        '    p.op = Some(InFlight { kind, step: 0 });\n    p.version = p.version.wrapping_add(1);',
        '    p.op = Some(InFlight { kind, step: 0 });',
    ),
    (
        'crates/native-model/src/reference.rs',
        '    if a.version != p.version {',
        '    if false {',
    ),
    (
        'crates/native-model/src/reference.rs',
        '        Step::Observe => p.uncertain = 0,',
        '        Step::Observe => {}',
    ),
    (
        'crates/native-model/src/demo.rs',
        '    let blind = targets.iter().any(|t| t.samples_recorded < t.samples_due);',
        '    let blind = false;',
    ),
    (
        'crates/native-model/src/demo.rs',
        '    } else if blind || targets.is_empty() || n < 2 {',
        '    } else if blind || targets.is_empty() {',
    ),
    (
        'crates/native-model/src/system.rs',
        '        if self.items[self.next].is_some() {',
        '        if false {',
    ),
    (
        'crates/native-model/src/system.rs',
        '            Some(ring) => ring.push(e),',
        '            Some(_) => self.platform.push(e),',
    ),
    (
        'crates/native-model/src/system.rs',
        '            if needed > rest.len() {',
        '            if false {',
    ),
    # crates/native-model: asynchronous progress, failure
    # classes, the handover contract.
    (
        'crates/native-model/src/progress.rs',
        '    if now <= op.deadline {',
        '    if true {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        Step::Quiesce | Step::Launch => CORES | MEMORY,',
        '        Step::Quiesce | Step::Launch => CORES,',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        let Some(op) = p.op.filter(|op| op.id == id) else {',
        '        let Some(op) = p.op else {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if step != op.step {',
        '        if step < op.step {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            deadline: now.wrapping_add(STEP_BUDGET),\n            ..op',
        '            ..op',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        self.evidence = None;\n',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        self.platform = false;\n        // Whatever was observed',
        '        // Whatever was observed',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            Containment::Partitions(Parts(bits)) if bits != 0 && bits & !known == 0 => {',
        '            Containment::Partitions(Parts(bits)) => {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            class => self.escalate(class, uncertain, work, sink),',
        '            _class => {}',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        sink(Event::Contained { part });\n        fail(p, part, 0, sink);',
        '        sink(Event::Contained { part });',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        p.contain_last = Some(nonce);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if self.platform {\n                    return Response::Refused(Refusal::WrongPhase);',
        '                if false {\n                    return Response::Refused(Refusal::WrongPhase);',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                    None => return Response::Refused(Refusal::Revalidation),',
        '                    None => {}',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                self.platform = true;\n                sink(Event::PlatformRecovered);',
        '                sink(Event::PlatformRecovered);',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if !self.revalidates(&p, kind) {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        self.platform && p.live && (p.uncertain == 0 || kind == Kind::Recover)',
        '        p.live && (p.uncertain == 0 || kind == Kind::Recover)',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if !(platform && p.live && p.uncertain == 0) {',
        '                if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            Input::Run(part) => match self.get(part) {\n                Some(p) if p.running => {',
        '            Input::Run(part) => match self.get(part) {\n                Some(p) => {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '    p.uncertain |= uncertain;\n',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '    if kind == Kind::Recover {\n        p.phase = Phase::Quarantined;',
        '    if false {\n        p.phase = Phase::Quarantined;',
    ),
    (
        'crates/native-model/src/progress.rs',
        '    if p.phase == Phase::Quarantined {\n        sink(Event::Quarantined { part });',
        '    if false {\n        sink(Event::Quarantined { part });',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                p.epoch = p.epoch.wrapping_add(1);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '    p.next_id = p.next_id.wrapping_add(1);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            Input::Write { part, value } => match self.get(part) {\n                Some(p) if p.running => {',
        '            Input::Write { part, value } => match self.get(part) {\n                Some(p) => {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if last.is_some_and(|l| o.nonce <= l) {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if self.fresh && self.now > o.until {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if o.plan != self.plan || o.boot != self.boot {',
        '        if o.plan != self.plan {',
    ),
    (
        'crates/native-model/src/progress_reference.rs',
        '    s.evidence = None;\n',
        '',
    ),
    (
        'crates/native-model/src/scope.rs',
        '        Some(own @ Holder::Partition(_)) => own,\n        Some(Holder::Monitor) => return MonitorIntegrity,',
        '        Some(own @ Holder::Partition(_)) => own,\n        Some(Holder::Monitor) => return Unknown,',
    ),
    (
        'crates/native-model/src/scope.rs',
        '                Some(Holder::Monitor) => MonitorIntegrity,',
        '                Some(Holder::Monitor) => Unknown,',
    ),
    (
        'crates/native-model/src/scope.rs',
        '                Some(Holder::Monitor) => return MonitorIntegrity,\n                // A held resource',
        '                Some(Holder::Monitor) => return Unknown,\n                // A held resource',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            reason::MSR_LOADING => Platform(Cause::MonitorIntegrity { reason }),',
        '            reason::MSR_LOADING => Fail(Cause::EntryFailed { reason }),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            _ => Platform(Cause::EntryUnknown { reason }),',
        '            _ => Fail(Cause::EntryFailed { reason }),',
    ),
    (
        'crates/native-model/src/exit.rs',
        '            Cause::MachineCheckUnattributed { .. } => Containment::Platform,',
        '            Cause::MachineCheckUnattributed { .. } => Containment::Unknown,',
    ),
    (
        'crates/native-model/src/handover.rs',
        '    if openpar_digest::Digest::of(&bytes[..body]).0[..] != bytes[body..] {',
        '    if false {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '    if (b.plan, b.boot) != (plan, boot) {',
        '    if false {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '        if w[0].0 == w[1].0 {',
        '        if false {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '                return Err(ScopeIncomplete);',
        '                continue;',
    ),
    (
        'crates/native-model/src/handover.rs',
        '                (None, Containment::Partitions(_)) => false,',
        '                (None, Containment::Partitions(_)) => true,',
    ),
    (
        'crates/native-model/src/handover.rs',
        '                    parts.has(p) && u32::from(parts.0) >> partitions == 0',
        '                    u32::from(parts.0) >> partitions == 0',
    ),
    (
        'crates/native-model/src/handover.rs',
        '    if held != b.scope.len() {',
        '    if false {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '        if h.part != Some(Part(i as u8)) || h.cores == 0 || h.extents == 0 {',
        '        if h.cores == 0 || h.extents == 0 {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '    if r.at != body {',
        '    if false {',
    ),
    (
        'crates/native-model/src/handover.rs',
        '        (Stage::Runtime, Partition(p), Withdrawn(q)) => p == q,',
        '        (Stage::Runtime, Partition(_), Withdrawn(_)) => true,',
    ),
    (
        'crates/native-model/src/handover.rs',
        '    b.scope.sort_by_key(|e| e.0);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if p.next_id == u32::MAX || launches(kind) && p.epoch == u32::MAX {\n            return Response::Refused(Exhausted);',
        '        if launches(kind) && p.epoch == u32::MAX {\n            return Response::Refused(Exhausted);',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if p.next_id == u32::MAX || launches(kind) && p.epoch == u32::MAX {\n                    return Response::Refused(Refusal::Exhausted);',
        '                if launches(kind) && p.epoch == u32::MAX {\n                    return Response::Refused(Refusal::Exhausted);',
    ),
    # Authorities (docs/specifications/authorities.md) and the bootstrap contract.
    (
        'crates/native-model/src/progress.rs',
        '        if a.sequencer != self.sequencer {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if o.sequencer != self.sequencer {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if !self.fresh {\n            return Response::Refused(NoFreshness);',
        '        if false {\n            return Response::Refused(NoFreshness);',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if needs_freshness && !self.fresh {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        if a.nonce <= p.floor {',
        '        if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            return Response::Refused(if a.nonce > used { Revoked } else { Replayed });',
        '            return Response::Refused(Replayed);',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            p.floor = a.nonce;\n',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                self.parts[usize::from(part.0)].floor = o.nonce;',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if p.epoch != epoch {',
        '                if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        self.failure_epoch = self.failure_epoch.saturating_add(1);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if failure_epoch != self.failure_epoch {',
        '                if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                    Some(e) if e != evidence => return Response::Refused(Refusal::WrongEvidence),',
        '                    Some(e) if e != evidence && false => return Response::Refused(Refusal::WrongEvidence),',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if self.failure_epoch == u32::MAX {',
        '                if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                } else if self.now >= CLOCK_LIMIT {',
        '                } else if false {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                if !self.fresh {\n                    Response::Ignored',
        '                if false {\n                    Response::Ignored',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                    give_up(p, Part(i), op.kind, unconfirmed(step), sink);',
        '',
    ),
    (
        'crates/native-model/src/progress.rs',
        '    !matches!(kind, Kind::Stop | Kind::Shutdown)',
        '    true',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if text.trim_start().starts_with("openpar-admission") {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if values[0] != "emulation-only" {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if values[1] != "none" {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if values[2] != "qemu-ovmf" {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if phase == Phase::N1B && monitor_kind != MonitorKind::Inert {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '        (MonitorKind::Inert, true) => Ok(Entry::NeverEnter),',
        '        (MonitorKind::Inert, true) => Ok(Entry::Enter),',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if Digest::of(image) != manifest.monitor {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '        .filter(|s| values[5] == s.to_string())\n',
        '',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if lines.next() != Some("") || lines.next().is_some() {',
        '    if false {',
    ),
    # The boot stage's safe logic and the device-free input encodings.
    (
        'crates/boot-stage/src/lib.rs',
        '    let emulated = hv.is_some_and(|h| EMULATORS.iter().any(|e| **e == h));',
        '    let emulated = true;',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if !(emulated && vendor.starts_with(OVMF_VENDOR)) {',
        '    if !emulated {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if Digest::of(&inventory_bytes) != manifest.inventory {',
        '    if false {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if Digest::of(&plan_bytes) != manifest.plan {',
        '    if false {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if found != listed {',
        '    if false {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '        if !merged.iter().any(|&(a, b)| a <= s && e <= b) {',
        '        if !merged.iter().any(|&(a, _)| a <= s) {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if all.windows(2).any(|w| w[1].0 < w[0].1) {',
        '    if false {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    matches!(kind, 1 | 2 | 3 | 4 | 7)',
        '    matches!(kind, 1..=10)',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            let ok = matches!(r.kind, 0..=7 | 9 | 10);',
        '            let ok = true;',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if stride < 40 || raw.len() % stride != 0 {',
        '    if stride < 40 {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            apic,\n            enabled: true,',
        '            apic,\n            enabled: _,',
    ),
    (
        'crates/native-model/src/bundle.rs',
        '            return Err(BundleError::TooLong);',
        '            return Ok(n);',
    ),
    (
        'crates/native-model/src/bundle.rs',
        '        if self.at == self.b.len() {',
        '        if true {',
    ),
    (
        'crates/native-model/src/bundle.rs',
        '    if r.take(8)? != INVENTORY_MAGIC {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bundle.rs',
        '    if r.take(8)? != PLAN_MAGIC {',
        '    if false {',
    ),
    (
        'crates/native-model/src/bundle.rs',
        '    match p.validate(&inv, &mut scratch, &mut |f| note(f.code())) {',
        '    match p.validate(&inv, &mut scratch, &mut |_| {}) {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    } else if attempt < ATTEMPTS {',
        '    } else if attempt <= ATTEMPTS {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if succeeded {\n        Next::Halt(Terminal::Exited)',
        '    if succeeded {\n        Next::Retry',
    ),
    (
        'crates/native-model/src/progress.rs',
        'if let Some(r) = self.order_refusal(&o, last, !self.emergency) {',
        'if let Some(r) = self.order_refusal(&o, last, false) {',
    ),
    (
        'crates/native-model/src/progress.rs',
        '                let broad = !self.emergency;',
        '                let broad = false;',
    ),
    (
        'crates/native-model/src/progress.rs',
        '            recover_last: None,\n            emergency: false,',
        '            recover_last: None,\n            emergency: true,',
    ),
    (
        'crates/native-model/src/progress.rs',
        '        self.emergency = permit;',
        '        self.emergency = !permit;',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if magic == V1_MAGIC {\n        return Err(Error::Version);',
        '    if magic == V1_MAGIC && false {\n        return Err(Error::Version);',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if version != VERSION {\n        return Err(Error::Version);\n    }\n    let body',
        '    if version != VERSION && version != 3 {\n        return Err(Error::Version);\n    }\n    let body',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if Digest::of(&bytes[..body]).0[..] != bytes[body..] {',
        '    if Digest::of(&bytes[..body]).0[..1] != bytes[body..body + 1] {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.boot != expect.boot {',
        '    if b.boot.0 & !1 != expect.boot.0 & !1 {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.placement != expect.placement {',
        '    if b.placement.image != expect.placement.image {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.plan.0 == 0 || b.boot.0 == 0 || b.boot.0 == u64::MAX {',
        '    if b.plan.0 == 0 || b.boot.0 == 0 {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.manifest == [0; 32] || b.image == [0; 32] {',
        '    if b.manifest == [0; 32] {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    handover::check(&view).map_err(Structure)?;',
        '    let _ = handover::check(&view).map_err(Structure);',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if !b.memory.iter().all(|e| page_extent(*e)) {\n        return Err(Bounds);',
        '    if !b.memory.iter().all(|e| e.start < e.end) {\n        return Err(Bounds);',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if !disjoint(&b.memory) {\n        return Err(Overlap);',
        '    if !disjoint(&b.memory[1..]) {\n        return Err(Overlap);',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '        a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end',
        '        a.start < a.end && b.start < b.end && a.start < b.end && b.start <= a.start',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '        if e0.end > e1.start || (e0.end == e1.start && k0 == k1) {',
        '        if e0.end > e1.start {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if p != want || !page_extent(p.image) {',
        '    if p.image != want.image || !page_extent(p.image) {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if !own.iter().any(|m| within(footprint, *m)) {',
        '    if !own.iter().any(|m| within(p.image, *m)) {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if !(p.image.start <= p.entry && p.entry < p.image.end) {',
        '    if !(p.image.start <= p.entry && p.entry <= p.image.end) {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.startup % PAGE != 0 || b.startup == 0 || startup.end > STARTUP_LIMIT {',
        '    if b.startup % PAGE != 0 || b.startup == 0 || startup.start > STARTUP_LIMIT {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.memory.iter().any(|m| !disjoint(&[*m, startup])) {',
        '    if b.memory[1..].iter().any(|m| !disjoint(&[*m, startup])) {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '        || !mapped(&b.map, startup, MapKind::Loader)',
        '        || !mapped(&b.map, startup, MapKind::Loader) && false',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '            .all(|m| mapped(&b.map, *m, MapKind::Usable))',
        '            .all(|m| !mapped(&b.map, *m, MapKind::Reserved))',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if !b.cores[..monitor.cores as usize].contains(&b.bsp) {',
        '    if !b.cores.contains(&b.bsp) {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if b.lapic_base == 0 || b.lapic_base % PAGE != 0 {',
        '    if b.lapic_base == 0 {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '            3 | 4 | 7 => MapKind::Usable,',
        '            3 | 4 | 7 | 9 => MapKind::Usable,',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '            Some(last) if e.start == last.1.end && last.0 == kind => last.1.end = e.end,',
        '            Some(last) if e.start == last.1.end => last.1.end = e.end,',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '        if pages == 0 || start % PAGE != 0 {',
        '        if start % PAGE != 0 {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '    if phase == Phase::N1C && monitor_kind != MonitorKind::Executable {',
        '    if phase == Phase::N1C && monitor_kind == MonitorKind::Inert && false {',
    ),
    (
        'crates/native-model/src/bootstrap.rs',
        '        Phase::N1C => lines.next() == Some(HEADER_N1C) && lines.next() == Some(PHASE_N1C),',
        '        Phase::N1C => lines.next() == Some(HEADER_N1C) && lines.next().is_some(),',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '        Some(v) if v != 0 && v != u64::MAX => Ok(v),',
        '        Some(v) if v != 0 => Ok(v),',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if !ident_ok || w(16, 2) != Some(2) || w(18, 2) != Some(62) || w(20, 4) != Some(1) {',
        '    if !ident_ok || w(18, 2) != Some(62) || w(20, 4) != Some(1) {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            || file > size\n',
        '            || file > size + 0x10000\n',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '        if flags & 1 != 0 {',
        '        if flags & 1 != 0 || size > 0 {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            .any(|p| p[0].address + p[0].size > p[1].address)',
        '            .any(|p| p[0].address > p[1].address)',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    if img.base % v2::PAGE != 0 || end > p.image.end || !fits {',
        '    if img.base % v2::PAGE != 0 || !fits {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '        .any(|m| m.start <= img.base && footprint_end <= m.end);',
        '        .any(|m| m.start <= img.base && img.base < m.end);',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '    v2::map_consistent(&t.map, &raw)',
        '    v2::normalize(&raw).is_some()',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            .find(|c| c.id.0 == apic)',
        '            .find(|c| c.id.0 == apic || true)',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    let same = linked.iter().all(|&(s, e, x)| s == x.start && e == x.end);',
        '    let same = linked.iter().all(|&(s, _, x)| s == x.start);',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    let fits = l.image_start <= l.image_used && l.image_used <= p.image.end;',
        '    let fits = l.image_start <= l.image_used;',
    ),
    (
        'crates/monitor/src/lib.rs',
        '        && inside(e.page_tables, img.start, img.end)',
        '        && inside(e.page_tables, 0, img.end)',
    ),
    (
        'crates/monitor/src/lib.rs',
        '        && inside(e.gdt_base, img.start, img.end)',
        '        && inside(e.gdt_base, 0, u64::MAX)',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    if h.block_address != p.block.start {',
        '    if h.block_address < p.block.start {',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    if h.block_length == 0 || h.block_length > room {',
        '    if h.block_length > room {',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    (after <= end).then_some((start, after))',
        '    (start <= end).then_some((start, after))',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    let start = next.checked_add(align - 1)? & !(align - 1);',
        '    let start = next;',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            if !p.allocate_at(m.start, (m.end - m.start) / v2::PAGE) {',
        '            if !p.allocate_at(m.start, (m.end - m.start) / v2::PAGE) && m.start == 0 {',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            if !p.write(s.address, &bytes) {',
        '            if !p.write(s.address, &bytes) && s.file == usize::MAX {',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    if magic == b"OPARHND1" || magic == v2::MAGIC {',
        '    if magic == b"OPARHND1" {',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    if Digest::of(&bytes[..body]).0[..] != bytes[body..] {',
        '    if Digest::of(&bytes[..body]).0[..4] != bytes[body..body + 4] {',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    let base = v2::decode(inner, expect).map_err(Error::Inner)?;',
        '    let base = v2::decode(inner, expect).map_err(|_| Error::Digest)?;',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    if count == 0 || count > PROCESSORS {',
        '    if count == 0 {',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    if bytes.len() > end {\n        return Err(Error::Trailing);',
        '    if bytes.len() > end + 1 {\n        return Err(Error::Trailing);',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '        if ps[i + 1..].iter().any(|q| q.apic == p.apic) {',
        '        if ps[i + 1..].iter().any(|q| q.apic == p.apic && q.core == p.core) {',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '            State::Unavailable if !unknown => return Err(Error::Contradictory),',
        '            State::Unavailable if p.core != NONE && p.socket != NONE => return Err(Error::Contradictory),',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '                .any(|q| q.state == State::Enabled && q.core == p.core && q.socket != p.socket)',
        '                .any(|q| q.state == State::Enabled && q.core == p.core && q.socket < p.socket && false)',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '    if bsp.is_none_or(|p| p.core != b.base.bsp) {',
        '    if bsp.is_none() {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '    if p.state == State::Unavailable {\n        return Owner::Unavailable;',
        '    if p.state == State::Unavailable && p.core == crate::handover_v3::NONE && false {\n        return Owner::Unavailable;',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '    p.apic != b.bsp_apic && matches!(owner(b, p), Owner::Monitor | Owner::Partition(_))',
        '    p.apic != b.bsp_apic && !matches!(owner(b, p), Owner::Unavailable)',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        if c.reported != c.target || !starts(c.target) {',
        '        if c.reported != c.target {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '            if c.after > limits.deadline {',
        '            if c.after > limits.deadline + 1 {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        if seen > 1 {',
        '        if seen > 2 {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '                if after > limits.prompt {',
        '                if after >= limits.prompt {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        if first.is_none_or(|g| rank(&f) < rank(&g)) {',
        '        if first.is_none() {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '            .any(|c| c.complete && c.own_stack && c.reported == p.apic && c.target == p.apic)',
        '            .any(|c| c.target == p.apic)',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        boot_stage: loader.checked_sub(monitor)?.checked_sub(startup)?,',
        '        boot_stage: loader.checked_sub(monitor)?,',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '            enabled: false,\n            ..\n        } = e',
        '            enabled: true,\n            ..\n        } = e',
    ),
    (
        'crates/boot-stage/src/lib.rs',
        '        if !list.iter().any(|p| p.apic == apic) {',
        '        if list.iter().all(|p| p.apic != apic + 1) {',
    ),
    (
        'crates/monitor/src/lib.rs',
        '                        E::Duplicate => 0x12,',
        '                        E::Duplicate => 0x13,',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    to.saturating_sub(from) / per_ms.max(1)',
        '    to.wrapping_sub(from) / per_ms.max(1)',
    ),
    (
        'crates/monitor/src/lib.rs',
        '        Failure::Missing { apic } => (3, u64::from(apic)),',
        '        Failure::Missing { apic } => (4, u64::from(apic)),',
    ),
    (
        'crates/monitor/src/lib.rs',
        '            if bringup::hold(b, p, log) {',
        '            if !bringup::must_start(b, p) {',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        if !c.complete {\n            a.incomplete += 1;',
        '        if !c.complete && c.after == u64::MAX {\n            a.incomplete += 1;',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        if !c.own_stack {\n            a.interference += 1;',
        '        if !c.own_stack && c.reported == u32::MAX {\n            a.interference += 1;',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '            Failure::Interference { .. } => -1,',
        '            Failure::Interference { .. } => 3,',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '    table.iter().position(|&a| a == apic)',
        '    table.iter().position(|&a| a >= apic)',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        return Derived::Unassigned;',
        '        return Derived::Initialized;',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '            && c.after <= limits.deadline\n',
        '            && c.after <= limits.deadline + 1000\n',
    ),
    (
        'crates/monitor/src/lib.rs',
        '        Failure::Interference { apic } => (4, u64::from(apic)),',
        '        Failure::Interference { apic } => (3, u64::from(apic)),',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '    if a.incomplete > 0 {\n        note(',
        '    if a.incomplete > 1 {\n        note(',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '            Failure::Incomplete { .. } => 2,',
        '            Failure::Incomplete { .. } => 4,',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        .is_some_and(|need| need <= heap_free)',
        '        .is_some_and(|need| need <= heap_free + stack)',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        .saturating_mul(init_ms + sipi_ms + limits.deadline + 1)',
        '        .saturating_mul(init_ms + sipi_ms + 1)',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        a.incomplete,\n        a.interference\n    );',
        '        a.incomplete,\n        a.delayed\n    );',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        let _ = write!(t, " {}:{}:{}:{}:{}", p.apic, p.core, p.socket, owner, state);',
        '        let _ = write!(t, " {}:{}:{}:{}", p.apic, p.core, p.socket, owner);',
    ),
    (
        'crates/native-model/src/bringup.rs',
        '        Derived::Initialized => Eligibility::Ineligible {',
        '        Derived::Initialized | Derived::ContainmentUnknown => Eligibility::Ineligible {',
    ),
    (
        'crates/monitor/src/lib.rs',
        '            Refusal::Resources => 7,',
        '            Refusal::Resources => 6,',
    ),
    (
        'crates/monitor/src/lib.rs',
        '        Failure::Incomplete { records } => (5, u64::from(records)),',
        '        Failure::Incomplete { records } => (5, u64::from(records) + 1),',
    ),
    (
        'crates/execution-model/src/layout.rs',
        '            Some(r) if r.end() == m.guest => Some(Range {',
        '            Some(r) if r.end() <= m.guest => Some(Range {',
    ),
    (
        'crates/execution-model/src/layout.rs',
        '            if r.guest <= end {',
        '            if r.guest < end {',
    ),
    (
        'crates/execution-model/src/layout.rs',
        '        if r.guest < HOLE.end && r.end() > HOLE.start {',
        '        if r.guest < HOLE.end && r.end() > HOLE.end {',
    ),
    (
        'crates/execution-model/src/layout.rs',
        '    !ranges.is_empty() && total == owned',
        '    !ranges.is_empty() && total >= owned',
    ),
    (
        'crates/execution-model/src/layout.rs',
        'start - self.guest <= self.bytes - bytes',
        'start - self.guest < self.bytes - bytes',
    ),
    (
        'crates/execution-model/src/image.rs',
        '    if image.protocol < PROTOCOL {',
        '    if image.protocol <= PROTOCOL {',
    ),
    (
        'crates/execution-model/src/image.rs',
        '    if image.processors == 0 || image.processors > cores {',
        '    if image.processors > cores {',
    ),
    (
        'crates/execution-model/src/image.rs',
        '    if image.cmdline_bytes == 0 || image.cmdline_bytes > image.cmdline_max {',
        '    if image.cmdline_bytes == 0 || image.cmdline_bytes >= image.cmdline_max {',
    ),
    (
        'crates/execution-model/src/image.rs',
        '    if !image.kernel_align.is_power_of_two() || image.kernel_align < PAGE {',
        '    if !image.kernel_align.is_power_of_two() {',
    ),
    (
        'crates/execution-model/src/image.rs',
        '        .saturating_add(image.min_memory);',
        '        ;',
    ),
    (
        'crates/execution-model/src/image.rs',
        '        fit(ranges, LOW, PAGE, PAGE, u64::MAX).ok_or(Refusal::Fit(Object::Parameters))?;',
        '        fit(ranges, 0, PAGE, PAGE, u64::MAX).ok_or(Refusal::Fit(Object::Parameters))?;',
    ),
    (
        'crates/execution-model/src/image.rs',
        '                kernel + image.kernel_bytes,\n                image.initrd_bytes,',
        '                kernel,\n                image.initrd_bytes,',
    ),
    (
        'crates/execution-model/src/image.rs',
        '            && p >= after_line\n',
        '\n',
    ),
    (
        'crates/execution-model/src/image.rs',
        'start.checked_add(bytes).is_some_and(|e| e <= limit)',
        'start.checked_add(bytes).is_some_and(|e| e < limit)',
    ),
    (
        'crates/execution-model/src/image.rs',
        '        let from = if cursor > r.guest { cursor } else { r.guest };',
        '        let from = r.guest;',
    ),
    (
        'crates/execution-model/src/scope.rs',
        '        Class::PartitionLocal => Class::UnknownContainment,',
        '        Class::PartitionLocal => Class::MonitorIntegrity,',
    ),
    (
        'crates/execution-model/src/scope.rs',
        '        Cause::MonitorStateEntry | Cause::NotRunning => Class::MonitorIntegrity,',
        '        Cause::MonitorStateEntry | Cause::NotRunning => Class::UnknownContainment,',
    ),
    (
        'crates/execution-model/src/scope.rs',
        '        Class::PartitionLocal if containment_established => Class::PartitionLocal,',
        '        Class::PartitionLocal if containment_established || true => Class::PartitionLocal,',
    ),
    (
        'crates/execution-model/src/restart.rs',
        '            | (Trigger::GuestCrash, Authority::Recovery)',
        '            | (Trigger::GuestCrash, Authority::Restart)',
    ),
    (
        'crates/execution-model/src/restart.rs',
        '        Trigger::GuestCrash if any_quarantined(health) => Decision::Refused(Refusal::Quarantined),',
        '        Trigger::GuestCrash if any_quarantined(health) => Decision::Mechanism(Mechanism::B),',
    ),
    (
        'crates/execution-model/src/restart.rs',
        '        _ if any_quarantined(health) => Decision::Refused(Refusal::Quarantined),',
        '        _ if any_quarantined(health) => Decision::Refused(Refusal::NotEstablished),',
    ),
    (
        'crates/execution-model/src/restart.rs',
        '        _ if all_established(health) => Decision::Mechanism(Mechanism::A),',
        '        _ if !any_quarantined(health) => Decision::Mechanism(Mechanism::A),',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '        Trigger::GuestReboot => n.state == State::Running,',
        '        Trigger::GuestReboot => matches!(n.state, State::Running | State::Stopped),',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '                n.scrubbed = true;',
        '                n.scrubbed = false;',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '    let Some(epoch) = n.epoch.checked_add(1) else {',
        '    let Some(epoch) = n.epoch.checked_add(2) else {',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '    if available < n.processors {',
        '    if available <= n.processors {',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '                *h = Health::PendingRevalidation;',
        '                *h = Health::Quarantined;',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '        n.structures_free = n.structures_free.saturating_add(n.held());\n        n.state = local;',
        '        n.state = local;',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '            if r.state == State::Running {\n                fail(&mut n, cause, containment, State::Failed)',
        '            if r.state != State::Contained {\n                fail(&mut n, cause, containment, State::Failed)',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '                n.state = State::Stopped;\n                Outcome::Accepted',
        '                n.state = State::Defined;\n                Outcome::Accepted',
    ),
    (
        'crates/execution-model/src/execution.rs',
        '    if !n.cores_confirmed {',
        '    if false {',
    ),
    (
        'crates/execution-model/src/observation.rs',
        '        if epoch < current {',
        '        if epoch + 1 < current {',
    ),
    (
        'crates/execution-model/src/observation.rs',
        'self.last.is_some_and(|last| sequence <= last)',
        'self.last.is_some_and(|last| sequence < last)',
    ),
    # Input ranges, budget accounting, handover address and identity checks, and
    # completeness of discovery.
    (
        'crates/capture/src/linux.rs',
        'named = named.saturating_add((b - a).saturating_add(1));',
        'named = named.saturating_add(b - a + 1);',
    ),
    (
        'crates/capture/src/linux.rs',
        '            .filter(|(start, end)| start < end);',
        '            .filter(|(start, end)| start <= end);',
    ),
    (
        'crates/capture/src/linux.rs',
        '                .and_then(|n| n.checked_mul(1 << 10));',
        '                .map(|n| n.wrapping_mul(1 << 10));',
    ),
    (
        'crates/core/src/plan.rs',
        '            if !inventory.origins_into(self.slots, || meter.work(1)) {',
        '            if !inventory.origins_into(self.slots, || true) {',
    ),
    (
        'crates/core/src/plan.rs',
        '            if !meter.work(inventory.devices().len()) {\n                return;\n            }\n            let here',
        '            let here',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    let Some(end) = b.startup.checked_add(PAGE) else {',
        '    let Some(end) = Some(b.startup.wrapping_add(PAGE)) else {',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '    if lapic.end > LAPIC_LIMIT\n',
        '    if lapic.end > u64::MAX\n',
    ),
    (
        'crates/native-model/src/handover_v2.rs',
        '            .any(|&(k, m)| k != MapKind::Reserved && !disjoint(&[m, lapic]))',
        '            .any(|&(k, m)| k == MapKind::Loader && !disjoint(&[m, lapic]))',
    ),
    (
        'crates/native-model/src/handover_v3.rs',
        '        if p.state == State::Enabled && p.apic >= XAPIC_BROADCAST {',
        '        if p.state == State::Enabled && p.apic > XAPIC_BROADCAST {',
    ),
    (
        'crates/capture/src/lib.rs',
        'if placement.contains(&aspect) && state != "observed" {',
        'if placement.contains(&aspect) && state == "never" {',
    ),
    (
        'crates/probe/src/discover.rs',
        'hidden |= online_capable;',
        '',
    ),
    (
        'crates/probe/src/discover.rs',
        'match (enumerated, limited || hidden) {',
        'match (enumerated, limited) {',
    ),
    (
        'crates/probe/src/discover.rs',
        'if !listed {',
        'if false {',
    ),
    (
        'crates/probe/src/discover.rs',
        'let vtd = if units > 0 { "yes" } else { "unknown" };',
        'let vtd = "yes";',
    ),
    # The monitor's shared heap and its
    # allocation-free exception line.
    (
        'crates/monitor/src/lib.rs',
        '        match self\n            .next\n            .compare_exchange(seen, after, Ordering::AcqRel, Ordering::Acquire)\n        {\n            Ok(_) => Attempt::Placed(start),\n            Err(now) => Attempt::Moved(now),\n        }',
        '        self.next.store(after, Ordering::Relaxed);\n        Attempt::Placed(start)',
    ),
    (
        'crates/monitor/src/lib.rs',
        'if start == 0 || start > end || self.next.load(Ordering::Acquire) != 0 {',
        'if start == 0 {',
    ),
    (
        'crates/monitor/src/lib.rs',
        '                    self.refused.fetch_add(1, Ordering::Relaxed);\n',
        '',
    ),
    (
        'crates/monitor/src/lib.rs',
        '    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)\n        .is_ok()',
        '    let _ = flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire);\n    true',
    ),
    (
        'crates/monitor/src/lib.rs',
        'digits[..n].iter().rev().for_each(|&d| self.byte(d));',
        'digits[..n].iter().for_each(|&d| self.byte(d));',
    ),
    (
        'crates/monitor/src/lib.rs',
        '.div_ceil(4).max(1);',
        '.div_ceil(4);',
    ),
    # Origins found once, in the caller's scratch.
    (
        'crates/core/src/inventory.rs',
        '                    Some(j) if j < i => out[j],',
        '                    Some(_) => None,',
    ),
    (
        'crates/core/src/inventory.rs',
        '                    function: 0,\n                    ..d.address',
        '                    ..d.address',
    ),
    (
        'crates/core/src/inventory.rs',
        '        if out.len() < self.devices.len() {\n            return false;\n        }',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        '        if slots.len() < needed {',
        '        if slots.len() < needed && slots.is_empty() {',
    ),
    (
        'crates/core/src/plan.rs',
        '            self.ready = true;',
        '',
    ),
    # The core carries the
    # gates, and unknown never counts as observed.
    (
        'crates/core/src/inventory.rs',
        '            if layers.covered(aspect) != Some(Coverage::Observed) {',
        '            if layers.covered(aspect).is_some_and(|c| c != Coverage::Observed) {',
    ),
    (
        'crates/core/src/inventory.rs',
        '                Construction::Four if self.legacy_completeness => Grounds::Legacy,',
        '                Construction::Four if true => Grounds::Legacy,',
    ),
    (
        'crates/core/src/inventory.rs',
        '        if self.layers.is_some() {\n            return None;\n        }',
        '',
    ),
    (
        'crates/core/src/plan.rs',
        '        if !inventory.placeable(&mut |f| meter.report(f)) {\n            return None;\n        }',
        '',
    ),
    (
        'crates/core/src/layers.rs',
        '        } else if advertised != Known::Unknown\n            && (detected != Known::Unknown || active != Known::Unknown)\n        {',
        '        } else if true {',
    ),
    (
        'crates/capture/src/lib.rs',
        '        if of("completeness").next().is_some() {',
        '        if false {',
    ),
    # PCI completeness reconciled with MCFG.
    (
        'crates/probe/src/discover.rs',
        '        walked &= roots.iter().any(|r| u64::from(r.segment) == w.segment);',
        '        walked &= true;',
    ),
    (
        'crates/probe/src/discover.rs',
        '                && w.first <= u64::from(r.first)\n                && u64::from(r.last) <= w.last;',
        '                && w.first <= u64::from(r.first);',
    ),
    (
        'crates/probe/src/discover.rs',
        '        && !pci.truncated\n        && consistent;',
        '        && !pci.truncated;',
    ),
    (
        'crates/probe/src/discover.rs',
        '        None if tables_complete => return PciConsistency::NotDescribed,',
        '        None if true => return PciConsistency::NotDescribed,',
    ),
]
