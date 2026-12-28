# Traceability inventory

This inventory lists the acceptance and refusal decisions of the boot stage, the handover contracts, the monitor and processor initialization. For each it names the code that decides, the host tests that assert the outcome, the deliberate faults that show those tests notice a wrong decision, and the emulated experiment that exercises it, where there is one.

It is a map, not a proof. It shows that each listed decision has a test and, where stated, a fault that the test catches. It does not show that the list is complete or that a decision is the right one.

## How it is checked

`python3 -I tools/trace-check.py` parses every table row below. The first column is the decision, the second names the implementation file in backticks, the third names tests in backticks, and the fourth holds fault numbers. A fault number is the position of the fault in `tools/faults/faults.py`, counted from 1. The tool fails if a named test does not exist in the test files it reads, if a fault number does not exist, or if a fault changes another file than the row names. The fifth column is for readers and is not checked.

A fault inserted in the middle of `tools/faults/faults.py` renumbers those after it. The check then catches only rows whose fault now targets another file, so new faults belong at the end.

The same tool measures decision coverage, which [the monitor specification, section 7](../specifications/monitor.md#7-decision-coverage) defines. That measure also covers the decisions of the [execution contracts](../specifications/execution-contracts.md), which have no rows here.

The experiments are described in [emulation](emulation.md). They are a separate kind of evidence: they run the privileged code that no host test reaches.

## Handover and monitor entry

| Decision | Where | Tests | Faults | Experiment |
|---|---|---|---|---|
| A good block round-trips and is accepted | `crates/native-model/src/handover_v2.rs` | `a_prepared_block_survives_the_round_trip` | none | `c1-verified` |
| Version 1 and other versions refused as unsupported | `crates/native-model/src/handover_v2.rs` | `corruption_truncation_and_other_versions_are_refused` | 575, 576 | `c2c-block-version-1` |
| Altered or truncated bytes refused (digest) | `crates/native-model/src/handover_v2.rs` | `corruption_truncation_and_other_versions_are_refused`, `altered_stale_or_foreign_blocks_are_refused` | 577 | `c2a-block-corrupt`, `c2b-block-truncate` |
| Another boot instance refused (binding) | `crates/native-model/src/handover_v2.rs` | `the_monitor_binds_the_block_to_what_it_knows`, `altered_stale_or_foreign_blocks_are_refused` | 578 | `c2d-boot-mismatch` |
| Another placement refused (binding) | `crates/native-model/src/handover_v2.rs` | `the_monitor_binds_the_block_to_what_it_knows`, `altered_stale_or_foreign_blocks_are_refused` | 579 | none |
| Identities mandatory and kept apart | `crates/native-model/src/handover_v2.rs` | `identities_are_separate_and_mandatory`, `every_boot_gets_its_own_instance_and_keeps_plan_and_artifacts` | 580, 581 | `c1-verified`, repeated |
| Holders, ranges and scope as version 1 | `crates/native-model/src/handover_v2.rs` | `version_1_structure_checks_still_apply` | 582 | none |
| Extents page-aligned and non-empty | `crates/native-model/src/handover_v2.rs` | `ownership_bounds_and_overlap_are_checked` | 583 | none |
| Nothing held twice | `crates/native-model/src/handover_v2.rs` | `ownership_bounds_and_overlap_are_checked`, `disjointness_is_exact` | 584, 585 | none |
| The map sorted, disjoint, normalized | `crates/native-model/src/handover_v2.rs` | `the_map_must_be_sorted_disjoint_and_normalized` | 586 | none |
| The placement is the contract's and inside the monitor's memory | `crates/native-model/src/handover_v2.rs` | `placement_is_the_contracts_and_inside_the_monitor` | 587, 588, 589 | none |
| The start-up page is below 1 MiB, does not wrap, and is held by nobody else | `crates/native-model/src/handover_v2.rs` | `the_startup_page_is_below_1_mib_and_nobody_elses`, `the_startup_page_does_not_wrap` | 590, 591, 592, 698 | none |
| The map agrees with who holds what | `crates/native-model/src/handover_v2.rs` | `the_map_must_agree_with_who_holds_what` | 593 | none |
| The bootstrap processor is on a monitor core; the local APIC page is aligned, below 4 GiB and not memory | `crates/native-model/src/handover_v2.rs` | `the_bootstrap_processor_and_local_apic_are_the_monitors`, `the_local_apic_page_is_below_4_gib_and_is_not_memory` | 594, 595, 699, 700 | none |
| UEFI memory types normalized into three kinds; overlap refused | `crates/native-model/src/handover_v2.rs` | `normalization_merges_kinds_and_refuses_overlap` | 596, 597, 598 | none |
| A version 2 manifest refuses the inert placeholder | `crates/native-model/src/bootstrap.rs` | `the_canonical_manifest_round_trips`, `the_phases_keep_their_monitors` | 599 | `c1b-n1c-inert` |
| Version 2 manifests have their own header and phase line | `crates/native-model/src/bootstrap.rs` | `the_phase_is_named_by_the_header_and_n1c_has_its_own` | 600 | `c1-verified` |
| A version 1 manifest refuses an executable monitor | `crates/native-model/src/bootstrap.rs` | `the_canonical_manifest_round_trips`, `the_phases_keep_their_monitors` | 548 | `01f-executable-monitor` |
| Neither manifest version accepts an admission record | `crates/native-model/src/bootstrap.rs` | `the_phase_is_named_by_the_header_and_n1c_has_its_own`, `the_phases_keep_their_monitors` | 544 | `01b-admission-record` |
| No acceptable boot instance identity: refused before any allocation | `crates/boot-stage/src/lib.rs` | `no_acceptable_identity_is_refused_before_anything_is_allocated` | 601 | `c3c-no-rdseed` |
| Monitor images read strictly | `crates/boot-stage/src/lib.rs` | `images_are_read_strictly` | 602, 603, 604, 605 | none |
| The image's footprint inside the monitor's memory | `crates/boot-stage/src/lib.rs` | `images_are_read_strictly` | 606, 607 | none |
| Monitor memory or start-up page unavailable, or a failed write: refused before any exit attempt | `crates/boot-stage/src/lib.rs` | `unavailable_memory_and_failed_writes_are_refused` | 618, 619 | `c3a-monitor-memory`, `c3b-startup-page` |
| The bootstrap processor must be in the inventory | `crates/boot-stage/src/lib.rs` | `a_bootstrap_processor_outside_the_inventory_is_refused` | 609 | none |
| The map of the successful exit must agree with the block's, or no entry | `crates/boot-stage/src/lib.rs` | `the_map_of_the_successful_exit_must_agree_or_nothing_is_entered`, `the_map_of_the_successful_attempt_must_equal_the_blocks` | 608 | none |
| Good version 2 inputs: monitor loaded, block in its area, transfer prepared | `crates/boot-stage/src/lib.rs` | `good_inputs_load_the_monitor_and_prepare_a_verified_transfer` | none | `c1-verified` |
| The monitor's layout is the contract's | `crates/monitor/src/lib.rs` | `the_layout_must_be_the_contracts` | 610, 611 | `c1-verified` |
| The monitor's environment is its own | `crates/monitor/src/lib.rs` | `the_environment_must_be_the_monitors_own` | 612, 613 | `c1-verified` |
| The block where the contract puts it, within its area | `crates/monitor/src/lib.rs` | `the_block_must_be_where_the_contract_puts_it` | 614, 615 | `c2e-block-elsewhere` |
| A good block verified and reported | `crates/monitor/src/lib.rs` | `a_good_block_verifies_and_is_reported` | none | `c1-verified`, `c4-heap-scrubbed` |
| The monitor's heap stays inside its area, aligned | `crates/monitor/src/lib.rs` | `the_heap_hands_out_aligned_blocks_inside_it_only` | 616, 617 | `c1-verified` |
| Refusal and terminal codes distinct, as the harness reads them | `crates/monitor/src/lib.rs` | `codes_are_distinct_and_named` | none | the `c2` cases, `c5-exception` |
| Identity map and halting gates | `crates/monitor/src/lib.rs` | `the_tables_are_an_identity_map_and_halting_gates` | none | `c1-verified`, `c5-exception` |

**Rows without a fault.** The round trips and the good-input cases are acceptances that any refusal fault would also break. Refusal codes, the identity map and the gate layout are constants that their tests compare directly.

**A check without a row.** The search for a core or device listed twice in a version 2 block is defense in depth. The scope table, checked first, allows one entry per resource, so a duplicate is refused there. A test shows the scope check refusing first.

**Bounded proofs.** `verify_handover_v2::placement_stays_inside_its_footprint` covers the placement arithmetic for every base and entry. `verify_handover_v2::disjointness_is_exact_for_three_extents` covers the overlap decision for any three extents.

## Processor initialization

| Decision | Where | Tests | Faults | Experiment |
|---|---|---|---|---|
| Version 3 round-trips; version 2's checks and binding apply to its inner block | `crates/native-model/src/handover_v3.rs` | `a_version_3_block_round_trips_and_keeps_version_2_checks` | 622 | every run that reaches bring-up |
| Versions 1 and 2, other versions, altered or truncated bytes refused | `crates/native-model/src/handover_v3.rs` | `other_versions_and_altered_bytes_are_refused` | 620, 621, 624 | `c2a-block-corrupt`, `c2b-block-truncate`, `c2c-block-version-1` |
| The processor table: count, duplicate identity, contradictory availability or sockets, a held core without a processor, the bootstrap processor, an APIC ID the xAPIC cannot address | `crates/native-model/src/handover_v3.rs` | `the_processor_table_must_agree_with_ownership_and_itself` | 623, 625, 626, 627, 628, 701 | `f6-contradictory-ownership` |
| Owners and which processors must start | `crates/native-model/src/bringup.rs` | `owners_and_starts_follow_the_cores` | 629, 630 | `tt-smt`, `tp-partial-and-unavailable` |
| Contradictory identities | `crates/native-model/src/bringup.rs` | `every_failure_is_counted_and_named`, `the_accounting_agrees_with_the_reference_on_random_logs` | 631 | `f5-identity` |
| Delayed, late, duplicate, missing; the order of naming | `crates/native-model/src/bringup.rs` | `every_failure_is_counted_and_named`, `the_accounting_agrees_with_the_reference_on_random_logs` | 632, 633, 634, 635 | `f1-missing`, `f2-delayed`, `f3-late`, `f4-duplicate` |
| A complete bring-up is initialized and accounted | `crates/native-model/src/bringup.rs` | `a_complete_bring_up_is_initialized_and_accounted`, `one_processor_starts_nothing` | none | the topology cases `t2` to `tp` |
| Unconfirmed and unassigned processors are held by INIT | `crates/native-model/src/bringup.rs` | `unconfirmed_and_unassigned_processors_are_held` | 636 | `tp-partial-and-unavailable`, `f1-missing` |
| Memory counted once by holder and kind | `crates/native-model/src/bringup.rs` | `memory_is_counted_once` | 637 | every bring-up report |
| The processor table from the inventory and the MADT's disabled processors | `crates/boot-stage/src/lib.rs` | `the_processor_table_lists_the_inventory_and_the_madts_disabled_processors` | 638, 639 | `tp-partial-and-unavailable` |
| Refusal codes of version 3; the codes of version 2 kept | `crates/monitor/src/lib.rs` | `codes_are_distinct_and_named` | 640 | the `c2` cases, `f6-contradictory-ownership` |
| Time in calibrated milliseconds | `crates/monitor/src/lib.rs` | `time_is_measured_in_calibrated_milliseconds` | 641 | `f2-delayed`, `f3-late` |
| The failure record at the halt; the report per processor | `crates/monitor/src/lib.rs` | `bring_up_reports_every_processor_and_the_accounting` | 642, 643 | `f1-missing` to `f5-identity` |
| Initialization resources follow identity; interference, incomplete records; derived states | `crates/native-model/src/bringup.rs` | `resources_follow_identity_and_interference_is_a_failure`, `derived_states_keep_requests_and_reports_apart` | 644, 645, 646, 647, 648, 649 | `f7-late-initialization` |
| The interference failure record | `crates/monitor/src/lib.rs` | `bring_up_reports_every_processor_and_the_accounting` | 650 | none |

**Bounded proofs.** `verify_bringup::each_identity_finds_only_its_own_entry` covers the table lookup, for any table of four distinct identities. `verify_bringup::accounting_is_consistent_for_any_log` covers a block of three processors and any log of up to three confirmations: the counts agree with each other, and the verdict is "initialized" exactly when nothing failed. Both are proofs about the Rust functions. The assembly that performs the same lookup is not covered.

**Without a fault.** The word "enabled" in the check that every held core has a processor is defense in depth: an unavailable processor that names a core is already contradictory, so removing the word changes no outcome.

**Late confirmations.** A late confirmation is counted but never named as the failure. Its processor is either missing, if nothing was accepted, or duplicated, if an earlier confirmation was, and both rank before it.

## Failure handling and repeatability

| Decision | Where | Tests | Faults | Experiment |
|---|---|---|---|---|
| An incomplete or lost record fails the bring-up, ranked before missing | `crates/native-model/src/bringup.rs` | `an_incomplete_or_lost_record_fails_an_otherwise_complete_bring_up`, `resources_follow_identity_and_interference_is_a_failure` | 651, 652 | `r3-log-overflow` |
| Exhaustion refused before any start; every outcome bounded | `crates/native-model/src/bringup.rs` | `exhaustion_is_refused_before_any_start_and_every_outcome_is_bounded` | 653, 654 | `r2-resource-exhaustion`; every bring-up's `bound-ms` |
| The normalized accounting ignores timing and instance only | `crates/native-model/src/bringup.rs` | `the_normalized_accounting_ignores_time_and_instance_only` | 655, 656 | repeated runs |
| Recovery eligibility modelled; nothing eligible | `crates/native-model/src/bringup.rs` | `recovery_eligibility_is_modelled_and_nothing_is_eligible` | 657 | every report (`recovery=`) |
| The resources refusal and the incomplete failure record | `crates/monitor/src/lib.rs` | `codes_are_distinct_and_named`, `bring_up_reports_every_processor_and_the_accounting` | 658, 659 | `r2-resource-exhaustion`, `r3-log-overflow` |

## What this inventory does not cover

- The privileged files `crates/boot-stage/src/firmware.rs`, `crates/monitor/src/arch/mod.rs` and `crates/probe/src/firmware.rs`. They are not compiled on the host, so no test, fault or proof here touches them.
- Two refusals of the monitor. `Timer` is produced only by the privileged interface, when the timer does not answer. `Memory` is excluded by the contract's checks and is never expected.
- The heap's behavior with concurrent callers, the exception line and the rule that only the first exception reports. They have tests in `crates/monitor/tests/heap.rs` and faults, but no rows, because the tool does not read that file.
- The model of late processor starts in `crates/monitor/tests/resources.rs`, for the same reason. See [processor initialization](../specifications/processor-initialization.md).
- The harness's own judgement of observations, which `tools/uefi/test_boot.py` tests.
