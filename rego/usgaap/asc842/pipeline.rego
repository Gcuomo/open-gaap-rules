package usgaap.asc842.pipeline

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.overlays.build_to_suit
import data.usgaap.asc842.overlays.modifications
import data.usgaap.asc842.overlays.sale_leaseback
import data.usgaap.asc842.overlays.subleases
import data.usgaap.asc842.step0_scope_and_id
import data.usgaap.asc842.step1_components
import data.usgaap.asc842.step2_term_and_rate
import data.usgaap.asc842.step3_classification
import data.usgaap.asc842.step4_measurement

# ---------------------------------------------------------------------------
# Complete ASC 842 Wave 2 Master Pipeline (Lessee, Lessor, B006 Mods, B007 Overlays)
# Strictly topic-isolated: zero cross-topic Rego imports.
# ---------------------------------------------------------------------------

_h := input.facts.header

default bts_active := false

bts_active if {
	common.is_yes(_h.asset_under_construction_prior_to_commencement)
}

default mod_active := false

mod_active if {
	common.is_yes(_h.has_modification_or_reassessment)
}

default sublease_active := false

sublease_active if {
	common.is_yes(_h.is_sublease)
}

default _bts_phase1_only := false

_bts_phase1_only if {
	bts_active
	build_to_suit.effective_status == "PHASE1_CIP_ASC360_AND_FINANCING_OBLIGATION"
}

default _bts_blocked := false

_bts_blocked if {
	bts_active
	build_to_suit.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

default slb_active := false

slb_active if {
	common.is_yes(_h.is_sale_leaseback_candidate)
}

slb_active if {
	bts_active
	build_to_suit.effective_status == "PHASE2_TEMPORAL_HANDOFF_TO_SALE_LEASEBACK"
}

# ---------------------------------------------------------------------------
# Sequential Demand-Driven Stage Activation (Strict Short-Circuiting)
# ---------------------------------------------------------------------------

default stage0_executed := false

stage0_executed if {
	not _bts_phase1_only
	not _bts_blocked
}

default stage1_executed := false

stage1_executed if {
	stage0_executed
	step0_scope_and_id.effective_status == "CONTAINS_LEASE"
}

default stage2_executed := false

stage2_executed if {
	stage1_executed
	step1_components.effective_status in {
		"SINGLE_LEASE_COMPONENT",
		"SEPARATE_AND_ALLOCATE",
		"COMBINE_LEASE_AND_NONLEASE",
		"COMBINED_OPERATING_IN_ASC842_15_42A",
		"SEPARATE_AND_ALLOCATE_LESSOR_15_38",
	}
}

default stage3_executed := false

stage3_executed if {
	stage2_executed
	step2_term_and_rate.effective_status == "TERM_AND_RATE_DETERMINED"
}

default stage4_executed := false

stage4_executed if {
	stage2_executed
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
}

stage4_executed if {
	stage3_executed
	step3_classification.effective_status in {
		"FINANCE_LEASE",
		"OPERATING_LEASE",
		"SALES_TYPE_LEASE",
		"DIRECT_FINANCING_LEASE",
	}
}

# ---------------------------------------------------------------------------
# Outbound Federated Handoff Envelopes (Compliant With handoff_envelope.schema.json)
# ---------------------------------------------------------------------------

outbound_handoffs contains env if {
	stage1_executed
	some env in step1_components.outbound_handoffs
}

outbound_handoffs contains env if {
	slb_active
	stage3_executed
	some env in sale_leaseback.outbound_handoffs
}

# ---------------------------------------------------------------------------
# Pipeline Status & Active Judgment Handoffs
# ---------------------------------------------------------------------------

_any_awaiting_federated if {
	count(outbound_handoffs) > 0
}

_any_blocking_judgment if {
	count(active_judgment_handoffs) > 0
}

pipeline_status := "AWAITING_FEDERATED_HANDOFF" if {
	_any_awaiting_federated
} else := "PENDING_JUDGMENT" if {
	_any_blocking_judgment
} else := "RESOLVED_END_TO_END" if {
	_bts_phase1_only
} else := "OUT_OF_SCOPE" if {
	stage0_executed
	step0_scope_and_id.effective_status == "OUT_OF_SCOPE"
} else := "NO_LEASE" if {
	stage0_executed
	step0_scope_and_id.effective_status == "NO_LEASE"
} else := "ROUTED_TO_ASC606_15_42B" if {
	stage1_executed
	step1_components.effective_status == "ROUTED_100PCT_TO_ASC606_15_42B"
} else := "RESOLVED_END_TO_END" if {
	stage4_executed
} else := "PENDING_JUDGMENT"

active_judgment_handoffs contains h if {
	bts_active
	some h in build_to_suit.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage0_executed
	step0_scope_and_id.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step0_scope_and_id.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage1_executed
	step1_components.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step1_components.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage2_executed
	step2_term_and_rate.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step2_term_and_rate.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage3_executed
	step3_classification.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step3_classification.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	mod_active
	some h in modifications.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	slb_active
	stage3_executed
	some h in sale_leaseback.active_judgment_handoffs
}

# ---------------------------------------------------------------------------
# Aggregated Policy Violations & Bare ASC Pointers (Executed Stages Only)
# ---------------------------------------------------------------------------

policy_violations contains v if {
	stage0_executed
	some v in step0_scope_and_id.policy_violations
}

policy_violations contains v if {
	stage1_executed
	some v in step1_components.policy_violations
}

policy_violations contains v if {
	stage2_executed
	some v in step2_term_and_rate.policy_violations
}

policy_violations contains v if {
	stage3_executed
	some v in step3_classification.policy_violations
}

policy_violations contains v if {
	stage4_executed
	some v in step4_measurement.policy_violations
}

policy_violations contains v if {
	mod_active
	some v in modifications.policy_violations
}

policy_violations contains v if {
	bts_active
	some v in build_to_suit.policy_violations
}

policy_violations contains v if {
	slb_active
	stage3_executed
	some v in sale_leaseback.policy_violations
}

cited_asc_pointers contains p if {
	stage0_executed
	some p in step0_scope_and_id.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage1_executed
	some p in step1_components.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage2_executed
	some p in step2_term_and_rate.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage3_executed
	some p in step3_classification.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage4_executed
	some p in step4_measurement.cited_asc_pointers
}

cited_asc_pointers contains p if {
	mod_active
	some p in modifications.cited_asc_pointers
}

cited_asc_pointers contains p if {
	bts_active
	some p in build_to_suit.cited_asc_pointers
}

cited_asc_pointers contains p if {
	slb_active
	stage3_executed
	some p in sale_leaseback.cited_asc_pointers
}

cited_asc_pointers contains p if {
	sublease_active
	some p in subleases.cited_asc_pointers
}

# ---------------------------------------------------------------------------
# Lease Classification Summary & Standardized Balance Metadata Tags
# ---------------------------------------------------------------------------

lease_classification := "ROUTED_TO_ASC606_15_42B" if {
	stage1_executed
	step1_components.effective_status == "ROUTED_100PCT_TO_ASC606_15_42B"
} else := "SHORT_TERM_EXEMPT" if {
	stage2_executed
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
} else := step3_classification.effective_status if {
	stage3_executed
} else := "NOT_APPLICABLE"

balance_metadata_tags := build_to_suit.balance_metadata_tags if {
	_bts_phase1_only
} else := step4_measurement.balance_metadata_tags if {
	stage4_executed
} else := {}

# ---------------------------------------------------------------------------
# Unified Decision Output (100% Backward Compatible With Wave 1 + Wave 2 Fields)
# ---------------------------------------------------------------------------

decision := {
	"pipeline_status": pipeline_status,
	"entity_role": _h.entity_role,
	"lease_classification": lease_classification,
	"effective_lease_term_months": _decision_effective_term,
	"selected_discount_rate_source": _decision_rate_source,
	"selected_discount_rate_pct": _decision_rate_pct,
	"initial_lease_liability_usd": _decision_liability,
	"initial_rou_asset_usd": _decision_rou,
	"lessor_net_investment_in_lease_usd": _decision_lessor_ni,
	"asu_2021_05_override_applied": _decision_asu_2021_05,
	"lessor_deposit_liability_required": _decision_deposit_liab,
	"common_control_written_terms_expedient_applied": _decision_cc_expedient,
	"common_control_lhi_amortization": _decision_cc_lhi,
	"near_end_exemption_applies": _decision_near_end,
	"triggered_finance_criteria": _decision_finance_criteria,
	"modification_outcome": _decision_mod_outcome,
	"bts_outcome": _decision_bts_outcome,
	"sale_leaseback_outcome": _decision_slb_outcome,
	"sublease_outcome": _decision_sublease_outcome,
	"stage_statuses": {
		"step0_scope_and_id": _stage_status(stage0_executed, step0_scope_and_id.effective_status),
		"step1_components": _stage_status(stage1_executed, step1_components.effective_status),
		"step2_term_and_rate": _stage_status(stage2_executed, step2_term_and_rate.effective_status),
		"step3_classification": _stage_status(stage3_executed, step3_classification.effective_status),
		"step4_measurement": _stage_status(stage4_executed, step4_measurement.effective_status),
		"overlay_modifications": _stage_status(mod_active, modifications.effective_status),
		"overlay_build_to_suit": _stage_status(bts_active, build_to_suit.effective_status),
		"overlay_sale_leaseback": _stage_status(_slb_executed, sale_leaseback.effective_status),
		"overlay_subleases": _stage_status(sublease_active, subleases.effective_status),
	},
	"outbound_handoffs": [env | some env in outbound_handoffs],
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
	"balance_metadata_tags": balance_metadata_tags,
}

default _slb_executed := false

_slb_executed if {
	slb_active
	stage3_executed
}

_stage_status(executed, st) := st if {
	executed
} else := "SHORT_CIRCUITED"

_decision_effective_term := step2_term_and_rate.effective_lease_term_months if {
	stage2_executed
} else := null

_decision_rate_source := step2_term_and_rate.selected_discount_rate_source if {
	stage2_executed
} else := "SHORT_CIRCUITED"

_decision_rate_pct := step2_term_and_rate.selected_discount_rate_pct if {
	stage2_executed
} else := null

_decision_liability := step4_measurement.initial_lease_liability_usd if {
	stage4_executed
} else := null

_decision_rou := step4_measurement.initial_rou_asset_usd if {
	stage4_executed
} else := null

_decision_lessor_ni := step4_measurement.lessor_net_investment_in_lease_usd if {
	stage4_executed
} else := null

_decision_asu_2021_05 := true if {
	stage3_executed
	step3_classification.asu_2021_05_override_applied
} else := false

_decision_deposit_liab := true if {
	stage3_executed
	step3_classification.lessor_deposit_liability_required
} else := false

_decision_cc_expedient := true if {
	stage0_executed
	step0_scope_and_id.common_control_written_terms_expedient_applied
} else := false

_decision_cc_lhi := step4_measurement.common_control_lhi_amortization if {
	stage4_executed
} else := {
	"applies": false,
	"amortization_period_months": null,
	"basis": "NOT_APPLICABLE",
	"asc_pointer": null,
}

_decision_near_end := true if {
	stage3_executed
	step3_classification.near_end_exemption_applies
} else := false

_decision_finance_criteria := sort([c | some c in step3_classification.triggered_finance_criteria]) if {
	stage3_executed
} else := []

_decision_mod_outcome := modifications.decision if {
	mod_active
} else := null

_decision_bts_outcome := {
	"effective_status": build_to_suit.effective_status,
	"lessee_controls_during_construction": build_to_suit.lessee_controls_during_construction,
	"triggered_bts_criteria": sort([c | some c in build_to_suit.triggered_bts_criteria]),
} if {
	bts_active
} else := null

_decision_slb_outcome := {
	"effective_status": sale_leaseback.effective_status,
	"failed_sale_reasons": sort([r | some r in sale_leaseback.failed_sale_reasons]),
	"slb_prepaid_rent_adjustment_usd": object.get(input.computed, "slb_prepaid_rent_adjustment_usd", 0),
	"slb_additional_financing_adjustment_usd": object.get(input.computed, "slb_additional_financing_adjustment_usd", 0),
} if {
	_slb_executed
} else := null

_decision_sublease_outcome := {
	"effective_status": subleases.effective_status,
	"classification_reference_basis": subleases.classification_reference_basis,
	"head_lease_accounting_retained": subleases.head_lease_accounting_retained,
} if {
	sublease_active
} else := null

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC842-B001..B007, G001..G009)
# ---------------------------------------------------------------------------

_branch_status(executed, eff_status) := "EXPLICITLY_PRUNED" if {
	not executed
} else := "BLOCKED" if {
	eff_status in {"AMBIGUOUS_NEEDS_JUDGMENT", "AWAITING_FEDERATED_HANDOFF"}
} else := "EVALUATED"

_pruned_gate(guard_leaf, reason) := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": reason,
	"pruned_by_leaf": guard_leaf,
	"used_leaves": [],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_gate_or_pruned(executed, trace_obj, guard_leaf) := trace_obj if {
	executed
} else := _pruned_gate(guard_leaf, "PRUNED_UPSTREAM_SHORT_CIRCUIT")

# Exact Wave 1 guard leaf IDs in metadata/asc842_node_index.json
_guard_bts := "ASC842-L0027"
_guard_slb := "ASC842-L0031"
_guard_sublease := "ASC842-L0032"
_guard_mod := "ASC842-L0030"
_guard_scope := "ASC842-L0047"
_guard_short_term := "ASC842-L0052"

_b001_pruned_by := _guard_bts if {
	not stage0_executed
} else := null

_b002_pruned_by := _b001_pruned_by if {
	not stage0_executed
} else := _guard_scope if {
	not stage1_executed
} else := null

_b003_pruned_by := _b002_pruned_by if {
	not stage1_executed
} else := _guard_scope if {
	not stage2_executed
} else := null

_b004_pruned_by := _guard_short_term if {
	stage2_executed
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
} else := _b003_pruned_by if {
	not stage3_executed
} else := null

_b005_pruned_by := _b004_pruned_by if {
	not stage4_executed
} else := null

_b007_any_active if {
	bts_active
}

_b007_any_active if {
	_slb_executed
}

_b007_any_active if {
	sublease_active
}

_b007_blocked if {
	bts_active
	build_to_suit.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_b007_blocked if {
	_slb_executed
	sale_leaseback.effective_status in {"AMBIGUOUS_NEEDS_JUDGMENT", "AWAITING_FEDERATED_HANDOFF"}
}

_b007_status := "BLOCKED" if {
	_b007_blocked
} else := "EVALUATED" if {
	_b007_any_active
} else := "EXPLICITLY_PRUNED"

_b007_pruned_by := null if {
	_b007_any_active
} else := _guard_bts

_pt_branches := {
	"ASC842-B001": {
		"status": _branch_status(stage0_executed, step0_scope_and_id.effective_status),
		"pruned_by_leaf": _b001_pruned_by,
	},
	"ASC842-B002": {
		"status": _branch_status(stage1_executed, step1_components.effective_status),
		"pruned_by_leaf": _b002_pruned_by,
	},
	"ASC842-B003": {
		"status": _branch_status(stage2_executed, step2_term_and_rate.effective_status),
		"pruned_by_leaf": _b003_pruned_by,
	},
	"ASC842-B004": {
		"status": _branch_status(stage3_executed, step3_classification.effective_status),
		"pruned_by_leaf": _b004_pruned_by,
	},
	"ASC842-B005": {
		"status": _branch_status(stage4_executed, step4_measurement.effective_status),
		"pruned_by_leaf": _b005_pruned_by,
	},
	"ASC842-B006": {
		"status": _branch_status(mod_active, modifications.effective_status),
		"pruned_by_leaf": _guard_mod,
	},
	"ASC842-B007": {
		"status": _b007_status,
		"pruned_by_leaf": _b007_pruned_by,
	},
}

_pt_gates := {
	"ASC842-G001": _gate_or_pruned(stage0_executed, step0_scope_and_id.proof_trace["ASC842-G001"], _b001_pruned_by),
	"ASC842-G002": _gate_or_pruned(stage1_executed, step1_components.proof_trace["ASC842-G002"], _b002_pruned_by),
	"ASC842-G003": _gate_or_pruned(stage2_executed, step2_term_and_rate.proof_trace["ASC842-G003"], _b003_pruned_by),
	"ASC842-G004": _gate_or_pruned(stage3_executed, step3_classification.proof_trace["ASC842-G004"], _b004_pruned_by),
	"ASC842-G005": _gate_or_pruned(stage4_executed, step4_measurement.proof_trace["ASC842-G005"], _b005_pruned_by),
	"ASC842-G006": _gate_or_pruned(mod_active, modifications.proof_trace["ASC842-G006"], _guard_mod),
	"ASC842-G007": _gate_or_pruned(bts_active, build_to_suit.proof_trace["ASC842-G007"], _guard_bts),
	"ASC842-G008": _gate_or_pruned(_slb_executed, sale_leaseback.proof_trace["ASC842-G008"], _guard_slb),
	"ASC842-G009": _gate_or_pruned(sublease_active, subleases.proof_trace["ASC842-G009"], _guard_sublease),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC842-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
