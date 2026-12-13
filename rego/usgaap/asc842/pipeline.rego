package usgaap.asc842.pipeline

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.step0_scope_and_id
import data.usgaap.asc842.step1_components
import data.usgaap.asc842.step2_term_and_rate
import data.usgaap.asc842.step3_classification
import data.usgaap.asc842.step4_measurement

# ---------------------------------------------------------------------------
# Wave 2 Entry Guards (Lessor, Build-to-Suit, Sale-Leaseback, Sublease, Mods)
# Strictly topic-isolated ASC 842 Wave 1 Lessee Pipeline (zero cross-topic imports).
# ---------------------------------------------------------------------------

_h := input.facts.header

_wave2_b006_triggered if {
	common.is_yes(_h.has_modification_or_reassessment)
}

_wave2_b007_reasons contains "LESSOR_ACCOUNTING_WAVE2" if {
	_h.entity_role == "LESSOR"
}

_wave2_b007_reasons contains "BUILD_TO_SUIT_842_40_55_5_WAVE2" if {
	common.is_yes(_h.asset_under_construction_prior_to_commencement)
}

_wave2_b007_reasons contains "SALE_LEASEBACK_842_40_WAVE2" if {
	common.is_yes(_h.is_sale_leaseback_candidate)
}

_wave2_b007_reasons contains "SUBLEASE_OVERLAY_WAVE2" if {
	common.is_yes(_h.is_sublease)
}

_wave2_b007_triggered if {
	count(_wave2_b007_reasons) > 0
}

_wave2_reasons contains "MODIFICATION_OR_REASSESSMENT_WAVE2" if {
	_wave2_b006_triggered
}

_wave2_reasons contains r if {
	some r in _wave2_b007_reasons
}

_rj_w2 := input.resolved_judgments.asc842_wave2_overlay

_wave2_overridden_proceed if {
	_rj_w2.verified_gates_passed == true
	_rj_w2.verdict == "PROCEED_STANDARD_LESSEE"
}

wave2_overlay_required if {
	count(_wave2_reasons) > 0
	not _wave2_overridden_proceed
}

# ---------------------------------------------------------------------------
# Sequential Demand-Driven Stage Activation (Strict Short-Circuiting)
# ---------------------------------------------------------------------------

default stage0_executed := false

stage0_executed if {
	not wave2_overlay_required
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
	step3_classification.effective_status in {"FINANCE_LEASE", "OPERATING_LEASE"}
}

# ---------------------------------------------------------------------------
# Pipeline Status & Active Judgment Handoffs
# ---------------------------------------------------------------------------

pipeline_status := "WAVE2_OVERLAY_REQUIRED" if {
	wave2_overlay_required
} else := "OUT_OF_SCOPE" if {
	stage0_executed
	step0_scope_and_id.effective_status == "OUT_OF_SCOPE"
} else := "NO_LEASE" if {
	stage0_executed
	step0_scope_and_id.effective_status == "NO_LEASE"
} else := "RESOLVED_END_TO_END" if {
	stage4_executed
} else := "PENDING_JUDGMENT"

active_judgment_handoffs contains h if {
	wave2_overlay_required
	h := {
		"gate": "asc842_wave2_overlay",
		"node_id": "ASC842-H005",
		"reasons": sort([r | some r in _wave2_reasons]),
		"asc_pointers": ["ASC 842-40-55-5"],
	}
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

cited_asc_pointers contains "ASC 842-40-55-5" if {
	wave2_overlay_required
	common.is_yes(_h.asset_under_construction_prior_to_commencement)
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

# ---------------------------------------------------------------------------
# Lease Classification Summary & Standardized Balance Metadata Tags
# ---------------------------------------------------------------------------

lease_classification := "SHORT_TERM_EXEMPT" if {
	stage2_executed
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
} else := step3_classification.effective_status if {
	stage3_executed
} else := "NOT_APPLICABLE"

balance_metadata_tags := step4_measurement.balance_metadata_tags if {
	stage4_executed
} else := {}

# ---------------------------------------------------------------------------
# Unified Decision Output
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
	"common_control_written_terms_expedient_applied": _decision_cc_expedient,
	"common_control_lhi_amortization": _decision_cc_lhi,
	"near_end_exemption_applies": _decision_near_end,
	"triggered_finance_criteria": _decision_finance_criteria,
	"stage_statuses": {
		"step0_scope_and_id": _stage_status(stage0_executed, step0_scope_and_id.effective_status),
		"step1_components": _stage_status(stage1_executed, step1_components.effective_status),
		"step2_term_and_rate": _stage_status(stage2_executed, step2_term_and_rate.effective_status),
		"step3_classification": _stage_status(stage3_executed, step3_classification.effective_status),
		"step4_measurement": _stage_status(stage4_executed, step4_measurement.effective_status),
	},
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
	"balance_metadata_tags": balance_metadata_tags,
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

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC842-B001..B007, G001..G005, H001..H005)
# ---------------------------------------------------------------------------

_branch_status(executed, eff_status) := "EXPLICITLY_PRUNED" if {
	not executed
} else := "BLOCKED" if {
	eff_status == "AMBIGUOUS_NEEDS_JUDGMENT"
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

# Exact guard leaf IDs aligned with metadata/asc842_node_index.json
_guard_wave2_mod := "ASC842-L0030"
_guard_wave2_other := "ASC842-L0029"
_guard_scope := "ASC842-L0047"
_guard_short_term := "ASC842-L0052"

_b001_pruned_by := _guard_wave2_other if {
	not stage0_executed
} else := null

_b002_pruned_by := _guard_wave2_other if {
	wave2_overlay_required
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

_b006_status := "BLOCKED" if {
	wave2_overlay_required
	_wave2_b006_triggered
} else := "EXPLICITLY_PRUNED"

_b006_pruned_by := null if {
	_b006_status == "BLOCKED"
} else := _guard_wave2_mod

_b007_status := "BLOCKED" if {
	wave2_overlay_required
	_wave2_b007_triggered
} else := "EXPLICITLY_PRUNED"

_b007_pruned_by := null if {
	_b007_status == "BLOCKED"
} else := _guard_wave2_other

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
		"status": _b006_status,
		"pruned_by_leaf": _b006_pruned_by,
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
}

_gate_emitted_handoffs := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

_wave2_emitted_handoffs := {"ASC842-H005"} if {
	wave2_overlay_required
} else := set()

_all_emitted_handoff_ids := _gate_emitted_handoffs | _wave2_emitted_handoffs

proof_trace := {
	"root_id": "ASC842-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
