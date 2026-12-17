package usgaap.asc810.main

import rego.v1

import data.usgaap.asc810.changes_and_deconsolidation
import data.usgaap.asc810.common
import data.usgaap.asc810.primary_beneficiary
import data.usgaap.asc810.private_entity
import data.usgaap.asc810.scope
import data.usgaap.asc810.vie_qualification
import data.usgaap.asc810.voting_model

# ---------------------------------------------------------------------------
# ASC 810 Consolidation Master Pipeline (v0.1 — 6 Branches, 10 Gates)
# Strictly topic-isolated: zero cross-topic Rego imports.
# Strictly deterministic: zero Monte Carlo expected-loss or elimination math.
# ---------------------------------------------------------------------------

_h := input.facts.header
_cd := input.facts.changes_and_deconsolidation
_vq := input.facts.vie_qualification

# Stage Activation (VIE vs. VOE Routing + Short-Circuiting)
default stage_b001_g001_executed := true

default stage_b001_g002_executed := false

stage_b001_g002_executed if {
	scope.g001_effective_status == "IN_SCOPE_EVALUATE_VIE_EXCEPTIONS"
}

stage_b006_executed := stage_b001_g002_executed

_vie_bypassed_to_voe if {
	scope.g002_effective_status in {
		"VIE_EXCEPTION_NFP_ROUTE_VOE",
		"VIE_EXCEPTION_PRE_2004_ROUTE_VOE",
		"VIE_EXCEPTION_BUSINESS_SCOPE_ROUTE_VOE",
	}
}

_vie_bypassed_to_voe if {
	scope.g002_effective_status == "DELEGATE_NON_PBE_COMMON_CONTROL_G010"
	private_entity.pcc_vie_bypass_active
}

default stage_b002_g003_executed := false

stage_b002_g003_executed if {
	stage_b001_g002_executed
	not _vie_bypassed_to_voe
}

default stage_b002_g004_executed := false

stage_b002_g004_executed if {
	stage_b002_g003_executed
	vie_qualification.g003_effective_status == "HOLDS_VARIABLE_INTEREST_EVALUATE_VIE"
}

default stage_b003_g005_executed := false

stage_b003_g005_executed if {
	stage_b002_g004_executed
	vie_qualification.entity_is_vie
}

default stage_b003_g006_executed := false

stage_b003_g006_executed if {
	stage_b003_g005_executed
	primary_beneficiary.g005_effective_status != "PRIMARY_BENEFICIARY_CONSOLIDATE_VIE"
}

default stage_b004_executed := false

stage_b004_executed if {
	stage_b001_g002_executed
	_vie_bypassed_to_voe
}

stage_b004_executed if {
	stage_b002_g004_executed
	not vie_qualification.entity_is_vie
}

# Consolidation Determination Summary
consolidation_required := true if {
	stage_b003_g005_executed
	primary_beneficiary.vie_consolidate
} else := true if {
	stage_b004_executed
	voting_model.voe_consolidate
} else := false

consolidation_model_applied := "SCOPE_EXCLUDED" if {
	not stage_b001_g002_executed
} else := "NO_VARIABLE_INTEREST_EXIT" if {
	stage_b002_g003_executed
	not stage_b002_g004_executed
} else := "VIE_MODEL" if {
	stage_b003_g005_executed
} else := "VOTING_INTEREST_MODEL"

default stage_b005_g008_executed := false

stage_b005_g008_executed if {
	stage_b001_g002_executed
	common.is_yes(_h.is_initial_consolidation_event)
	consolidation_required
}

default stage_b005_g009_executed := false

stage_b005_g009_executed if {
	stage_b001_g002_executed
	common.is_yes(_cd.parent_ownership_percentage_changed_this_period)
}

stage_b005_g009_executed if {
	stage_b001_g002_executed
	common.is_yes(_cd.parent_lost_controlling_financial_interest_deconsolidation)
}

stage_b005_g009_executed if {
	stage_b001_g002_executed
	common.is_yes(_cd.subsidiary_equity_issuance_dilutes_parent_without_control_loss)
}

# Outbound Cross-Topic Handoffs (H001->ASC805, H002->ASC805-50, H003->ASC606/610-20, H004->ASC323/321, H005->ASC946/842)
outbound_handoffs contains env if {
	some env in scope.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b004_executed
	some env in voting_model.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b005_g008_executed
	some env in changes_and_deconsolidation.outbound_handoffs
	env.handoff_id in {"ASC810-H001", "ASC810-H002"}
}

outbound_handoffs contains env if {
	stage_b005_g009_executed
	some env in changes_and_deconsolidation.outbound_handoffs
	env.handoff_id == "ASC810-H003"
}

_unconsolidated_vie_inv_fallback if {
	stage_b003_g005_executed
	not primary_beneficiary.vie_consolidate
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated in {"EQUITY_METHOD_ASC323", "EQUITY_SECURITY_ASC321"}
}

_vie_fallback_topic := "ASC_323" if {
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated == "EQUITY_METHOD_ASC323"
} else := "ASC_321"

_vie_fallback_port := "equity_method.decision" if {
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated == "EQUITY_METHOD_ASC323"
} else := "equity_security.decision"

outbound_handoffs contains env if {
	_unconsolidated_vie_inv_fallback
	env := {
		"handoff_id": "ASC810-H004",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_810",
		"callee_topic": _vie_fallback_topic,
		"callee_port": _vie_fallback_port,
		"authority_pointers": ["ASC 323-10-15-6", "ASC 321-10-15-5"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"fallback_classification": _vq.holds_equity_method_or_fair_value_investment_if_unconsolidated,
		},
	}
}

_related_party_lease_asc842_active := true if {
	stage_b001_g002_executed
	common.is_yes(_h.has_related_party_lease_arrangement_asc842)
} else := false

outbound_handoffs contains env if {
	_related_party_lease_asc842_active
	env := {
		"handoff_id": "ASC810-H005",
		"handoff_type": "DOWNSTREAM_STUBS",
		"caller_topic": "ASC_810",
		"callee_topic": "ASC_842",
		"callee_port": "related_party_lease.hooks",
		"authority_pointers": ["ASC 810-10-15-17AD", "ASC 842-10-15-3A"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"has_related_party_lease_arrangement_asc842": true,
		},
	}
}

# Active Judgment Handoffs & Policy Violations
active_judgment_handoffs := set()

policy_violations contains v if {
	stage_b006_executed
	some v in private_entity.policy_violations
}

# Cited Bare ASC Pointers (Executed Stages Only)
cited_asc_pointers contains p if {
	some p in scope.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b002_g003_executed
	some p in vie_qualification.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b003_g005_executed
	some p in primary_beneficiary.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b004_executed
	some p in voting_model.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b005_g008_executed
	some p in changes_and_deconsolidation.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b005_g009_executed
	some p in changes_and_deconsolidation.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b006_executed
	some p in private_entity.cited_asc_pointers
}

cited_asc_pointers contains "ASC 842-10-15-3A" if {
	_related_party_lease_asc842_active
}

# Pipeline Status
pipeline_status := scope.g001_effective_status if {
	not stage_b001_g002_executed
} else := "RESOLVED_WITH_POLICY_VIOLATIONS" if {
	count(policy_violations) > 0
} else := "RESOLVED_END_TO_END"

# Downstream Cross-Topic Hooks
_hook_asc805_active := true if {
	stage_b005_g008_executed
	changes_and_deconsolidation.asc805_handoff_required
} else := false

_hook_asc805_50_active := true if {
	stage_b005_g008_executed
	changes_and_deconsolidation.asc805_50_handoff_required
} else := false

_hook_asc606_or_610_20_active := true if {
	stage_b005_g009_executed
	changes_and_deconsolidation.asc606_or_610_20_handoff_required
} else := false

_hook_asc323_or_321_active := true if {
	stage_b004_executed
	voting_model.unconsolidated_investment_handoff_required
} else := true if {
	_unconsolidated_vie_inv_fallback
} else := false

_hook_asc946_active := true if {
	scope.g001_effective_status == "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946"
} else := false

hooks := {
	"asc805_initial_business_combination": {
		"active": _hook_asc805_active,
		"handoff_id": "ASC810-H001",
		"outcome": _stage_status(stage_b005_g008_executed, changes_and_deconsolidation.g008_effective_status),
	},
	"asc805_50_common_control_carryover": {
		"active": _hook_asc805_50_active,
		"handoff_id": "ASC810-H002",
	},
	"asc606_or_610_20_deconsolidation": {
		"active": _hook_asc606_or_610_20_active,
		"handoff_id": "ASC810-H003",
		"outcome": _stage_status(stage_b005_g009_executed, changes_and_deconsolidation.g009_effective_status),
	},
	"asc323_or_321_unconsolidated_investment": {
		"active": _hook_asc323_or_321_active,
		"handoff_id": "ASC810-H004",
	},
	"asc946_investment_company_or_asc842_lease": {
		"active": _hook_asc946_active,
		"related_party_lease_asc842_active": _related_party_lease_asc842_active,
		"handoff_id": "ASC810-H005",
	},
}

_stage_status(executed, st) := st if {
	executed
} else := "SHORT_CIRCUITED"

_decision_decon_retained_fv := changes_and_deconsolidation.deconsolidation_retained_interest_remeasured if {
	stage_b005_g009_executed
} else := false

decision := {
	"pipeline_status": pipeline_status,
	"consolidation_case_id": _h.consolidation_case_id,
	"consolidation_model_applied": consolidation_model_applied,
	"consolidation_required": consolidation_required,
	"general_scope_status": scope.g001_effective_status,
	"vie_exception_status": _stage_status(stage_b001_g002_executed, scope.g002_effective_status),
	"variable_interest_fee_status": _stage_status(stage_b002_g003_executed, vie_qualification.g003_effective_status),
	"vie_qualification_status": _stage_status(stage_b002_g004_executed, vie_qualification.g004_effective_status),
	"primary_beneficiary_status": _stage_status(stage_b003_g005_executed, primary_beneficiary.g005_effective_status),
	"related_party_or_silo_status": _stage_status(stage_b003_g006_executed, primary_beneficiary.g006_effective_status),
	"voting_interest_control_status": _stage_status(stage_b004_executed, voting_model.g007_effective_status),
	"initial_consolidation_status": _stage_status(stage_b005_g008_executed, changes_and_deconsolidation.g008_effective_status),
	"ownership_change_or_deconsolidation_status": _stage_status(stage_b005_g009_executed, changes_and_deconsolidation.g009_effective_status),
	"deconsolidation_retained_interest_remeasured": _decision_decon_retained_fv,
	"non_pbe_common_control_vie_status": _stage_status(stage_b006_executed, private_entity.g010_effective_status),
	"exogenous_quantitative_boundary": common.exogenous_quantitative_boundary,
	"hooks": hooks,
	"outbound_handoffs": [env | some env in outbound_handoffs],
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
}

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC810-B001..B006, G001..G010)
# ---------------------------------------------------------------------------

_branch_status(executed) := "EVALUATED" if {
	executed
} else := "EXPLICITLY_PRUNED"

_pruned_gate(reason) := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": reason,
	"pruned_by_leaf": null,
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_gate_or_pruned(executed, trace_obj) := trace_obj if {
	executed
} else := _pruned_gate("PRUNED_UPSTREAM_MODEL_ROUTE")

_stage_b005_any := true if {
	stage_b005_g008_executed
} else := true if {
	stage_b005_g009_executed
} else := false

_pt_branches := {
	"ASC810-B001": {
		"status": _branch_status(stage_b001_g001_executed),
		"pruned_by_leaf": null,
	},
	"ASC810-B002": {
		"status": _branch_status(stage_b002_g003_executed),
		"pruned_by_leaf": null,
	},
	"ASC810-B003": {
		"status": _branch_status(stage_b003_g005_executed),
		"pruned_by_leaf": null,
	},
	"ASC810-B004": {
		"status": _branch_status(stage_b004_executed),
		"pruned_by_leaf": null,
	},
	"ASC810-B005": {
		"status": _branch_status(_stage_b005_any),
		"pruned_by_leaf": null,
	},
	"ASC810-B006": {
		"status": _branch_status(stage_b006_executed),
		"pruned_by_leaf": null,
	},
}

_pt_gates := {
	"ASC810-G001": scope.proof_trace["ASC810-G001"],
	"ASC810-G002": _gate_or_pruned(stage_b001_g002_executed, scope.proof_trace["ASC810-G002"]),
	"ASC810-G003": _gate_or_pruned(stage_b002_g003_executed, vie_qualification.proof_trace["ASC810-G003"]),
	"ASC810-G004": _gate_or_pruned(stage_b002_g004_executed, vie_qualification.proof_trace["ASC810-G004"]),
	"ASC810-G005": _gate_or_pruned(stage_b003_g005_executed, primary_beneficiary.proof_trace["ASC810-G005"]),
	"ASC810-G006": _gate_or_pruned(stage_b003_g006_executed, primary_beneficiary.proof_trace["ASC810-G006"]),
	"ASC810-G007": _gate_or_pruned(stage_b004_executed, voting_model.proof_trace["ASC810-G007"]),
	"ASC810-G008": _gate_or_pruned(stage_b005_g008_executed, changes_and_deconsolidation.proof_trace["ASC810-G008"]),
	"ASC810-G009": _gate_or_pruned(stage_b005_g009_executed, changes_and_deconsolidation.proof_trace["ASC810-G009"]),
	"ASC810-G010": _gate_or_pruned(stage_b006_executed, private_entity.proof_trace["ASC810-G010"]),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC810-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
