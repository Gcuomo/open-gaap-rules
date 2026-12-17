package usgaap.asc805.scope_business

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 1 (ASC805-B001): Scope & Carve-Outs (G001) + Screen Test & Substantive Process (G002)
# Bare pointers: ASC 805-10-15-4, ASC 805-10-55-4, ASC 805-10-55-5A, ASC 805-10-55-5C, ASC 805-10-55-5D, ASC 805-10-55-5E, ASC 805-50-15-6, ASC 805-60-15-2, ASU 2017-01, ASU 2023-05, ASC 810-10-15-8, ASC 958-805-15-2

_h := input.facts.header
_sb := input.facts.scope_business

# ---------------------------------------------------------------------------
# Gate G001: Scope & Carve-Outs (Control, Common Control, JV ASU 2023-05, NFP)
# ---------------------------------------------------------------------------

g001_effective_status := "CARVE_OUT_COMMON_CONTROL_ASC805_50_CARRYOVER" if {
	common.is_yes(_sb.entities_under_common_control_transfer)
} else := "CARVE_OUT_JV_FORMATION_ASU2023_05_NEW_BASIS" if {
	common.is_yes(_sb.is_joint_venture_formation_entity)
} else := "CARVE_OUT_NFP_COMBINATION_ASC958_805" if {
	common.is_yes(_sb.is_not_for_profit_combination)
} else := "OUT_OF_SCOPE_NO_CONTROL_ASC810" if {
	common.is_no(_sb.acquirer_obtains_control_over_target)
} else := "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"

# ---------------------------------------------------------------------------
# Gate G002: Screen Test & Substantive Process (ASU 2017-01 vs. ASC 805-50)
# ---------------------------------------------------------------------------

_similar_group_disqualified if {
	common.is_yes(_sb.group_mixes_tangible_and_intangible_assets)
}

_similar_group_disqualified if {
	common.is_yes(_sb.group_mixes_different_major_intangible_classes)
}

_similar_group_disqualified if {
	common.is_yes(_sb.group_mixes_financial_and_nonfinancial_assets)
}

_similar_group_disqualified if {
	common.is_yes(_sb.group_assets_have_significantly_different_risk_profiles)
}

_screen_test_met if {
	common.is_yes(_sb.substantially_all_gross_fv_in_single_asset)
}

_screen_test_met if {
	common.is_yes(_sb.substantially_all_gross_fv_in_similar_asset_group)
	not _similar_group_disqualified
}

_substantive_process_without_outputs if {
	common.is_no(_sb.acquired_set_has_outputs)
	common.is_yes(_sb.acquired_set_has_inputs)
	common.is_yes(_sb.has_organized_workforce_performing_critical_process)
	common.is_yes(_sb.no_outputs_inputs_convertible_to_outputs_by_workforce)
}

_substantive_process_with_outputs if {
	common.is_yes(_sb.acquired_set_has_outputs)
	common.is_yes(_sb.acquired_set_has_inputs)
	common.is_yes(_sb.has_organized_workforce_performing_critical_process)
}

_substantive_process_with_outputs if {
	common.is_yes(_sb.acquired_set_has_outputs)
	common.is_yes(_sb.acquired_set_has_inputs)
	common.is_yes(_sb.has_unique_or_scarce_or_costly_to_replace_process)
}

_substantive_process_with_outputs if {
	common.is_yes(_sb.acquired_set_has_outputs)
	common.is_yes(_sb.acquired_set_has_inputs)
	common.is_yes(_sb.has_acquired_contract_continuing_revenue_production)
}

_g002_ambiguous if {
	not _screen_test_met
	common.is_unclear(_sb.has_organized_workforce_performing_critical_process)
}

_g002_ambiguous if {
	not _screen_test_met
	common.is_no(_sb.acquired_set_has_outputs)
	common.is_unclear(_sb.no_outputs_inputs_convertible_to_outputs_by_workforce)
}

g002_raw_status := "ROUTE_ASSET_ACQUISITION_ASC805_50" if {
	_screen_test_met
} else := "BUSINESS_COMBINATION_IN_SCOPE" if {
	_substantive_process_without_outputs
} else := "BUSINESS_COMBINATION_IN_SCOPE" if {
	_substantive_process_with_outputs
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_g002_ambiguous
} else := "ROUTE_ASSET_ACQUISITION_ASC805_50"

_g002_rj := input.resolved_judgments.asc805_to_asc805_50_asset_or_carryover

_g002_has_valid_override if {
	_g002_rj.verified_gates_passed == true
	_g002_rj.verdict in {
		"BUSINESS_COMBINATION_IN_SCOPE",
		"ROUTE_ASSET_ACQUISITION_ASC805_50",
	}
}

g002_effective_status := _g002_rj.verdict if {
	g002_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g002_has_valid_override
} else := g002_raw_status

screen_test_outcome := "SCREEN_MET_SINGLE_ASSET" if {
	common.is_yes(_sb.substantially_all_gross_fv_in_single_asset)
} else := "SCREEN_MET_SIMILAR_GROUP" if {
	common.is_yes(_sb.substantially_all_gross_fv_in_similar_asset_group)
	not _similar_group_disqualified
} else := "SCREEN_FAILED_DISSIMILAR_OVERRIDE" if {
	common.is_yes(_sb.substantially_all_gross_fv_in_similar_asset_group)
	_similar_group_disqualified
} else := "SCREEN_NOT_MET_EVALUATE_PROCESS"

outbound_handoffs contains env if {
	g001_effective_status == "CARVE_OUT_COMMON_CONTROL_ASC805_50_CARRYOVER"
	env := {
		"handoff_id": "ASC805-H004",
		"handoff_type": "CARVE_OUT_TO_ASC805_50",
		"caller_topic": "ASC_805",
		"callee_topic": "ASC_805_50",
		"callee_port": "common_control_carryover.decision",
		"authority_pointers": ["ASC 805-50-15-6", "ASC 805-50-30-5"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"basis": "CARRYOVER_BASIS",
		},
	}
}

outbound_handoffs contains env if {
	g001_effective_status == "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"
	g002_effective_status == "ROUTE_ASSET_ACQUISITION_ASC805_50"
	env := {
		"handoff_id": "ASC805-H004",
		"handoff_type": "CARVE_OUT_TO_ASC805_50",
		"caller_topic": "ASC_805",
		"callee_topic": "ASC_805_50",
		"callee_port": "asset_acquisition.decision",
		"authority_pointers": ["ASC 805-10-55-5A", "ASC 805-50-30-1", "ASU 2017-01"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"screen_test_outcome": screen_test_outcome,
		},
	}
}

ambiguity_reasons contains "SUBSTANTIVE_PROCESS_ASSESSMENT_UNCLEAR" if {
	g002_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	g001_effective_status == "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"
	g002_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc805_to_asc805_50_asset_or_carryover",
		"node_id": "ASC805-H004",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 805-10-55-5D", "ASC 805-10-55-5E", "ASU 2017-01"],
	}
}

cited_asc_pointers contains "ASC 805-10-15-4"
cited_asc_pointers contains "ASC 805-10-55-4"

cited_asc_pointers contains "ASC 805-50-15-6" if {
	g001_effective_status == "CARVE_OUT_COMMON_CONTROL_ASC805_50_CARRYOVER"
}

cited_asc_pointers contains "ASU 2023-05" if {
	g001_effective_status == "CARVE_OUT_JV_FORMATION_ASU2023_05_NEW_BASIS"
}

cited_asc_pointers contains "ASC 805-60-15-2" if {
	g001_effective_status == "CARVE_OUT_JV_FORMATION_ASU2023_05_NEW_BASIS"
}

cited_asc_pointers contains "ASC 958-805-15-2" if {
	g001_effective_status == "CARVE_OUT_NFP_COMBINATION_ASC958_805"
}

cited_asc_pointers contains "ASC 810-10-15-8" if {
	g001_effective_status == "OUT_OF_SCOPE_NO_CONTROL_ASC810"
}

cited_asc_pointers contains "ASU 2017-01" if {
	g001_effective_status == "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"
}

cited_asc_pointers contains "ASC 805-10-55-5A" if {
	g001_effective_status == "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"
}

cited_asc_pointers contains "ASC 805-10-55-5C" if {
	common.is_yes(_sb.substantially_all_gross_fv_in_similar_asset_group)
}

cited_asc_pointers contains "ASC 805-10-55-5D" if {
	not _screen_test_met
	common.is_no(_sb.acquired_set_has_outputs)
}

cited_asc_pointers contains "ASC 805-10-55-5E" if {
	not _screen_test_met
	common.is_yes(_sb.acquired_set_has_outputs)
}

policy_violations := set()

_g002_emitted := ["ASC805-H004"] if {
	g002_effective_status in {"AMBIGUOUS_NEEDS_JUDGMENT", "ROUTE_ASSET_ACQUISITION_ASC805_50"}
} else := []

_g002_trace_status := "BLOCKED" if {
	g002_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC805-G001": {
		"status": "EVALUATED",
		"effective_status": g001_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC805-G002": {
		"status": _g002_trace_status,
		"effective_status": g002_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g002_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
