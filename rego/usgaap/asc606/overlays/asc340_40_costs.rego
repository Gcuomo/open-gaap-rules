package usgaap.asc606.overlays.asc340_40_costs

import rego.v1

import data.usgaap.asc606.predicates.common

valid_verdicts := {
	"CAPITALIZE_AND_AMORTIZE_OVER_INITIAL_TERM",
	"CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
	"EXPENSE_AS_INCURRED",
}

_policy := data.company_policy.asc340_40

_max_expedient_months := _policy.max_expedient_months

_commensurate_max_spread := object.get(_policy, "commensurate_max_spread_pct", 0.01)

_non_commensurate_min_spread := object.get(_policy, "non_commensurate_min_spread_pct", 0.03)

_has_costs if {
	input.facts.contract_costs.incremental_acquisition_cost_usd > 0
}

_cc := input.facts.contract_costs

_is_incremental if {
	_has_costs
	_cc.would_be_incurred_without_contract == false
}

_commission_spread := val if {
	val := object.get(object.get(input, "computed", {}), "commission_rate_spread_pct", null)
	val != null
} else := max([0, init_r - ren_r]) if {
	init_r := object.get(_cc, "initial_commission_rate_pct", null)
	ren_r := object.get(_cc, "renewal_commission_rate_pct", null)
	init_r != null
	ren_r != null
}

_has_commission_spread if {
	_commission_spread >= 0
}

renewal_commensurability_status := "NOT_APPLICABLE" if {
	not _is_incremental
} else := "NOT_APPLICABLE" if {
	_cc.has_anticipated_renewals == false
} else := "COMMENSURATE" if {
	_has_commission_spread
	_commission_spread <= _commensurate_max_spread
} else := "NON_COMMENSURATE" if {
	_has_commission_spread
	_commission_spread >= _non_commensurate_min_spread
} else := "AMBIGUOUS_GRAY_BAND" if {
	_has_commission_spread
} else := "COMMENSURATE" if {
	common.tri_state(object.get(_cc, "renewal_commission_commensurate", "UNCLEAR")) == "YES"
} else := "NON_COMMENSURATE_LEGACY_HANDOFF" if {
	common.tri_state(object.get(_cc, "renewal_commission_commensurate", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS_GRAY_BAND"

default non_commensurate_renewal_flagged := false

non_commensurate_renewal_flagged if {
	renewal_commensurability_status in {"NON_COMMENSURATE", "NON_COMMENSURATE_LEGACY_HANDOFF"}
}

_needs_renewal_amort_judgment if {
	_is_incremental
	_cc.has_anticipated_renewals == true
	renewal_commensurability_status in {"AMBIGUOUS_GRAY_BAND", "NON_COMMENSURATE_LEGACY_HANDOFF"}
}

raw_status := "NO_CONTRACT_COSTS_REPORTED" if {
	not _has_costs
} else := "EXPENSE_AS_INCURRED" if {
	_cc.would_be_incurred_without_contract == true
} else := "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE" if {
	_is_incremental
	renewal_commensurability_status == "NON_COMMENSURATE"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_needs_renewal_amort_judgment
} else := "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4" if {
	_is_incremental
	_cc.amortization_period_months <= _max_expedient_months
	_policy.elect_short_term_commission_expedient == true
} else := "CAPITALIZE_AND_AMORTIZE"

_allowed_pass2_verdicts := {
	"CAPITALIZE_AND_AMORTIZE_OVER_INITIAL_TERM",
	"CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
} if {
	_is_incremental
	_cc.amortization_period_months > _max_expedient_months
} else := valid_verdicts

_valid_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in _allowed_pass2_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.asc340_40_costs
	_valid_slot(slot)
}

default override_rejected := false

override_rejected if {
	_has_costs
	slot := input.resolved_judgments.asc340_40_costs
	not _valid_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.asc340_40_costs.verdict if {
	override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

ambiguity_reasons contains reason if {
	_needs_renewal_amort_judgment
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "asc340_40_costs",
		"code": "ANTICIPATED_RENEWALS_AMORT_PERIOD",
		"pointers": ["ASC 340-40-25-1", "ASC 340-40-25-4", "ASC 340-40-35-1"],
		"question": "Determine the systematic amortization period across anticipated contract renewals where renewal commissions are not commensurate with initial commissions under ASC 340-40-25-1, 25-4, and 35-1.",
	}
}

active_judgment_handoffs := ambiguity_reasons

cited_asc_pointers contains "ASC 340-40-25-2" if {
	_has_costs
	_cc.would_be_incurred_without_contract == true
}

cited_asc_pointers contains ptr if {
	effective_status == "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4"
	some ptr in {"ASC 340-40-25-1", "ASC 340-40-25-4", "ASC 340-40-50-5"}
}

cited_asc_pointers contains ptr if {
	effective_status in {
		"CAPITALIZE_AND_AMORTIZE",
		"CAPITALIZE_AND_AMORTIZE_OVER_INITIAL_TERM",
		"CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
	}
	some ptr in {"ASC 340-40-25-1", "ASC 340-40-35-1"}
}

# Trap T-06: Silent deviation from active company practical expedient election (<= 12 months)
policy_violations contains violation if {
	_is_incremental
	raw_status == "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4"
	_cc.proposed_cost_treatment == "CAPITALIZE_AND_AMORTIZE"
	violation := {
		"code": "SILENT_POLICY_DEVIATION",
		"trap_id": "T-06",
		"proposed_treatment": _cc.proposed_cost_treatment,
		"required_policy_treatment": "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4",
		"pointers": ["ASC 340-40-25-4", "ASC 340-40-50-5"],
	}
}

# Trap T-07: Attempting to expense > 12-month incremental acquisition costs via expedient (GAAP overrides)
_policy_forces_illegal_expensing if {
	directives := object.get(_policy, "policy_directives", {})
	object.get(directives, "force_expense_all_commissions_regardless_of_term", false) == true
}

policy_violations contains violation if {
	_is_incremental
	_cc.amortization_period_months > _max_expedient_months
	_cc.proposed_cost_treatment == "EXPENSE_AS_INCURRED"
	violation := {
		"code": "POLICY_CONFLICT_GAAP_OVERRIDES",
		"trap_id": "T-07",
		"proposed_treatment": "EXPENSE_AS_INCURRED",
		"mandatory_gaap_treatment": "CAPITALIZE_AND_AMORTIZE",
		"pointers": ["ASC 340-40-25-1", "ASC 340-40-25-4", "ASC 340-40-35-1"],
	}
}

policy_violations contains violation if {
	_is_incremental
	_cc.amortization_period_months > _max_expedient_months
	_policy_forces_illegal_expensing
	violation := {
		"code": "POLICY_CONFLICT_GAAP_OVERRIDES",
		"trap_id": "T-07",
		"policy_directive": "force_expense_all_commissions_regardless_of_term",
		"mandatory_gaap_treatment": "CAPITALIZE_AND_AMORTIZE",
		"pointers": ["ASC 340-40-25-1", "ASC 340-40-25-4", "ASC 340-40-35-1"],
	}
}

policy_violations contains violation if {
	override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "asc340_40_costs",
		"pointers": ["ASC 340-40-25-1", "ASC 340-40-25-4", "ASC 340-40-35-1"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_has_costs if {
	cc := object.get(object.get(input, "facts", {}), "contract_costs", null)
	cc != null
	object.get(cc, "incremental_acquisition_cost_usd", 0) > 0
}

_pt_g026_status := "EXPLICITLY_PRUNED" if {
	not _pt_has_costs
} else := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_g026_pruned_by := "ASC606-L0043" if {
	not _pt_has_costs
} else := null

_pt_g026_handoffs := ["ASC606-H001"] if {
	_pt_has_costs
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC606-G026": {
		"status": _pt_g026_status,
		"effective_status": effective_status,
		"pruned_by_leaf": _pt_g026_pruned_by,
		"used_leaves": ["ASC606-L0043"],
		"emitted_handoffs": _pt_g026_handoffs,
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
}
