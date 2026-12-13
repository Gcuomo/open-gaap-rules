package usgaap.asc606.step0_scope

import rego.v1

valid_verdicts := {
	"IN_SCOPE_FULL",
	"PARTIAL_SCOPE_BIFURCATE",
	"OUT_OF_SCOPE",
}

_sc := input.facts.scope

excluded_components contains "LEASE_ASC842" if {
	_sc.contains_lease_component_asc842 == true
}

excluded_components contains "INSURANCE_ASC944" if {
	_sc.contains_insurance_component_asc944 == true
}

excluded_components contains "FINANCIAL_INSTRUMENT" if {
	_sc.contains_financial_instrument_asc310_815_860 == true
}

excluded_components contains "GUARANTEE_ASC460" if {
	_sc.contains_guarantee_asc460 == true
}

excluded_components contains "NONMONETARY_EXCHANGE_SAME_LINE" if {
	_sc.is_nonmonetary_exchange_between_same_line_of_business == true
}

excluded_components contains "COLLABORATIVE_ARRANGEMENT_NON_CUSTOMER" if {
	_sc.contract_counterparty_is_collaborator_sharing_risks == true
	_sc.contract_counterparty_is_customer == false
}

_clearly_out_of_scope if {
	_sc.contract_counterparty_is_customer == false
}

_clearly_out_of_scope if {
	_sc.is_nonmonetary_exchange_between_same_line_of_business == true
}

_clearly_out_of_scope if {
	_sc.contains_asc606_goods_or_services == false
}

ambiguity_reasons contains reason if {
	not _clearly_out_of_scope
	_sc.contract_counterparty_is_customer == true
	_sc.contract_counterparty_is_collaborator_sharing_risks == true
	reason := {
		"gate": "step0_scope",
		"code": "COLLABORATOR_VS_CUSTOMER_SCOPE_JUDGMENT",
		"pointers": ["ASC 606-10-15-3"],
		"question": "Determine whether the counterparty acts as a customer for part or all of the arrangement versus a collaborative partner sharing risks and benefits under ASC 606-10-15-3.",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_out_of_scope
	count(excluded_components) > 0
	_sc.contains_asc606_goods_or_services == true
	_sc.other_standard_specifies_separation_or_initial_measurement in {"UNCLEAR", "NOT_APPLICABLE"}
	reason := {
		"gate": "step0_scope",
		"code": "PARTIAL_SCOPE_BIFURCATION_JUDGMENT",
		"pointers": ["ASC 606-10-15-4", "ASC 606-10-15-4(a)", "ASC 606-10-15-4(b)"],
		"question": "Determine whether the other applicable ASC topic specifies how to separate and initially measure non-ASC 606 components or whether ASC 606 separation and measurement applies under ASC 606-10-15-4.",
	}
}

default raw_status := "AMBIGUOUS_NEEDS_JUDGMENT"

raw_status := "OUT_OF_SCOPE" if {
	_clearly_out_of_scope
}

raw_status := "IN_SCOPE_FULL" if {
	not _clearly_out_of_scope
	count(ambiguity_reasons) == 0
	count(excluded_components) == 0
	_sc.contains_asc606_goods_or_services == true
}

raw_status := "PARTIAL_SCOPE_BIFURCATE" if {
	not _clearly_out_of_scope
	count(ambiguity_reasons) == 0
	count(excluded_components) > 0
	_sc.contains_asc606_goods_or_services == true
	_sc.other_standard_specifies_separation_or_initial_measurement in {"YES", "NO"}
}

_valid_override_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step0_scope
	_valid_override_slot(slot)
}

default override_rejected := false

override_rejected if {
	slot := input.resolved_judgments.step0_scope
	not _valid_override_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

effective_status := input.resolved_judgments.step0_scope.verdict if {
	override_applied
}

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not override_applied
}

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in ambiguity_reasons
}

bifurcation_method := "APPLY_OTHER_STANDARD_FIRST_15_4A" if {
	effective_status == "PARTIAL_SCOPE_BIFURCATE"
	_sc.other_standard_specifies_separation_or_initial_measurement == "YES"
} else := "APPLY_ASC606_SEPARATION_15_4B" if {
	effective_status == "PARTIAL_SCOPE_BIFURCATE"
	_sc.other_standard_specifies_separation_or_initial_measurement == "NO"
} else := "RESOLVED_BY_PASS2_JUDGMENT" if {
	effective_status == "PARTIAL_SCOPE_BIFURCATE"
	override_applied
} else := "NOT_APPLICABLE"

cited_asc_pointers contains ptr if {
	effective_status == "IN_SCOPE_FULL"
	some ptr in {"ASC 606-10-15-2", "ASC 606-10-15-3"}
}

cited_asc_pointers contains ptr if {
	effective_status == "OUT_OF_SCOPE"
	some ptr in {"ASC 606-10-15-2", "ASC 606-10-15-3"}
}

cited_asc_pointers contains "ASC 606-10-15-2(a)" if {
	"LEASE_ASC842" in excluded_components
}

cited_asc_pointers contains "ASC 606-10-15-2(b)" if {
	"INSURANCE_ASC944" in excluded_components
}

cited_asc_pointers contains "ASC 606-10-15-2(c)" if {
	"FINANCIAL_INSTRUMENT" in excluded_components
}

cited_asc_pointers contains "ASC 606-10-15-2(d)" if {
	"GUARANTEE_ASC460" in excluded_components
}

cited_asc_pointers contains "ASC 606-10-15-2(e)" if {
	"NONMONETARY_EXCHANGE_SAME_LINE" in excluded_components
}

cited_asc_pointers contains ptr if {
	effective_status == "PARTIAL_SCOPE_BIFURCATE"
	some ptr in {"ASC 606-10-15-4", "ASC 606-10-15-4(a)", "ASC 606-10-15-4(b)"}
}

policy_violations contains violation if {
	override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step0_scope",
		"pointers": ["ASC 606-10-15-4"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_handoffs := ["ASC606-H007"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC606-G001": {
		"status": _pt_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0200", "ASC606-L0206"],
		"emitted_handoffs": _pt_handoffs,
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
}
