package usgaap.asc606.step3_price

import rego.v1

import data.usgaap.asc606.predicates.concession_history as ch

_pt := input.facts.pricing_terms

_policy := data.company_policy.asc606.step3_price

_vc_items := object.get(_pt, "variable_consideration_items", [])

_fin := object.get(_pt, "financing_component_terms", {
	"months_between_transfer_and_payment": 0,
	"payment_timing_reason": "STANDARD_COMMERCIAL_TERMS",
	"stated_interest_rate_differs_materially_from_market": false,
})

_nc := object.get(_pt, "noncash_consideration", {
	"has_noncash_consideration": false,
	"fair_value_reasonably_estimable": "NOT_APPLICABLE",
	"variability_due_to_form_only": false,
})

_cpc := object.get(_pt, "consideration_payable_to_customer_terms", {
	"transfers_distinct_good_or_service_to_entity": "NOT_APPLICABLE",
	"fair_value_of_distinct_good_reasonably_estimable": "NOT_APPLICABLE",
	"payment_exceeds_fair_value": false,
})

_sales_tax_collected := object.get(_pt, "sales_taxes_collected_from_customer", false)

_proposed_sales_tax := object.get(_pt, "proposed_sales_tax_treatment", "NONE")

_proposed_financing := object.get(_pt, "proposed_financing_treatment", "NONE")

_valid_slot(slot, allowed) if {
	slot.verified_gates_passed == true
	slot.verdict in allowed
}

# ---------------------------------------------------------------------------
# Sub-gate 3A: Variable Consideration & Constraint (ASC 606-10-32-5..12)
# ---------------------------------------------------------------------------

valid_vc_verdicts := {
	"INCLUDE_UNCONSTRAINED",
	"CONSTRAIN_PARTIAL",
	"CONSTRAIN_TO_ZERO",
}

_has_vc_constraint_risk(vc) if {
	vc.volatility_and_external_factors_high == true
}

_has_vc_constraint_risk(vc) if {
	vc.limited_predictive_experience == true
}

_has_vc_constraint_risk(vc) if {
	vc.broad_range_of_possible_amounts == true
}

_has_vc_constraint_risk(vc) if {
	vc.long_resolution_period == true
}

_vc_raw_status(vc) := "CONSTRAIN_TO_ZERO" if {
	vc.constrained_amount_deterministically_zero == true
} else := "INCLUDE_UNCONSTRAINED" if {
	not _has_vc_constraint_risk(vc)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_vc_override_applied(vc) if {
	_vc_raw_status(vc) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step3_vc_constraint[vc.vc_id]
	_valid_slot(slot, valid_vc_verdicts)
}

_vc_override_rejected(vc) if {
	slot := input.resolved_judgments.step3_vc_constraint[vc.vc_id]
	not _valid_slot(slot, valid_vc_verdicts)
}

_vc_effective_status(vc) := _vc_raw_status(vc) if {
	_vc_raw_status(vc) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step3_vc_constraint[vc.vc_id].verdict if {
	_vc_override_applied(vc)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_vc_bool_applied(vc) := true if {
	_vc_override_applied(vc)
} else := false

_vc_bool_rejected(vc) := true if {
	_vc_override_rejected(vc)
} else := false

vc_results[vc.vc_id] := {
	"recommended_estimation_method": object.get(
		_policy.vc_estimation_method_defaults,
		vc.outcome_structure,
		"EXPECTED_VALUE",
	),
	"raw_status": _vc_raw_status(vc),
	"effective_status": _vc_effective_status(vc),
	"override_applied": _vc_bool_applied(vc),
	"override_rejected": _vc_bool_rejected(vc),
} if {
	_pt.has_variable_consideration == true
	some vc in _vc_items
}

_vc_missing_items if {
	_pt.has_variable_consideration == true
	count(_vc_items) == 0
}

_any_vc_raw_ambiguous if {
	_vc_missing_items
}

_any_vc_raw_ambiguous if {
	_pt.has_variable_consideration == true
	some vc in _vc_items
	_vc_raw_status(vc) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_vc_effective_ambiguous if {
	_vc_missing_items
}

_any_vc_effective_ambiguous if {
	_pt.has_variable_consideration == true
	some vc in _vc_items
	_vc_effective_status(vc) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

# ---------------------------------------------------------------------------
# Sub-gate 3A2: Layer 0 Concession History Telemetry (ASC 606-10-32-6..7)
# ---------------------------------------------------------------------------

valid_concession_verdicts := {
	"NO_IMPLIED_CONCESSION",
	"IMPLIED_PRICE_CONCESSION_EXISTS",
}

concession_history_raw_status := "NOT_PROVIDED" if {
	not ch.has_facts(_pt)
} else := "NO_IMPLIED_CONCESSION" if {
	ch.evaluate(_pt, object.get(input, "computed", {}), data.company_policy) == "NO_IMPLIED_CONCESSION"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

default _ch_override_applied := false

_ch_override_applied if {
	concession_history_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step3_concession_history
	_valid_slot(slot, valid_concession_verdicts)
}

default _ch_override_rejected := false

_ch_override_rejected if {
	ch.has_facts(_pt)
	slot := input.resolved_judgments.step3_concession_history
	not _valid_slot(slot, valid_concession_verdicts)
}

concession_history_effective_status := concession_history_raw_status if {
	concession_history_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step3_concession_history.verdict if {
	_ch_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 3B: Significant Financing Component (ASC 606-10-32-15..20)
# ---------------------------------------------------------------------------

valid_financing_verdicts := {
	"SIGNIFICANT_FINANCING_ADJUST",
	"NO_SIGNIFICANT_FINANCING",
}

financing_raw_status := "NO_SIGNIFICANT_FINANCING" if {
	_pt.has_significant_financing_terms == false
} else := "EXPEDIENT_1YR_NO_ADJUSTMENT" if {
	_fin.months_between_transfer_and_payment <= 12
	_policy.elect_1yr_financing_expedient == true
} else := "NO_SIGNIFICANT_FINANCING_32_17" if {
	_fin.payment_timing_reason in {
		"CUSTOMER_DISCRETION",
		"VARIABLE_NON_CONTROLLED_EVENT",
		"PERFORMANCE_PROTECTION_OR_RETENTION",
	}
} else := "SIGNIFICANT_FINANCING_ADJUST" if {
	_fin.payment_timing_reason == "EXPLICIT_FINANCING_BENEFIT"
	_fin.stated_interest_rate_differs_materially_from_market == true
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

default _fin_override_applied := false

_fin_override_applied if {
	financing_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step3_financing
	_valid_slot(slot, valid_financing_verdicts)
}

default _fin_override_rejected := false

_fin_override_rejected if {
	slot := input.resolved_judgments.step3_financing
	not _valid_slot(slot, valid_financing_verdicts)
}

financing_effective_status := financing_raw_status if {
	financing_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step3_financing.verdict if {
	_fin_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 3C: Noncash Consideration (ASC 606-10-32-21..24)
# ---------------------------------------------------------------------------

valid_noncash_verdicts := {
	"MEASURE_AT_INCEPTION_FV",
	"MEASURE_VIA_PROMISED_SSP",
}

noncash_raw_status := "NO_NONCASH_CONSIDERATION" if {
	_nc.has_noncash_consideration == false
} else := "MEASURE_AT_INCEPTION_FV" if {
	_nc.fair_value_reasonably_estimable == "YES_OBSERVABLE_AT_INCEPTION"
} else := "MEASURE_VIA_PROMISED_SSP" if {
	_nc.fair_value_reasonably_estimable == "NO_USE_SSP_OF_PROMISED_GOODS"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

default _nc_override_applied := false

_nc_override_applied if {
	noncash_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step3_noncash
	_valid_slot(slot, valid_noncash_verdicts)
}

default _nc_override_rejected := false

_nc_override_rejected if {
	slot := input.resolved_judgments.step3_noncash
	not _valid_slot(slot, valid_noncash_verdicts)
}

noncash_effective_status := noncash_raw_status if {
	noncash_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step3_noncash.verdict if {
	_nc_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 3D: Consideration Payable to Customer (ASC 606-10-32-25..27)
# ---------------------------------------------------------------------------

valid_payable_verdicts := {
	"REDUCTION_OF_TRANSACTION_PRICE",
	"SEPARATE_PURCHASE_AT_FV",
	"SPLIT_PURCHASE_AND_REDUCTION",
}

payable_to_customer_raw_status := "NO_PAYABLE_TO_CUSTOMER" if {
	_pt.consideration_payable_to_customer == false
} else := "REDUCTION_OF_TRANSACTION_PRICE" if {
	_cpc.transfers_distinct_good_or_service_to_entity == "NO"
} else := "REDUCTION_OF_TRANSACTION_PRICE" if {
	_cpc.transfers_distinct_good_or_service_to_entity == "YES"
	_cpc.fair_value_of_distinct_good_reasonably_estimable == "NO"
} else := "SEPARATE_PURCHASE_AT_FV" if {
	_cpc.transfers_distinct_good_or_service_to_entity == "YES"
	_cpc.fair_value_of_distinct_good_reasonably_estimable == "YES"
	_cpc.payment_exceeds_fair_value == false
} else := "SPLIT_PURCHASE_AND_REDUCTION" if {
	_cpc.transfers_distinct_good_or_service_to_entity == "YES"
	_cpc.fair_value_of_distinct_good_reasonably_estimable == "YES"
	_cpc.payment_exceeds_fair_value == true
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

default _cpc_override_applied := false

_cpc_override_applied if {
	payable_to_customer_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step3_payable_to_customer
	_valid_slot(slot, valid_payable_verdicts)
}

default _cpc_override_rejected := false

_cpc_override_rejected if {
	slot := input.resolved_judgments.step3_payable_to_customer
	not _valid_slot(slot, valid_payable_verdicts)
}

payable_to_customer_effective_status := payable_to_customer_raw_status if {
	payable_to_customer_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step3_payable_to_customer.verdict if {
	_cpc_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sales Tax Election (ASC 606-10-32-2A)
# ---------------------------------------------------------------------------

sales_tax_treatment := "NO_SALES_TAX_COLLECTED" if {
	_sales_tax_collected == false
} else := "EXCLUDE_FROM_TRANSACTION_PRICE_32_2A" if {
	_policy.elect_sales_tax_exclusion == true
} else := "ASSESS_PRINCIPAL_VS_AGENT_FOR_TAX"

# ---------------------------------------------------------------------------
# Module-Level Three-Valued Contract & Handoffs
# ---------------------------------------------------------------------------

ambiguity_reasons contains reason if {
	_vc_missing_items
	reason := {
		"gate": "step3_vc_constraint",
		"code": "VARIABLE_CONSIDERATION_ITEMS_UNSPECIFIED",
		"pointers": ["ASC 606-10-32-5", "ASC 606-10-32-11"],
		"question": "Specify variable consideration items and constraint indicators under ASC 606-10-32-5 through 32-12.",
	}
}

ambiguity_reasons contains reason if {
	_pt.has_variable_consideration == true
	some vc in _vc_items
	_vc_effective_status(vc) == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step3_vc_constraint",
		"vc_id": vc.vc_id,
		"code": "VARIABLE_CONSIDERATION_CONSTRAINT",
		"pointers": ["ASC 606-10-32-11", "ASC 606-10-32-12"],
		"question": sprintf("Assess the probability and magnitude of a significant revenue reversal for variable consideration item '%s' under ASC 606-10-32-11 and 32-12.", [vc.vc_id]),
	}
}

ambiguity_reasons contains reason if {
	concession_history_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step3_concession_history",
		"code": "IMPLIED_CONCESSION_HISTORY_EVALUATION",
		"pointers": ["ASC 606-10-32-6", "ASC 606-10-32-7"],
		"question": "Evaluate historical segment credit-memo frequency and concession magnitude to determine whether an implied price concession exists under ASC 606-10-32-6 and 32-7.",
	}
}

ambiguity_reasons contains reason if {
	financing_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step3_financing",
		"code": "SIGNIFICANT_FINANCING_JUDGMENT",
		"pointers": [
			"ASC 606-10-32-15",
			"ASC 606-10-32-16",
			"ASC 606-10-32-17",
			"ASC 606-10-32-18",
		],
		"question": "Determine whether timing of payments provides a significant financing benefit requiring adjustment under ASC 606-10-32-15 through 32-20.",
	}
}

ambiguity_reasons contains reason if {
	noncash_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step3_noncash",
		"code": "NONCASH_VALUATION_JUDGMENT",
		"pointers": ["ASC 606-10-32-21", "ASC 606-10-32-22", "ASC 606-10-32-23"],
		"question": "Evaluate whether noncash consideration fair value is reasonably estimable at contract inception under ASC 606-10-32-21 through 32-24.",
	}
}

ambiguity_reasons contains reason if {
	payable_to_customer_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step3_payable_to_customer",
		"code": "PAYABLE_TO_CUSTOMER_JUDGMENT",
		"pointers": ["ASC 606-10-32-25", "ASC 606-10-32-26", "ASC 606-10-32-27"],
		"question": "Determine whether consideration payable to the customer is in exchange for a distinct good or service at estimable fair value or reduces transaction price under ASC 606-10-32-25 through 32-27.",
	}
}

active_judgment_handoffs := ambiguity_reasons

_any_raw_ambiguous if {
	_any_vc_raw_ambiguous
}

_any_raw_ambiguous if {
	concession_history_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_raw_ambiguous if {
	financing_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_raw_ambiguous if {
	noncash_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_raw_ambiguous if {
	payable_to_customer_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	_any_vc_effective_ambiguous
}

_any_effective_ambiguous if {
	concession_history_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	financing_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	noncash_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	payable_to_customer_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_raw_ambiguous
} else := "TRANSACTION_PRICE_DETERMINED"

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_effective_ambiguous
} else := "TRANSACTION_PRICE_DETERMINED"

# ---------------------------------------------------------------------------
# Bare ASC Pointers & Policy Violations (Trap T-06 & Unverified Overrides)
# ---------------------------------------------------------------------------

cited_asc_pointers contains "ASC 606-10-32-2"

cited_asc_pointers contains "ASC 606-10-32-2A" if {
	sales_tax_treatment == "EXCLUDE_FROM_TRANSACTION_PRICE_32_2A"
}

cited_asc_pointers contains ptr if {
	_pt.has_variable_consideration == true
	some ptr in {"ASC 606-10-32-5", "ASC 606-10-32-8", "ASC 606-10-32-11"}
}

cited_asc_pointers contains ptr if {
	ch.has_facts(_pt)
	some ptr in {"ASC 606-10-32-6", "ASC 606-10-32-7"}
}

cited_asc_pointers contains "ASC 606-10-32-18" if {
	financing_effective_status == "EXPEDIENT_1YR_NO_ADJUSTMENT"
}

cited_asc_pointers contains "ASC 606-10-32-17" if {
	financing_effective_status == "NO_SIGNIFICANT_FINANCING_32_17"
}

cited_asc_pointers contains ptr if {
	financing_effective_status == "SIGNIFICANT_FINANCING_ADJUST"
	some ptr in {"ASC 606-10-32-15", "ASC 606-10-32-16"}
}

cited_asc_pointers contains ptr if {
	_pt.consideration_payable_to_customer == true
	some ptr in {"ASC 606-10-32-25", "ASC 606-10-32-26"}
}

# Trap T-06: Silent deviation from active company policy election (32-18)
policy_violations contains violation if {
	_pt.has_significant_financing_terms == true
	_fin.months_between_transfer_and_payment <= 12
	_policy.elect_1yr_financing_expedient == true
	_proposed_financing == "ADJUST_FOR_FINANCING"
	violation := {
		"code": "POLICY_ELECTION_DEVIATION_32_18",
		"trap_id": "T-06",
		"proposed_treatment": _proposed_financing,
		"required_policy_treatment": "EXPEDIENT_1YR_NO_ADJUSTMENT",
		"pointers": ["ASC 606-10-32-18"],
	}
}

policy_violations contains violation if {
	_pt.has_significant_financing_terms == true
	_fin.months_between_transfer_and_payment <= 12
	_policy.elect_1yr_financing_expedient == false
	_proposed_financing == "APPLY_1YR_EXPEDIENT"
	violation := {
		"code": "POLICY_ELECTION_DEVIATION_32_18",
		"trap_id": "T-06",
		"proposed_treatment": _proposed_financing,
		"required_policy_treatment": "ASSESS_SIGNIFICANT_FINANCING_NO_EXPEDIENT",
		"pointers": ["ASC 606-10-32-15", "ASC 606-10-32-18"],
	}
}

# Trap T-06: Silent deviation from active company policy election (32-2A)
policy_violations contains violation if {
	_sales_tax_collected == true
	_policy.elect_sales_tax_exclusion == true
	_proposed_sales_tax == "INCLUDE_GROSS_IN_TP"
	violation := {
		"code": "POLICY_ELECTION_DEVIATION_32_2A",
		"trap_id": "T-06",
		"proposed_treatment": _proposed_sales_tax,
		"required_policy_treatment": "EXCLUDE_FROM_TRANSACTION_PRICE_32_2A",
		"pointers": ["ASC 606-10-32-2A"],
	}
}

policy_violations contains violation if {
	_pt.has_variable_consideration == true
	some vc in _vc_items
	_vc_override_rejected(vc)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step3_vc_constraint",
		"vc_id": vc.vc_id,
		"pointers": ["ASC 606-10-32-11", "ASC 606-10-32-12"],
	}
}

policy_violations contains violation if {
	_ch_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step3_concession_history",
		"pointers": ["ASC 606-10-32-6", "ASC 606-10-32-7"],
	}
}

policy_violations contains violation if {
	_fin_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step3_financing",
		"pointers": ["ASC 606-10-32-15", "ASC 606-10-32-18"],
	}
}

policy_violations contains violation if {
	_nc_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step3_noncash",
		"pointers": ["ASC 606-10-32-21", "ASC 606-10-32-22"],
	}
}

policy_violations contains violation if {
	_cpc_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step3_payable_to_customer",
		"pointers": ["ASC 606-10-32-25", "ASC 606-10-32-26"],
	}
}

gate_trace := {
	"variable_consideration": vc_results,
	"concession_history": {
		"raw_status": concession_history_raw_status,
		"effective_status": concession_history_effective_status,
		"override_applied": _ch_override_applied,
		"override_rejected": _ch_override_rejected,
	},
	"financing": {
		"raw_status": financing_raw_status,
		"effective_status": financing_effective_status,
		"override_applied": _fin_override_applied,
		"override_rejected": _fin_override_rejected,
	},
	"noncash_consideration": {
		"raw_status": noncash_raw_status,
		"effective_status": noncash_effective_status,
		"override_applied": _nc_override_applied,
		"override_rejected": _nc_override_rejected,
	},
	"payable_to_customer": {
		"raw_status": payable_to_customer_raw_status,
		"effective_status": payable_to_customer_effective_status,
		"override_applied": _cpc_override_applied,
		"override_rejected": _cpc_override_rejected,
	},
	"sales_tax_treatment": sales_tax_treatment,
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_handoff_id_by_gate := {
	"step3_concession_history": "ASC606-H015",
	"step3_financing": "ASC606-H016",
	"step3_noncash": "ASC606-H017",
	"step3_payable_to_customer": "ASC606-H018",
	"step3_vc_constraint": "ASC606-H019",
}

_pt_emitted_handoffs(target_gates) := sort([hid |
	some h in active_judgment_handoffs
	h.gate in target_gates
	hid := _pt_handoff_id_by_gate[h.gate]
])

_pt_has_concession_facts if {
	pt := object.get(object.get(input, "facts", {}), "pricing_terms", {})
	object.get(pt, "concession_history_facts", null) != null
}

_pt_g010_status := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step3_financing", "step3_noncash", "step3_payable_to_customer", "step3_vc_constraint"})) > 0
} else := "EVALUATED"

_pt_g012_status := "EXPLICITLY_PRUNED" if {
	not _pt_has_concession_facts
} else := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step3_concession_history"})) > 0
} else := "EVALUATED"

_pt_g012_pruned_by := "ASC606-L0091" if {
	not _pt_has_concession_facts
} else := null

proof_trace := {
	"ASC606-G010": {
		"status": _pt_g010_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0091", "ASC606-L0090", "ASC606-L0082"],
		"emitted_handoffs": _pt_emitted_handoffs({"step3_financing", "step3_noncash", "step3_payable_to_customer", "step3_vc_constraint"}),
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G011": {
		"status": "EXPLICITLY_PRUNED",
		"effective_status": "PRUNED_MODIFICATION_ONLY",
		"pruned_by_leaf": "ASC606-L0091",
		"used_leaves": [],
		"emitted_handoffs": [],
		"asc_pointers": [],
	},
	"ASC606-G012": {
		"status": _pt_g012_status,
		"effective_status": concession_history_effective_status,
		"pruned_by_leaf": _pt_g012_pruned_by,
		"used_leaves": ["ASC606-L0079", "ASC606-L0091"],
		"emitted_handoffs": _pt_emitted_handoffs({"step3_concession_history"}),
		"asc_pointers": ["ASC 606-10-32-6", "ASC 606-10-32-7"],
	},
}
