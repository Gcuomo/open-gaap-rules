package usgaap.asc606.step5_recognition

import rego.v1

import data.usgaap.asc606.predicates.alternative_use as alt_use
import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.customer_acceptance as cust_acc
import data.usgaap.asc606.predicates.ip_functionality as ip_func
import data.usgaap.asc606.predicates.over_time_transfer as ot_xfer
import data.usgaap.asc606.predicates.right_to_payment_margin as rtp_margin
import data.usgaap.asc606.step2_obligations

valid_item_verdicts := {
	"ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE",
	"POINT_IN_TIME_FUNCTIONAL_IP",
	"OVER_TIME_SYMBOLIC_IP",
	"OVER_TIME_25_27A",
	"OVER_TIME_25_27B",
	"OVER_TIME_25_27C",
	"POINT_IN_TIME_25_30",
	"POINT_IN_TIME_BILL_AND_HOLD_MET",
	"DEFER_BILL_AND_HOLD_FAILED",
	"DEFER_PENDING_CUSTOMER_ACCEPTANCE",
}

_items := object.get(object.get(input, "facts", {}), "promised_items", [])

_excluded_step5_ids := step2_obligations.excluded_non_po_ids | step2_obligations.bundled_item_ids

_active_items := [item |
	some item in _items
	not step2_obligations.is_all_bundled_single_po
	not item.item_id in _excluded_step5_ids
]

_bundled_items := [item |
	some item in _items
	step2_obligations.is_all_bundled_single_po
	item.item_id in step2_obligations.bundled_item_ids
]

_bundled_raw_statuses := {_item_raw_status(item) | some item in _bundled_items}

_single_unanimous_bundled_status := st if {
	count(_bundled_raw_statuses) == 1
	some st in _bundled_raw_statuses
	st != "AMBIGUOUS_NEEDS_JUDGMENT"
}

_combined_bundle_raw_status := _single_unanimous_bundled_status if {
	_single_unanimous_bundled_status
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_combined_bundle_override_applied if {
	step2_obligations.is_all_bundled_single_po
	_combined_bundle_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step5_items.COMBINED_BUNDLE_PO
	_valid_item_override(slot)
}

_combined_bundle_override_rejected if {
	step2_obligations.is_all_bundled_single_po
	slot := input.resolved_judgments.step5_items.COMBINED_BUNDLE_PO
	not _valid_item_override(slot)
}

_combined_bundle_effective_status := _combined_bundle_raw_status if {
	_combined_bundle_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step5_items.COMBINED_BUNDLE_PO.verdict if {
	_combined_bundle_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_combined_bundle_ambiguities := {{
	"gate": "step5_items",
	"item_id": "COMBINED_BUNDLE_PO",
	"code": "COMBINED_BUNDLE_RECOGNITION_JUDGMENT",
	"pointers": ["ASC 606-10-25-22", "ASC 606-10-25-27", "ASC 606-10-25-30"],
	"question": "Determine the single recognition pattern (over-time vs. point-in-time) for the combined bundle performance obligation under ASC 606-10-25-22, 25-27, and 25-30.",
}} if {
	step2_obligations.is_all_bundled_single_po
	_combined_bundle_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

_combined_bundle_traps := {t |
	some item in _bundled_items
	some t in _item_traps(item)
}

_combined_bundle_pointers := _pointers_for_status(_combined_bundle_effective_status) | {"ASC 606-10-25-22"}

_bool_combined_applied := true if {
	_combined_bundle_override_applied
} else := false

_bool_combined_rejected := true if {
	_combined_bundle_override_rejected
} else := false

# ---------------------------------------------------------------------------
# Per-Item Pure Classification Functions (Mutually Exclusive Chains)
# ---------------------------------------------------------------------------

_eval_ip_raw(item) := "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE" if {
	item.ip_license_terms.consideration_includes_sales_or_usage_based_royalty == true
	item.ip_license_terms.ip_license_is_predominant_item_for_royalty == "CLEARLY_PREDOMINANT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	item.ip_license_terms.consideration_includes_sales_or_usage_based_royalty == true
	item.ip_license_terms.ip_license_is_predominant_item_for_royalty == "UNCLEAR"
} else := "POINT_IN_TIME_FUNCTIONAL_IP" if {
	ip_func.has_facts(item)
	ip_func.evaluate(item, object.get(input, "computed", {}), data.company_policy) == "FUNCTIONAL_IP"
} else := "OVER_TIME_SYMBOLIC_IP" if {
	ip_func.has_facts(item)
	ip_func.evaluate(item, object.get(input, "computed", {}), data.company_policy) == "SYMBOLIC_IP"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	ip_func.has_facts(item)
} else := "POINT_IN_TIME_FUNCTIONAL_IP" if {
	item.ip_license_terms.has_significant_standalone_functionality == true
	item.ip_license_terms.functionality_derived_from_ongoing_entity_activities == false
	item.ip_license_terms.entity_expected_to_undertake_activities_changing_ip_form_or_functionality == false
} else := "OVER_TIME_SYMBOLIC_IP" if {
	item.ip_license_terms.has_significant_standalone_functionality == false
	item.ip_license_terms.customer_ability_to_benefit_depends_on_ongoing_activities == true
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_bill_and_hold_all_criteria_met(pit) if {
	pit.bill_and_hold_substantive_reason_customer_requested == true
	pit.bill_and_hold_product_separately_identified == true
	pit.bill_and_hold_ready_for_physical_transfer == true
	pit.bill_and_hold_entity_cannot_use_or_redirect_product == true
}

_eval_point_in_time_raw(pit) := "POINT_IN_TIME_BILL_AND_HOLD_MET" if {
	pit.is_bill_and_hold_arrangement == true
	_bill_and_hold_all_criteria_met(pit)
} else := "DEFER_BILL_AND_HOLD_FAILED" if {
	pit.is_bill_and_hold_arrangement == true
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.tri_state(pit.has_customer_acceptance_clause) == "UNCLEAR"
} else := "DEFER_PENDING_CUSTOMER_ACCEPTANCE" if {
	common.tri_state(pit.has_customer_acceptance_clause) == "YES"
	cust_acc.has_facts(pit)
	cust_acc.evaluate(pit, {}, data.company_policy) == "DEFER_PENDING_CUSTOMER_ACCEPTANCE"
} else := "POINT_IN_TIME_25_30" if {
	common.tri_state(pit.has_customer_acceptance_clause) == "YES"
	cust_acc.has_facts(pit)
	cust_acc.evaluate(pit, {}, data.company_policy) == "ACCEPTANCE_FORMALITY_RECOGNIZE"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.tri_state(pit.has_customer_acceptance_clause) == "YES"
	cust_acc.has_facts(pit)
} else := "DEFER_PENDING_CUSTOMER_ACCEPTANCE" if {
	common.tri_state(pit.has_customer_acceptance_clause) == "YES"
	pit.acceptance_criteria_objectively_verifiable_by_entity in {
		"NO_SUBJECTIVE_CUSTOMER_SATISFACTION",
		"TRIAL_OR_EVALUATION_PERIOD",
	}
} else := "POINT_IN_TIME_25_30"

_effective_alt_use(item) := alt_use.evaluate(item, object.get(input, "computed", {}), data.company_policy) if {
	alt_use.has_facts(item)
} else := "NO_ALTERNATIVE_USE" if {
	item.over_time_facts.asset_has_alternative_use_to_entity in {
		"NO_CONTRACTUAL_RESTRICTION",
		"NO_PRACTICAL_LIMITATION",
	}
} else := "HAS_ALTERNATIVE_USE" if {
	item.over_time_facts.asset_has_alternative_use_to_entity == "YES"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_effective_margin_status(item) := rtp_margin.evaluate(item, object.get(input, "computed", {}), data.company_policy) if {
	rtp_margin.has_facts(item)
} else := "QUALIFIES_REASONABLE_MARGIN" if {
	item.over_time_facts.termination_payment_includes_reasonable_profit_margin == "YES_COST_PLUS_REASONABLE_MARGIN"
} else := "FAILS_COST_ONLY_OR_NONE" if {
	item.over_time_facts.termination_payment_includes_reasonable_profit_margin in {
		"NO_COST_ONLY_REIMBURSEMENT",
		"NO_PAYMENT_RIGHT",
	}
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_effective_25_27a(item) := ot_xfer.evaluate_25_27a(item, {}, {}) if {
	ot_xfer.has_facts(item)
} else := "YES" if {
	common.tri_state(item.over_time_facts.customer_simultaneously_receives_and_consumes_benefits) == "YES"
	common.tri_state(item.over_time_facts.another_entity_would_not_need_to_reperform_work) == "YES"
} else := "UNCLEAR" if {
	common.tri_state(item.over_time_facts.customer_simultaneously_receives_and_consumes_benefits) == "UNCLEAR"
} else := "UNCLEAR" if {
	common.tri_state(item.over_time_facts.customer_simultaneously_receives_and_consumes_benefits) == "YES"
	common.tri_state(item.over_time_facts.another_entity_would_not_need_to_reperform_work) == "UNCLEAR"
} else := "NO"

_effective_25_27b(item) := ot_xfer.evaluate_25_27b(item, {}, {}) if {
	ot_xfer.has_facts(item)
} else := common.tri_state(item.over_time_facts.entity_creates_or_enhances_asset_customer_controls)

_eval_non_ip_raw(item) := "OVER_TIME_25_27A" if {
	_effective_25_27a(item) == "YES"
} else := "OVER_TIME_25_27B" if {
	_effective_25_27b(item) == "YES"
} else := "OVER_TIME_25_27C" if {
	_effective_alt_use(item) == "NO_ALTERNATIVE_USE"
	item.over_time_facts.enforceable_right_to_payment_for_performance_completed == true
	_effective_margin_status(item) == "QUALIFIES_REASONABLE_MARGIN"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_effective_25_27a(item) == "UNCLEAR"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_effective_25_27b(item) == "UNCLEAR"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_effective_alt_use(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_effective_alt_use(item) == "NO_ALTERNATIVE_USE"
	item.over_time_facts.enforceable_right_to_payment_for_performance_completed == true
	_effective_margin_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := _eval_point_in_time_raw(item.point_in_time_facts)

_item_raw_status(item) := _eval_ip_raw(item) if {
	item.item_category == "IP_LICENSE"
} else := _eval_non_ip_raw(item)

# ---------------------------------------------------------------------------
# Per-Item Ambiguity Reasons (Bare ASC Coordinates Only)
# ---------------------------------------------------------------------------

_item_ambiguity_list(item) := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "IP_ROYALTY_PREDOMINANCE_JUDGMENT",
	"pointers": ["ASC 606-10-55-65", "ASC 606-10-55-65A"],
	"question": sprintf("Determine whether the IP license '%s' is the predominant item to which the sales- or usage-based royalty relates under ASC 606-10-55-65 and 55-65A.", [item.item_id]),
}] if {
	item.item_category == "IP_LICENSE"
	item.ip_license_terms.consideration_includes_sales_or_usage_based_royalty == true
	item.ip_license_terms.ip_license_is_predominant_item_for_royalty == "UNCLEAR"
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "IP_FUNCTIONAL_VS_SYMBOLIC_JUDGMENT",
	"pointers": [
		"ASC 606-10-55-58A",
		"ASC 606-10-55-59",
		"ASC 606-10-55-60",
		"ASC 606-10-55-62",
		"ASC 606-10-55-63",
	],
	"question": sprintf("Classify IP license '%s' as functional (point-in-time) versus symbolic (over-time) based on standalone functionality and ongoing activities under ASC 606-10-55-58A through 55-63.", [item.item_id]),
}] if {
	item.item_category == "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "OVER_TIME_25_27A_JUDGMENT",
	"pointers": ["ASC 606-10-25-27(a)", "ASC 606-10-25-27"],
	"question": sprintf("Evaluate whether the customer simultaneously receives and consumes the benefits of '%s' as the entity performs under ASC 606-10-25-27(a).", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	_is_25_27a_unclear(item)
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "OVER_TIME_25_27B_JUDGMENT",
	"pointers": ["ASC 606-10-25-27(b)", "ASC 606-10-25-27"],
	"question": sprintf("Evaluate whether the entity's performance creates or enhances an asset that the customer controls as it is created or enhanced for '%s' under ASC 606-10-25-27(b).", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	_effective_25_27b(item) == "UNCLEAR"
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "CUSTOMER_ACCEPTANCE_UNCLEAR",
	"pointers": ["ASC 606-10-25-30", "ASC 606-10-55-83", "ASC 606-10-55-84", "ASC 606-10-55-85", "ASC 606-10-55-86"],
	"question": sprintf("Determine whether contract terms for '%s' include a substantive customer acceptance clause that defers control transfer under ASC 606-10-55-83 through 55-86.", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	_is_acceptance_unclear(item)
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "ALTERNATIVE_USE_ECONOMIC_LOSS_TEST",
	"pointers": ["ASC 606-10-25-27(c)", "ASC 606-10-25-28", "ASC 606-10-55-8", "ASC 606-10-55-9"],
	"question": sprintf("Evaluate practical economic limitations and rework costs for redirecting item '%s' under ASC 606-10-25-27(c), 25-28, 55-8, and 55-9.", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	alt_use.has_facts(item)
	_effective_alt_use(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "STEP5_RIGHT_TO_PAYMENT_MARGIN_JUDGMENT",
	"pointers": ["ASC 606-10-25-27(c)", "ASC 606-10-25-29"],
	"question": sprintf("Evaluate whether the contractual termination payout for '%s' provides a reasonable profit margin for performance completed to date under ASC 606-10-25-27(c) and 25-29.", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	rtp_margin.has_facts(item)
	_effective_margin_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := [{
	"gate": "step5_items",
	"item_id": item.item_id,
	"code": "OVER_TIME_25_27C_JUDGMENT",
	"pointers": ["ASC 606-10-25-27(c)", "ASC 606-10-25-28", "ASC 606-10-25-29"],
	"question": sprintf("Evaluate alternative use and enforceable right to payment including a reasonable profit margin for item '%s' under ASC 606-10-25-27(c), 25-28, and 25-29.", [item.item_id]),
}] if {
	item.item_category != "IP_LICENSE"
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_is_25_27a_unclear(item) if {
	_effective_25_27a(item) == "UNCLEAR"
}

_is_acceptance_unclear(item) if {
	common.tri_state(item.point_in_time_facts.has_customer_acceptance_clause) == "UNCLEAR"
}

_is_acceptance_unclear(item) if {
	common.tri_state(item.point_in_time_facts.has_customer_acceptance_clause) == "YES"
	cust_acc.has_facts(item.point_in_time_facts)
	cust_acc.evaluate(item.point_in_time_facts, {}, data.company_policy) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_item_ambiguities(item) := {r | some r in _item_ambiguity_list(item)}

# ---------------------------------------------------------------------------
# Per-Item Pass-2 Override Gating (verified_gates_passed == true)
# ---------------------------------------------------------------------------

_valid_item_override(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_item_verdicts
}

_item_override_applied(item) if {
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step5_items[item.item_id]
	_valid_item_override(slot)
}

_item_override_rejected(item) if {
	slot := input.resolved_judgments.step5_items[item.item_id]
	not _valid_item_override(slot)
}

_item_effective_status(item) := _item_raw_status(item) if {
	_item_raw_status(item) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step5_items[item.item_id].verdict if {
	_item_override_applied(item)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Per-Item Traps & Bare ASC Pointers
# ---------------------------------------------------------------------------

_is_cost_only_margin(item) if {
	rtp_margin.is_cost_only(item)
}

_is_cost_only_margin(item) if {
	not rtp_margin.has_facts(item)
	item.over_time_facts.termination_payment_includes_reasonable_profit_margin == "NO_COST_ONLY_REIMBURSEMENT"
}

_item_cost_only_trap(item) := ["COST_ONLY_NO_REASONABLE_MARGIN_25_29"] if {
	item.item_category != "IP_LICENSE"
	_effective_alt_use(item) == "NO_ALTERNATIVE_USE"
	item.over_time_facts.enforceable_right_to_payment_for_performance_completed == true
	_is_cost_only_margin(item)
} else := []

_item_bill_and_hold_trap(item) := ["BILL_AND_HOLD_CRITERIA_UNMET_55_83"] if {
	_item_effective_status(item) == "DEFER_BILL_AND_HOLD_FAILED"
} else := []

_item_acceptance_trap(item) := ["SUBJECTIVE_OR_TRIAL_ACCEPTANCE_DEFERRAL_55_86"] if {
	_item_effective_status(item) == "DEFER_PENDING_CUSTOMER_ACCEPTANCE"
} else := []

_item_traps(item) := {t |
	some t in array.concat(
		_item_cost_only_trap(item),
		array.concat(_item_bill_and_hold_trap(item), _item_acceptance_trap(item)),
	)
}

_pointers_for_status("ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE") := {"ASC 606-10-55-65", "ASC 606-10-55-65A"}

_pointers_for_status("POINT_IN_TIME_FUNCTIONAL_IP") := {"ASC 606-10-55-59", "ASC 606-10-55-62"}

_pointers_for_status("OVER_TIME_SYMBOLIC_IP") := {"ASC 606-10-55-59", "ASC 606-10-55-60", "ASC 606-10-55-63"}

_pointers_for_status("OVER_TIME_25_27A") := {"ASC 606-10-25-27(a)"}

_pointers_for_status("OVER_TIME_25_27B") := {"ASC 606-10-25-27(b)"}

_pointers_for_status("OVER_TIME_25_27C") := {"ASC 606-10-25-27(c)", "ASC 606-10-25-28", "ASC 606-10-25-29"}

_pointers_for_status("POINT_IN_TIME_25_30") := {"ASC 606-10-25-30"}

_pointers_for_status("POINT_IN_TIME_BILL_AND_HOLD_MET") := {"ASC 606-10-25-30", "ASC 606-10-55-81", "ASC 606-10-55-83"}

_pointers_for_status("DEFER_BILL_AND_HOLD_FAILED") := {"ASC 606-10-55-81", "ASC 606-10-55-83"}

_pointers_for_status("DEFER_PENDING_CUSTOMER_ACCEPTANCE") := {"ASC 606-10-55-85", "ASC 606-10-55-86", "ASC 606-10-55-88"}

_pointers_for_status("AMBIGUOUS_NEEDS_JUDGMENT") := set()

_item_cited_pointers(item) := _pointers_for_status(_item_effective_status(item)) | {"ASC 606-10-25-29"} if {
	"COST_ONLY_NO_REASONABLE_MARGIN_25_29" in _item_traps(item)
} else := _pointers_for_status(_item_effective_status(item))

_bool_override_applied(item) := true if {
	_item_override_applied(item)
} else := false

_bool_override_rejected(item) := true if {
	_item_override_rejected(item)
} else := false

# ---------------------------------------------------------------------------
# Exported Per-Item Results & Module-Level Rollup
# ---------------------------------------------------------------------------

item_results[item.item_id] := {
	"raw_status": _item_raw_status(item),
	"ambiguity_reasons": _item_ambiguities(item),
	"effective_status": _item_effective_status(item),
	"override_applied": _bool_override_applied(item),
	"override_rejected": _bool_override_rejected(item),
	"traps_detected": _item_traps(item),
	"cited_asc_pointers": _item_cited_pointers(item),
} if {
	some item in _active_items
}

item_results["COMBINED_BUNDLE_PO"] := {
	"raw_status": _combined_bundle_raw_status,
	"ambiguity_reasons": _combined_bundle_ambiguities,
	"effective_status": _combined_bundle_effective_status,
	"override_applied": _bool_combined_applied,
	"override_rejected": _bool_combined_rejected,
	"traps_detected": _combined_bundle_traps,
	"cited_asc_pointers": _combined_bundle_pointers,
} if {
	step2_obligations.is_all_bundled_single_po
}

ambiguity_reasons contains h if {
	some item in _active_items
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _item_ambiguities(item)
}

ambiguity_reasons contains h if {
	step2_obligations.is_all_bundled_single_po
	_combined_bundle_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _combined_bundle_ambiguities
}

active_judgment_handoffs := ambiguity_reasons

_any_item_raw_ambiguous if {
	some item in _active_items
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_item_raw_ambiguous if {
	step2_obligations.is_all_bundled_single_po
	_combined_bundle_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_item_effective_ambiguous if {
	some item in _active_items
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_item_effective_ambiguous if {
	step2_obligations.is_all_bundled_single_po
	_combined_bundle_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_item_raw_ambiguous
} else := "ALL_ITEMS_RESOLVED"

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_item_effective_ambiguous
} else := "ALL_ITEMS_RESOLVED"

policy_violations contains violation if {
	some item in _active_items
	_item_override_rejected(item)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step5_items",
		"item_id": item.item_id,
		"pointers": ["ASC 606-10-25-23", "ASC 606-10-25-30"],
	}
}

policy_violations contains violation if {
	_combined_bundle_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step5_items",
		"item_id": "COMBINED_BUNDLE_PO",
		"pointers": ["ASC 606-10-25-22", "ASC 606-10-25-23", "ASC 606-10-25-30"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_eval_items := _bundled_items if {
	step2_obligations.is_all_bundled_single_po
} else := _active_items

_pt_has_ip_item if {
	some item in _pt_eval_items
	item.item_category == "IP_LICENSE"
}

_pt_has_alt_use_facts if {
	some item in _pt_eval_items
	otf := object.get(item, "over_time_facts", {})
	object.get(otf, "alternative_use_facts", null) != null
}

_pt_has_payment_margin_facts if {
	some item in _pt_eval_items
	otf := object.get(item, "over_time_facts", {})
	object.get(otf, "payment_margin_facts", null) != null
}

_pt_has_over_time_ab_facts if {
	some item in _pt_eval_items
	otf := object.get(item, "over_time_facts", {})
	object.get(otf, "over_time_ab_facts", null) != null
}

_pt_has_acceptance_clause if {
	some item in _pt_eval_items
	pit := object.get(item, "point_in_time_facts", {})
	object.get(pit, "has_customer_acceptance_clause", false) == true
}

_pt_step5_pointers := sort([p |
	some res in item_results
	some p in res.cited_asc_pointers
])

_pt_g016_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_g016_handoffs := ["ASC606-H023"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_pt_g017_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0127", "ASC606-L0125"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-55-58A", "ASC 606-10-55-59", "ASC 606-10-55-62"],
} if {
	_pt_has_ip_item
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED_NON_IP",
	"pruned_by_leaf": "ASC606-L0127",
	"used_leaves": ["ASC606-L0127"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g018_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0130", "ASC606-L0132"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-27(c)", "ASC 606-10-25-28", "ASC 606-10-55-8"],
} if {
	_pt_has_alt_use_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0135",
	"used_leaves": ["ASC606-L0135"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g019_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0143"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-27(c)", "ASC 606-10-25-29"],
} if {
	_pt_has_payment_margin_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0135",
	"used_leaves": ["ASC606-L0135"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g020_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0138", "ASC606-L0139"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-27(a)", "ASC 606-10-25-27(b)"],
} if {
	_pt_has_over_time_ab_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0135",
	"used_leaves": ["ASC606-L0135"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g021_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0156", "ASC606-L0147"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-55-83", "ASC 606-10-55-85"],
} if {
	_pt_has_acceptance_clause
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0156",
	"used_leaves": ["ASC606-L0156"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

proof_trace := {
	"ASC606-G016": {
		"status": _pt_g016_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0127", "ASC606-L0135", "ASC606-L0156", "ASC606-L0157"],
		"emitted_handoffs": _pt_g016_handoffs,
		"asc_pointers": _pt_step5_pointers,
	},
	"ASC606-G017": _pt_g017_trace,
	"ASC606-G018": _pt_g018_trace,
	"ASC606-G019": _pt_g019_trace,
	"ASC606-G020": _pt_g020_trace,
	"ASC606-G021": _pt_g021_trace,
}
