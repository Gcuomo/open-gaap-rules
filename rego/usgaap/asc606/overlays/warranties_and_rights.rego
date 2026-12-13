package usgaap.asc606.overlays.warranties_and_rights

import rego.v1

import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.warranty_nature as wn

_asc606_policy := object.get(data.company_policy, "asc606", {})

_mr_trivial_max_pct := object.get(_asc606_policy, "material_right_trivial_max_pct", 0.02)

_mr_clear_min_pct := object.get(_asc606_policy, "material_right_clear_min_pct", 0.10)

valid_warranty_verdicts := {
	"SERVICE_WARRANTY_DISTINCT_PO",
	"ASSURANCE_WARRANTY_ASC460",
}

valid_option_verdicts := {
	"MATERIAL_RIGHT_DISTINCT_PO",
	"NO_MATERIAL_RIGHT",
}

_items := input.facts.promised_items

_is_option_item(item) if {
	item.warranty_and_option_terms.grants_future_discount_option == true
}

_is_warranty_item(item) if {
	not _is_option_item(item)
	item.item_category == "WARRANTY"
	item.warranty_and_option_terms != null
}

_is_warranty_item(item) if {
	not _is_option_item(item)
	item.warranty_and_option_terms != null
	item.warranty_and_option_terms.grants_future_discount_option == false
}

_is_target_item(item) if {
	_is_option_item(item)
}

_is_target_item(item) if {
	_is_warranty_item(item)
}

_allowed_verdicts(item) := valid_option_verdicts if {
	_is_option_item(item)
} else := valid_warranty_verdicts

_item_incremental_discount(item) := val if {
	by_item := object.get(object.get(input, "computed", {}), "incremental_option_discount_pct_by_item", {})
	val := by_item[item.item_id]
	val != null
} else := val if {
	val := object.get(object.get(input, "computed", {}), "incremental_option_discount_pct", null)
	val != null
} else := max([0, opt - std]) if {
	wo := item.warranty_and_option_terms
	opt := object.get(wo, "option_discount_pct", null)
	std := object.get(wo, "standard_customer_discount_pct", null)
	opt != null
	std != null
}

_has_numeric_option_discount(item) if {
	_item_incremental_discount(item) >= 0
}

_item_raw_status(item) := "MATERIAL_RIGHT_DISTINCT_PO" if {
	_is_option_item(item)
	_has_numeric_option_discount(item)
	_item_incremental_discount(item) >= _mr_clear_min_pct
} else := "NO_MATERIAL_RIGHT" if {
	_is_option_item(item)
	_has_numeric_option_discount(item)
	_item_incremental_discount(item) <= _mr_trivial_max_pct
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_is_option_item(item)
	_has_numeric_option_discount(item)
} else := "MATERIAL_RIGHT_DISTINCT_PO" if {
	_is_option_item(item)
	common.tri_state(object.get(item.warranty_and_option_terms, "option_discount_is_incremental_to_similar_customers", "UNCLEAR")) == "YES"
} else := "NO_MATERIAL_RIGHT" if {
	_is_option_item(item)
	common.tri_state(object.get(item.warranty_and_option_terms, "option_discount_is_incremental_to_similar_customers", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_is_option_item(item)
} else := "SERVICE_WARRANTY_DISTINCT_PO" if {
	_is_warranty_item(item)
	item.warranty_and_option_terms.customer_can_purchase_warranty_separately == true
} else := wn.evaluate(item, {}, data.company_policy) if {
	_is_warranty_item(item)
	wn.has_facts(item)
} else := "SERVICE_WARRANTY_DISTINCT_PO" if {
	_is_warranty_item(item)
	common.tri_state(object.get(item.warranty_and_option_terms, "warranty_provides_service_beyond_spec_assurance", "UNCLEAR")) == "YES"
} else := "ASSURANCE_WARRANTY_ASC460" if {
	_is_warranty_item(item)
	item.warranty_and_option_terms.customer_can_purchase_warranty_separately == false
	common.tri_state(object.get(item.warranty_and_option_terms, "warranty_provides_service_beyond_spec_assurance", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_valid_slot(slot, allowed) if {
	slot.verified_gates_passed == true
	slot.verdict in allowed
}

_item_override_applied(item) if {
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.warranties_and_rights_items[item.item_id]
	_valid_slot(slot, _allowed_verdicts(item))
}

_item_override_rejected(item) if {
	slot := input.resolved_judgments.warranties_and_rights_items[item.item_id]
	not _valid_slot(slot, _allowed_verdicts(item))
}

_item_effective_status(item) := _item_raw_status(item) if {
	_item_raw_status(item) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.warranties_and_rights_items[item.item_id].verdict if {
	_item_override_applied(item)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_bool_applied(item) := true if {
	_item_override_applied(item)
} else := false

_bool_rejected(item) := true if {
	_item_override_rejected(item)
} else := false

_item_ambiguity_list(item) := [{
	"gate": "warranties_and_rights_items",
	"item_id": item.item_id,
	"code": "MATERIAL_RIGHT_ASSESSMENT",
	"pointers": ["ASC 606-10-55-42", "ASC 606-10-55-43"],
	"question": sprintf("Determine whether option item '%s' provides a material right incremental to discounts offered to similar customers under ASC 606-10-55-42 and 55-43.", [item.item_id]),
}] if {
	_is_option_item(item)
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := [{
	"gate": "warranties_and_rights_items",
	"item_id": item.item_id,
	"code": "WARRANTY_NATURE_JUDGMENT",
	"pointers": ["ASC 606-10-55-30", "ASC 606-10-55-32", "ASC 606-10-55-33"],
	"question": sprintf("Assess whether warranty item '%s' provides a service beyond assurance of agreed-upon specifications under ASC 606-10-55-30 through 55-33.", [item.item_id]),
}] if {
	_is_warranty_item(item)
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_item_ambiguities(item) := {r | some r in _item_ambiguity_list(item)}

item_results[item.item_id] := {
	"raw_status": _item_raw_status(item),
	"effective_status": _item_effective_status(item),
	"ambiguity_reasons": _item_ambiguities(item),
	"override_applied": _bool_applied(item),
	"override_rejected": _bool_rejected(item),
} if {
	some item in _items
	_is_target_item(item)
}

excluded_assurance_warranty_ids contains item.item_id if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "ASSURANCE_WARRANTY_ASC460"
}

excluded_non_material_right_ids contains item.item_id if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "NO_MATERIAL_RIGHT"
}

excluded_non_po_ids := excluded_assurance_warranty_ids | excluded_non_material_right_ids

distinct_service_warranty_ids contains item.item_id if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "SERVICE_WARRANTY_DISTINCT_PO"
}

distinct_material_right_ids contains item.item_id if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "MATERIAL_RIGHT_DISTINCT_PO"
}

ambiguity_reasons contains h if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _item_ambiguities(item)
}

active_judgment_handoffs := ambiguity_reasons

_any_raw_ambiguous if {
	some item in _items
	_is_target_item(item)
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_raw_ambiguous
} else := "WARRANTIES_AND_RIGHTS_RESOLVED"

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_effective_ambiguous
} else := "WARRANTIES_AND_RIGHTS_RESOLVED"

cited_asc_pointers contains ptr if {
	count(excluded_assurance_warranty_ids) > 0
	some ptr in {"ASC 606-10-55-30", "ASC 460-10-15-1"}
}

cited_asc_pointers contains "ASC 606-10-55-32" if {
	count(distinct_service_warranty_ids) > 0
}

cited_asc_pointers contains "ASC 606-10-55-42" if {
	count(distinct_material_right_ids) > 0
}

cited_asc_pointers contains "ASC 606-10-55-43" if {
	count(excluded_non_material_right_ids) > 0
}

policy_violations contains violation if {
	some item in _items
	_is_target_item(item)
	_item_override_rejected(item)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "warranties_and_rights_items",
		"item_id": item.item_id,
		"pointers": ["ASC 606-10-55-30", "ASC 606-10-55-32", "ASC 606-10-55-42"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_has_warranty_or_option if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	object.get(item, "warranty_and_option_terms", null) != null
}

_pt_has_warranty_or_option if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	item.item_category in {"WARRANTY", "OPTION_MATERIAL_RIGHT"}
}

_pt_has_warranty_facts if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	wt := object.get(item, "warranty_and_option_terms", {})
	object.get(wt, "warranty_facts", null) != null
}

_pt_g024_status := "EXPLICITLY_PRUNED" if {
	not _pt_has_warranty_or_option
} else := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_g024_pruned_by := "ASC606-L0127" if {
	not _pt_has_warranty_or_option
} else := null

_pt_g024_handoffs := ["ASC606-H024"] if {
	_pt_has_warranty_or_option
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_pt_g025_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0195", "ASC606-L0197"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-55-31", "ASC 606-10-55-32"],
} if {
	_pt_has_warranty_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0127",
	"used_leaves": ["ASC606-L0127"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

proof_trace := {
	"ASC606-G024": {
		"status": _pt_g024_status,
		"effective_status": effective_status,
		"pruned_by_leaf": _pt_g024_pruned_by,
		"used_leaves": ["ASC606-L0127"],
		"emitted_handoffs": _pt_g024_handoffs,
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G025": _pt_g025_trace,
}
