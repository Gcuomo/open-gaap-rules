package usgaap.asc606.step2_obligations

import rego.v1

import data.usgaap.asc606.overlays.warranties_and_rights as wr
import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.predicates.series_criteria as sc

valid_distinctness_verdicts := {
	"DISTINCT",
	"NON_DISTINCT",
}

_items := object.get(object.get(input, "facts", {}), "promised_items", [])

_is_wr_handled(item) if {
	wr.item_results[item.item_id]
}

_valid_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_distinctness_verdicts
}

_effective_series(item) := sc.evaluate(item, {}, {}) if {
	sc.has_facts(item)
} else := common.tri_state(item.part_of_single_series_under_25_14b)

_std_item_raw(item) := "DISTINCT_PO" if {
	distinctness.classify_item(item) == "DISTINCT"
} else := "BUNDLED_NON_DISTINCT" if {
	distinctness.classify_item(item) == "NON_DISTINCT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_std_override_applied(item) if {
	not _is_wr_handled(item)
	_std_item_raw(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step2_item_distinctness[item.item_id]
	_valid_slot(slot)
}

_std_override_rejected(item) if {
	not _is_wr_handled(item)
	slot := input.resolved_judgments.step2_item_distinctness[item.item_id]
	not _valid_slot(slot)
}

_std_item_effective(item) := _std_item_raw(item) if {
	_std_item_raw(item) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "DISTINCT_PO" if {
	_std_override_applied(item)
	input.resolved_judgments.step2_item_distinctness[item.item_id].verdict == "DISTINCT"
} else := "BUNDLED_NON_DISTINCT" if {
	_std_override_applied(item)
	input.resolved_judgments.step2_item_distinctness[item.item_id].verdict == "NON_DISTINCT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_item_raw_status(item) := wr.item_results[item.item_id].raw_status if {
	_is_wr_handled(item)
} else := _std_item_raw(item)

_item_effective_status(item) := wr.item_results[item.item_id].effective_status if {
	_is_wr_handled(item)
} else := _std_item_effective(item)

_bool_applied(item) := wr.item_results[item.item_id].override_applied if {
	_is_wr_handled(item)
} else := true if {
	_std_override_applied(item)
} else := false

_bool_rejected(item) := wr.item_results[item.item_id].override_rejected if {
	_is_wr_handled(item)
} else := true if {
	_std_override_rejected(item)
} else := false

_bool_series(item) := true if {
	_item_effective_status(item) == "DISTINCT_PO"
	_effective_series(item) == "YES"
} else := false

item_results[item.item_id] := {
	"raw_status": _item_raw_status(item),
	"effective_status": _item_effective_status(item),
	"is_series_25_14b": _bool_series(item),
	"override_applied": _bool_applied(item),
	"override_rejected": _bool_rejected(item),
} if {
	some item in _items
}

excluded_assurance_warranty_ids := wr.excluded_assurance_warranty_ids

excluded_non_po_ids := wr.excluded_non_po_ids

series_po_ids contains item.item_id if {
	some item in _items
	_item_effective_status(item) == "DISTINCT_PO"
	_effective_series(item) == "YES"
}

distinct_po_ids contains item.item_id if {
	some item in _items
	_item_effective_status(item) in {
		"DISTINCT_PO",
		"SERVICE_WARRANTY_DISTINCT_PO",
		"MATERIAL_RIGHT_DISTINCT_PO",
	}
}

bundled_item_ids contains item.item_id if {
	some item in _items
	_item_effective_status(item) == "BUNDLED_NON_DISTINCT"
}

default is_all_bundled_single_po := false

is_all_bundled_single_po if {
	count(distinct_po_ids) == 0
	count(bundled_item_ids) > 0
}

effective_distinct_po_ids := {"COMBINED_BUNDLE_PO"} if {
	is_all_bundled_single_po
} else := distinct_po_ids

effective_po_count := count(effective_distinct_po_ids)

# ---------------------------------------------------------------------------
# Three-Valued Module Contract & Handoffs
# ---------------------------------------------------------------------------

ambiguity_reasons contains h if {
	some h in wr.ambiguity_reasons
}

ambiguity_reasons contains reason if {
	some item in _items
	not _is_wr_handled(item)
	_std_item_effective(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step2_item_distinctness",
		"item_id": item.item_id,
		"code": "OBLIGATION_DISTINCTNESS_JUDGMENT",
		"pointers": ["ASC 606-10-25-19", "ASC 606-10-25-20", "ASC 606-10-25-21"],
		"question": sprintf("Evaluate whether promised item '%s' is capable of being distinct and separately identifiable under ASC 606-10-25-19 through 25-21.", [item.item_id]),
	}
}

active_judgment_handoffs := ambiguity_reasons

_any_raw_ambiguous if {
	wr.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_raw_ambiguous if {
	some item in _items
	not _is_wr_handled(item)
	_std_item_raw(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	wr.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	some item in _items
	not _is_wr_handled(item)
	_std_item_effective(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_raw_ambiguous
} else := "OBLIGATIONS_IDENTIFIED"

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_effective_ambiguous
} else := "OBLIGATIONS_IDENTIFIED"

cited_asc_pointers contains ptr if {
	some ptr in {"ASC 606-10-25-14", "ASC 606-10-25-19"}
}

cited_asc_pointers contains "ASC 606-10-25-14(b)" if {
	count(series_po_ids) > 0
}

cited_asc_pointers contains "ASC 606-10-25-22" if {
	count(bundled_item_ids) > 0
}

cited_asc_pointers contains ptr if {
	some ptr in wr.cited_asc_pointers
}

policy_violations contains v if {
	some v in wr.policy_violations
}

policy_violations contains violation if {
	some item in _items
	_std_override_rejected(item)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step2_item_distinctness",
		"item_id": item.item_id,
		"pointers": ["ASC 606-10-25-19", "ASC 606-10-25-21"],
	}
}

policy_violations contains violation if {
	effective_status == "OBLIGATIONS_IDENTIFIED"
	count(_items) > 0
	effective_po_count == 0
	violation := {
		"code": "NO_PERFORMANCE_OBLIGATIONS_IDENTIFIED",
		"gate": "step2_obligations",
		"pointers": ["ASC 606-10-25-14", "ASC 606-10-25-22"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_has_readily_available_facts if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	object.get(item, "readily_available_facts", null) != null
}

_pt_has_series_facts if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	object.get(item, "series_facts", null) != null
}

_pt_has_context_integration_facts if {
	some item in object.get(object.get(input, "facts", {}), "promised_items", [])
	object.get(item, "context_integration_facts", null) != null
}

_pt_distinct_blocked if {
	some h in active_judgment_handoffs
	h.gate == "step2_item_distinctness"
}

_pt_g005_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_g006_status := "BLOCKED" if {
	_pt_distinct_blocked
} else := "EVALUATED"

_pt_g006_handoffs := ["ASC606-H014"] if {
	_pt_distinct_blocked
} else := []

_pt_g007_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0181"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-20"],
} if {
	_pt_has_readily_available_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0112",
	"used_leaves": ["ASC606-L0112"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g008_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0185"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-14(b)"],
} if {
	_pt_has_series_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0145",
	"used_leaves": ["ASC606-L0145"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g009_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0109"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-25-21"],
} if {
	_pt_has_context_integration_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0114",
	"used_leaves": ["ASC606-L0114"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

proof_trace := {
	"ASC606-G005": {
		"status": _pt_g005_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0112", "ASC606-L0114", "ASC606-L0127"],
		"emitted_handoffs": [],
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G006": {
		"status": _pt_g006_status,
		"effective_status": _pt_g006_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0112", "ASC606-L0114"],
		"emitted_handoffs": _pt_g006_handoffs,
		"asc_pointers": ["ASC 606-10-25-19", "ASC 606-10-25-20", "ASC 606-10-25-21"],
	},
	"ASC606-G007": _pt_g007_trace,
	"ASC606-G008": _pt_g008_trace,
	"ASC606-G009": _pt_g009_trace,
}
