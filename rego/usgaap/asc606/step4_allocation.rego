package usgaap.asc606.step4_allocation

import rego.v1

import data.usgaap.asc606.predicates.discount_subset as disc_sub
import data.usgaap.asc606.predicates.ssp_variability as ssp_var
import data.usgaap.asc606.step2_obligations

_items := input.facts.promised_items

_alloc := object.get(input.facts, "allocation_terms", {
	"ssp_observations": [],
	"bundle_discount_terms": {
		"has_bundle_discount": false,
		"regularly_sells_each_distinct_item_standalone": false,
		"regularly_sells_subset_at_discount": false,
		"subset_item_ids": [],
		"discount_substantially_same_as_standalone_subset_discount": "NOT_APPLICABLE",
	},
	"variable_allocation_terms": {
		"has_variable_consideration_to_allocate": false,
		"variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
		"target_item_ids": [],
		"allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
	},
})

_excluded_step4_ids := step2_obligations.excluded_non_po_ids | step2_obligations.bundled_item_ids

_ssp_obs := [obs |
	some obs in _alloc.ssp_observations
	not obs.item_id in _excluded_step4_ids
]

_disc := _alloc.bundle_discount_terms

_disc_subset_ids := {id |
	some id in _disc.subset_item_ids
	not id in _excluded_step4_ids
}

_var := _alloc.variable_allocation_terms

_var_target_ids := {id |
	some id in _var.target_item_ids
	not id in _excluded_step4_ids
}

_valid_slot(slot, allowed) if {
	slot.verified_gates_passed == true
	slot.verdict in allowed
}

# ---------------------------------------------------------------------------
# Single-PO Short-Circuit (100% allocated, zero SSP/exception handoffs)
# ---------------------------------------------------------------------------

is_single_po if {
	count(_items) == 1
}

is_single_po if {
	step2_obligations.effective_status == "OBLIGATIONS_IDENTIFIED"
	step2_obligations.effective_po_count <= 1
}

# ---------------------------------------------------------------------------
# Multi-PO SSP Observation & Residual Approach Eligibility (ASC 606-10-32-31..34)
# ---------------------------------------------------------------------------

_item_ssp_var_status(obs) := ssp_var.evaluate(obs, object.get(input, "computed", {}), data.company_policy) if {
	ssp_var.has_facts(obs)
} else := "LEGACY_FALLBACK"

_item_has_observable_ssp(obs) if {
	ssp_var.has_facts(obs)
	_item_ssp_var_status(obs) == "OBSERVABLE_CLUSTERED"
}

_item_has_observable_ssp(obs) if {
	not ssp_var.has_facts(obs)
	obs.has_observable_standalone_sales == true
	obs.standalone_price_variability == "NARROW_CORRIDOR"
}

_other_observable_item_exists(obs) if {
	some other in _ssp_obs
	other.item_id != obs.item_id
	_item_has_observable_ssp(other)
}

residual_eligible(obs) if {
	ssp_var.has_facts(obs)
	_item_ssp_var_status(obs) in {
		"RESIDUAL_ELIGIBLE_UNCERTAIN",
		"RESIDUAL_ELIGIBLE_HIGHLY_VARIABLE",
	}
	_other_observable_item_exists(obs)
}

residual_eligible(obs) if {
	not ssp_var.has_facts(obs)
	not _item_has_observable_ssp(obs)
	obs.standalone_price_variability in {
		"HIGHLY_VARIABLE_WIDE_RANGE",
		"UNCERTAIN_NEVER_SOLD_STANDALONE",
	}
	_other_observable_item_exists(obs)
}

_allowed_ssp_verdicts(obs) := {
	"ADJUSTED_MARKET_ASSESSMENT",
	"EXPECTED_COST_PLUS_MARGIN",
	"RESIDUAL_APPROACH",
} if {
	residual_eligible(obs)
} else := {
	"ADJUSTED_MARKET_ASSESSMENT",
	"EXPECTED_COST_PLUS_MARGIN",
}

_ssp_raw_status(obs) := "OBSERVABLE_SSP_32_32" if {
	_item_has_observable_ssp(obs)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_ssp_override_applied(obs) if {
	not is_single_po
	_ssp_raw_status(obs) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step4_ssp_estimation[obs.item_id]
	_valid_slot(slot, _allowed_ssp_verdicts(obs))
}

_ssp_override_rejected(obs) if {
	not is_single_po
	slot := input.resolved_judgments.step4_ssp_estimation[obs.item_id]
	not _valid_slot(slot, _allowed_ssp_verdicts(obs))
}

_ssp_effective_status(obs) := _ssp_raw_status(obs) if {
	_ssp_raw_status(obs) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step4_ssp_estimation[obs.item_id].verdict if {
	_ssp_override_applied(obs)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_bool_residual_eligible(obs) := true if {
	residual_eligible(obs)
} else := false

_bool_ssp_applied(obs) := true if {
	_ssp_override_applied(obs)
} else := false

_bool_ssp_rejected(obs) := true if {
	_ssp_override_rejected(obs)
} else := false

ssp_item_results[obs.item_id] := {
	"raw_status": _ssp_raw_status(obs),
	"effective_status": _ssp_effective_status(obs),
	"residual_eligible_32_34c": _bool_residual_eligible(obs),
	"override_applied": _bool_ssp_applied(obs),
	"override_rejected": _bool_ssp_rejected(obs),
} if {
	not is_single_po
	some obs in _ssp_obs
}

# ---------------------------------------------------------------------------
# Discount Allocation Exception (ASC 606-10-32-37)
# ---------------------------------------------------------------------------

valid_discount_verdicts := {
	"ALLOCATE_DISCOUNT_TO_SUBSET_32_37",
	"ALLOCATE_DISCOUNT_PRO_RATA_32_36",
}

_active_po_count := step2_obligations.effective_po_count if {
	step2_obligations.effective_status == "OBLIGATIONS_IDENTIFIED"
	step2_obligations.effective_po_count > 0
} else := count(_items)

_valid_discount_subset_size if {
	count(_disc_subset_ids) > 0
	count(_disc_subset_ids) < _active_po_count
}

discount_raw_status := "SKIPPED_SINGLE_PO" if {
	is_single_po
} else := "NO_BUNDLE_DISCOUNT" if {
	_disc.has_bundle_discount == false
} else := "ALLOCATE_DISCOUNT_TO_SUBSET_32_37" if {
	disc_sub.has_facts(_disc)
	_valid_discount_subset_size
	disc_sub.evaluate(_disc, object.get(input, "computed", {}), data.company_policy) == "QUALIFIES_SUBSET_32_37"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	disc_sub.has_facts(_disc)
	_valid_discount_subset_size
} else := "ALLOCATE_DISCOUNT_TO_SUBSET_32_37" if {
	not disc_sub.has_facts(_disc)
	_disc.regularly_sells_each_distinct_item_standalone == true
	_disc.regularly_sells_subset_at_discount == true
	_disc.discount_substantially_same_as_standalone_subset_discount == "YES"
	_valid_discount_subset_size
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	not disc_sub.has_facts(_disc)
	_disc.regularly_sells_each_distinct_item_standalone == true
	_disc.regularly_sells_subset_at_discount == true
	_disc.discount_substantially_same_as_standalone_subset_discount == "UNCLEAR"
	_valid_discount_subset_size
} else := "ALLOCATE_DISCOUNT_PRO_RATA_32_36"

default _disc_override_applied := false

_disc_override_applied if {
	not is_single_po
	discount_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step4_discount_exception
	_valid_slot(slot, valid_discount_verdicts)
}

default _disc_override_rejected := false

_disc_override_rejected if {
	not is_single_po
	slot := input.resolved_judgments.step4_discount_exception
	not _valid_slot(slot, valid_discount_verdicts)
}

discount_allocation_status := discount_raw_status if {
	discount_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step4_discount_exception.verdict if {
	_disc_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Variable Consideration Allocation Exception (ASC 606-10-32-40)
# ---------------------------------------------------------------------------

valid_variable_verdicts := {
	"ALLOCATE_VARIABLE_TO_SUBSET_32_40",
	"ALLOCATE_VARIABLE_PRO_RATA",
}

variable_raw_status := "SKIPPED_SINGLE_PO" if {
	is_single_po
} else := "NO_VARIABLE_ALLOCATION" if {
	_var.has_variable_consideration_to_allocate == false
} else := "ALLOCATE_VARIABLE_TO_SUBSET_32_40" if {
	_var.variable_terms_relate_specifically_to_subset == "YES"
	_var.allocation_consistent_with_objective_32_28 == "YES"
	count(_var_target_ids) > 0
} else := "ALLOCATE_VARIABLE_PRO_RATA" if {
	_var.variable_terms_relate_specifically_to_subset == "NO"
} else := "ALLOCATE_VARIABLE_PRO_RATA" if {
	_var.allocation_consistent_with_objective_32_28 == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

default _var_override_applied := false

_var_override_applied if {
	not is_single_po
	variable_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step4_variable_exception
	_valid_slot(slot, valid_variable_verdicts)
}

default _var_override_rejected := false

_var_override_rejected if {
	not is_single_po
	slot := input.resolved_judgments.step4_variable_exception
	not _valid_slot(slot, valid_variable_verdicts)
}

variable_allocation_status := variable_raw_status if {
	variable_raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step4_variable_exception.verdict if {
	_var_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Three-Valued Module Contract & Short-Circuited Handoffs
# ---------------------------------------------------------------------------

_ssp_handoff_code(obs) := "STEP4_RESIDUAL_ELIGIBILITY_JUDGMENT" if {
	ssp_var.has_facts(obs)
	_item_ssp_var_status(obs) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "SSP_ESTIMATION_METHOD_JUDGMENT"

ambiguity_reasons contains reason if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_effective_status(obs) == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step4_ssp_estimation",
		"item_id": obs.item_id,
		"code": _ssp_handoff_code(obs),
		"residual_eligible_32_34c": _bool_residual_eligible(obs),
		"pointers": [
			"ASC 606-10-32-33",
			"ASC 606-10-32-34",
			"ASC 606-10-32-34(a)",
			"ASC 606-10-32-34(b)",
			"ASC 606-10-32-34(c)",
		],
		"question": sprintf("Select and substantiate the SSP estimation method for unobservable item '%s' under ASC 606-10-32-33 and 32-34.", [obs.item_id]),
	}
}

_discount_handoff_code := "STEP4_DISCOUNT_SUBSET_JUDGMENT" if {
	disc_sub.has_facts(_disc)
} else := "DISCOUNT_SUBSET_EXCEPTION_JUDGMENT"

ambiguity_reasons contains reason if {
	not is_single_po
	discount_allocation_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step4_discount_exception",
		"code": _discount_handoff_code,
		"pointers": ["ASC 606-10-32-37"],
		"question": "Evaluate whether the bundle discount is substantially the same as the standalone subset discount to qualify for subset allocation under ASC 606-10-32-37.",
	}
}

ambiguity_reasons contains reason if {
	not is_single_po
	variable_allocation_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "step4_variable_exception",
		"code": "VARIABLE_ALLOCATION_EXCEPTION_JUDGMENT",
		"pointers": ["ASC 606-10-32-40", "ASC 606-10-32-28"],
		"question": "Determine whether variable consideration relates specifically to a subset of performance obligations and meets the allocation objective under ASC 606-10-32-40.",
	}
}

active_judgment_handoffs := ambiguity_reasons

_any_ssp_raw_ambiguous if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_raw_status(obs) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_ssp_effective_ambiguous if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_effective_status(obs) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "SINGLE_PO_NO_ALLOCATION_NEEDED" if {
	is_single_po
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_ssp_raw_ambiguous
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	discount_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	variable_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "ALLOCATION_METHOD_RESOLVED"

effective_status := "SINGLE_PO_NO_ALLOCATION_NEEDED" if {
	is_single_po
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_ssp_effective_ambiguous
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	discount_allocation_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	variable_allocation_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "ALLOCATION_METHOD_RESOLVED"

# ---------------------------------------------------------------------------
# Bare ASC Pointers & Policy Violations (Prohibited Residual Approach & Locks)
# ---------------------------------------------------------------------------

cited_asc_pointers contains "ASC 606-10-32-28"

cited_asc_pointers contains "ASC 606-10-32-31" if {
	not is_single_po
}

cited_asc_pointers contains "ASC 606-10-32-32" if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_effective_status(obs) == "OBSERVABLE_SSP_32_32"
}

cited_asc_pointers contains "ASC 606-10-32-34(c)" if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_effective_status(obs) == "RESIDUAL_APPROACH"
}

cited_asc_pointers contains "ASC 606-10-32-37" if {
	discount_allocation_status == "ALLOCATE_DISCOUNT_TO_SUBSET_32_37"
}

cited_asc_pointers contains "ASC 606-10-32-36" if {
	discount_allocation_status == "ALLOCATE_DISCOUNT_PRO_RATA_32_36"
}

cited_asc_pointers contains "ASC 606-10-32-40" if {
	variable_allocation_status == "ALLOCATE_VARIABLE_TO_SUBSET_32_40"
}

# Prohibited Residual Approach when item has observable standalone selling price
policy_violations contains violation if {
	not is_single_po
	some obs in _ssp_obs
	obs.proposed_estimation_method == "RESIDUAL_APPROACH"
	not residual_eligible(obs)
	violation := {
		"code": "PROHIBITED_RESIDUAL_APPROACH_32_34C",
		"item_id": obs.item_id,
		"pointers": ["ASC 606-10-32-32", "ASC 606-10-32-34(c)"],
	}
}

policy_violations contains violation if {
	not is_single_po
	some obs in _ssp_obs
	slot := input.resolved_judgments.step4_ssp_estimation[obs.item_id]
	slot.verdict == "RESIDUAL_APPROACH"
	not residual_eligible(obs)
	violation := {
		"code": "PROHIBITED_RESIDUAL_APPROACH_32_34C",
		"item_id": obs.item_id,
		"pointers": ["ASC 606-10-32-32", "ASC 606-10-32-34(c)"],
	}
}

policy_violations contains violation if {
	not is_single_po
	some obs in _ssp_obs
	_ssp_override_rejected(obs)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step4_ssp_estimation",
		"item_id": obs.item_id,
		"pointers": ["ASC 606-10-32-33", "ASC 606-10-32-34"],
	}
}

policy_violations contains violation if {
	_disc_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step4_discount_exception",
		"pointers": ["ASC 606-10-32-37"],
	}
}

policy_violations contains violation if {
	_var_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step4_variable_exception",
		"pointers": ["ASC 606-10-32-40"],
	}
}

gate_trace := {
	"single_po_short_circuit": is_single_po,
	"ssp_items": ssp_item_results,
	"discount_allocation": {
		"raw_status": discount_raw_status,
		"effective_status": discount_allocation_status,
		"override_applied": _disc_override_applied,
		"override_rejected": _disc_override_rejected,
	},
	"variable_allocation": {
		"raw_status": variable_raw_status,
		"effective_status": variable_allocation_status,
		"override_applied": _var_override_applied,
		"override_rejected": _var_override_rejected,
	},
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_handoff_id_by_gate := {
	"step4_discount_exception": "ASC606-H020",
	"step4_ssp_estimation": "ASC606-H021",
	"step4_variable_exception": "ASC606-H022",
}

_pt_emitted_handoffs(target_gates) := sort([hid |
	some h in active_judgment_handoffs
	h.gate in target_gates
	hid := _pt_handoff_id_by_gate[h.gate]
])

_pt_has_ssp_variability_facts if {
	some obs in _ssp_obs
	object.get(obs, "ssp_variability_facts", null) != null
}

_pt_has_bundle_discount if {
	at := object.get(object.get(input, "facts", {}), "allocation_terms", {})
	bdt := object.get(at, "bundle_discount_terms", {})
	object.get(bdt, "has_bundle_discount", false) == true
}

_pt_g013_status := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step4_ssp_estimation", "step4_variable_exception"})) > 0
} else := "EVALUATED"

_pt_g014_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0031"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-32-32", "ASC 606-10-32-34(c)"],
} if {
	not is_single_po
	_pt_has_ssp_variability_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0127",
	"used_leaves": ["ASC606-L0127"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_pt_g015_status := "EXPLICITLY_PRUNED" if {
	is_single_po
} else := "EXPLICITLY_PRUNED" if {
	not _pt_has_bundle_discount
} else := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step4_discount_exception"})) > 0
} else := "EVALUATED"

_pt_g015_pruned_by := "ASC606-L0023" if {
	_pt_g015_status == "EXPLICITLY_PRUNED"
} else := null

proof_trace := {
	"ASC606-G013": {
		"status": _pt_g013_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0023", "ASC606-L0127"],
		"emitted_handoffs": _pt_emitted_handoffs({"step4_ssp_estimation", "step4_variable_exception"}),
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G014": _pt_g014_trace,
	"ASC606-G015": {
		"status": _pt_g015_status,
		"effective_status": discount_allocation_status,
		"pruned_by_leaf": _pt_g015_pruned_by,
		"used_leaves": ["ASC606-L0023"],
		"emitted_handoffs": _pt_emitted_handoffs({"step4_discount_exception"}),
		"asc_pointers": ["ASC 606-10-32-37"],
	},
}
