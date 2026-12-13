package usgaap.asc842.overlays.modifications

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Branch B006 (ASC842-G006): Lease Modifications, Partial Terminations & Reassessments
# Bare pointers only: ASC 842-10-25-8..25-18, 842-10-15-36, 842-20-35-4, 842-30-25-8..25-11

_m := input.facts.modification if {
	is_object(input.facts.modification)
} else := input.facts.modification_terms if {
	is_object(input.facts.modification_terms)
} else := {}

_role := input.facts.header.entity_role if {
	is_string(input.facts.header.entity_role)
} else := input.facts.entity_role if {
	is_string(input.facts.entity_role)
} else := "LESSEE"

_is_lessor if {
	_role == "LESSOR"
}

_separate_contract_criteria_met if {
	common.is_yes(object.get(_m, "grants_additional_right_of_use", null))
	common.is_yes(object.get(_m, "price_increase_commensurate_with_standalone_price", null))
}

_separate_contract_ambiguous if {
	common.is_yes(object.get(_m, "grants_additional_right_of_use", null))
	common.is_unclear(object.get(_m, "price_increase_commensurate_with_standalone_price", null))
}

_partial_termination if {
	common.is_yes(object.get(_m, "reduces_lease_scope_or_term", null))
}

_non_mod_reassessment if {
	not common.is_yes(object.get(_m, "grants_additional_right_of_use", null))
	not _partial_termination
	_any_reassessment_trigger
}

_any_reassessment_trigger if {
	common.is_yes(object.get(_m, "lease_term_or_option_reassessment_triggered", null))
}

_any_reassessment_trigger if {
	common.is_yes(object.get(_m, "rvg_probable_payout_changed", null))
}

_any_reassessment_trigger if {
	common.is_yes(object.get(_m, "contingency_resolved_making_variable_fixed", null))
}

# Three-valued raw status
raw_status := "SEPARATE_CONTRACT_842_10_25_8" if {
	_separate_contract_criteria_met
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_separate_contract_ambiguous
} else := "LESSOR_DF_TO_SALES_TYPE_842_30_25_10" if {
	_is_lessor
	common.is_yes(object.get(_m, "direct_financing_modified_to_sales_type", null))
} else := "LESSOR_OPERATING_NEW_LEASE_842_30_25_11" if {
	_is_lessor
	object.get(_m, "pre_mod_lessor_classification", null) == "OPERATING_LEASE"
	object.get(_m, "post_mod_lessor_classification_if_new_lease", null) == "OPERATING_LEASE"
} else := "LESSOR_MODIFICATION_RECLASSIFY_842_30_25_9" if {
	_is_lessor
} else := "PARTIAL_TERMINATION_GAIN_LOSS" if {
	_partial_termination
} else := "NON_MODIFICATION_REASSESSMENT_REMEASURE" if {
	_non_mod_reassessment
} else := "REMEASURE_MODIFIED_LEASE"

ambiguity_reasons contains r if {
	_separate_contract_ambiguous
	r := "MODIFICATION_STANDALONE_PRICE_COMMENSURABILITY_UNCLEAR"
}

_rj := input.resolved_judgments.asc842_modifications

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {
		"SEPARATE_CONTRACT_842_10_25_8",
		"REMEASURE_MODIFIED_LEASE",
		"PARTIAL_TERMINATION_GAIN_LOSS",
	}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

policy_violations := set()

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_modifications",
		"node_id": "ASC842-H006",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-25-8",
			"ASC 842-10-25-11",
			"ASC 842-10-25-13",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-25-8" if {
	effective_status == "SEPARATE_CONTRACT_842_10_25_8"
}

cited_asc_pointers contains p if {
	effective_status == "PARTIAL_TERMINATION_GAIN_LOSS"
	some p in {"ASC 842-10-25-11", "ASC 842-10-25-13"}
}

cited_asc_pointers contains p if {
	effective_status == "REMEASURE_MODIFIED_LEASE"
	some p in {"ASC 842-10-25-11", "ASC 842-10-25-12"}
}

cited_asc_pointers contains p if {
	effective_status == "NON_MODIFICATION_REASSESSMENT_REMEASURE"
	some p in {"ASC 842-10-15-36", "ASC 842-20-35-4"}
}

cited_asc_pointers contains "ASC 842-30-25-9" if {
	effective_status == "LESSOR_MODIFICATION_RECLASSIFY_842_30_25_9"
}

cited_asc_pointers contains "ASC 842-30-25-10" if {
	effective_status == "LESSOR_DF_TO_SALES_TYPE_842_30_25_10"
}

cited_asc_pointers contains "ASC 842-30-25-11" if {
	effective_status == "LESSOR_OPERATING_NEW_LEASE_842_30_25_11"
}

decision := {
	"effective_status": effective_status,
	"entity_role": _role,
	"partial_termination_rou_reduction_usd": object.get(input.computed, "partial_termination_rou_reduction_usd", null),
	"partial_termination_gain_loss_usd": object.get(input.computed, "partial_termination_gain_loss_usd", null),
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H006"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G006": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
