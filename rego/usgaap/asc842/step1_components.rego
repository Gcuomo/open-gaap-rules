package usgaap.asc842.step1_components

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Step 1 (ASC842-B002 / ASC842-G002): Component Separation & Consideration Allocation
# Bare pointers only: ASC 842-10-15-28, 15-31, 15-33, 15-37, 15-40A

_c := input.facts.components

_has_nonlease_sp if {
	is_number(_c.nonlease_component_standalone_price_usd)
	_c.nonlease_component_standalone_price_usd > 0
}

_has_lease_sp if {
	is_number(_c.lease_component_standalone_price_usd)
	_c.lease_component_standalone_price_usd > 0
}

noncomponents_excluded_15_40a if {
	common.is_yes(_c.includes_noncomponent_taxes_or_insurance_15_40a)
}

# Three-valued raw status
raw_status := "COMBINE_LEASE_AND_NONLEASE" if {
	common.is_yes(_c.elects_combine_nonlease_components_this_deal)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_c.elects_combine_nonlease_components_this_deal == "UNCLEAR"
} else := "SEPARATE_AND_ALLOCATE" if {
	_has_nonlease_sp
	_has_lease_sp
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_has_nonlease_sp
	not _has_lease_sp
} else := "SINGLE_LEASE_COMPONENT"

ambiguity_reasons contains r if {
	_c.elects_combine_nonlease_components_this_deal == "UNCLEAR"
	r := "COMPONENT_COMBINATION_ELECTION_UNCLEAR"
}

ambiguity_reasons contains r if {
	_has_nonlease_sp
	not _has_lease_sp
	r := "LEASE_COMPONENT_STANDALONE_PRICE_MISSING"
}

_rj := input.resolved_judgments.asc842_components

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"SEPARATE_AND_ALLOCATE", "COMBINE_LEASE_AND_NONLEASE"}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

policy_violations := set()

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_components",
		"node_id": "ASC842-H002",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-15-28",
			"ASC 842-10-15-31",
			"ASC 842-10-15-33",
			"ASC 842-10-15-37",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-15-28"

cited_asc_pointers contains "ASC 842-10-15-37" if {
	effective_status == "COMBINE_LEASE_AND_NONLEASE"
}

cited_asc_pointers contains p if {
	effective_status == "SEPARATE_AND_ALLOCATE"
	some p in {"ASC 842-10-15-31", "ASC 842-10-15-33"}
}

cited_asc_pointers contains "ASC 842-10-15-40A" if {
	noncomponents_excluded_15_40a
}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H002"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G002": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
