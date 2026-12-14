package usgaap.asc842.step2_term_and_rate

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Step 2 (ASC842-B003 / ASC842-G003): Lease Term, Payments & Discount Rate
# Bare pointers only: ASC 842-10-30-1..6, 842-20-25-2, 842-20-30-3, ASU 2021-09

_t := input.facts.term_and_rate

_short_term_max := data.company_policy.asc842.short_term_lease_max_months

_rj := input.resolved_judgments.asc842_lease_term

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"INCLUDE_RENEWAL_OPTION", "EXCLUDE_RENEWAL_OPTION", "EXERCISE_TERMINATION_OPTION"}
}

# Effective renewal / termination resolutions (respecting Pass-2 verified lock)
_renewal_included if {
	_has_valid_override
	_rj.verdict == "INCLUDE_RENEWAL_OPTION"
} else if {
	not _has_valid_override
	common.is_yes(_t.renewal_option_reasonably_certain)
}

_termination_exercised if {
	_has_valid_override
	_rj.verdict == "EXERCISE_TERMINATION_OPTION"
} else if {
	not _has_valid_override
	common.is_yes(_t.termination_option_reasonably_certain)
}

_term_ambiguous if {
	not _has_valid_override
	_t.renewal_option_months > 0
	common.is_unclear(_t.renewal_option_reasonably_certain)
}

_term_ambiguous if {
	not _has_valid_override
	is_number(_t.termination_option_months)
	common.is_unclear(_t.termination_option_reasonably_certain)
}

_term_ambiguous if {
	common.is_unclear(_t.purchase_option_exists)
}

_term_ambiguous if {
	common.is_yes(_t.purchase_option_exists)
	common.is_unclear(_t.purchase_option_reasonably_certain)
}

effective_lease_term_months := _t.noncancelable_term_months + _t.renewal_option_months if {
	_has_valid_override
	_rj.verdict == "INCLUDE_RENEWAL_OPTION"
} else := _t.termination_option_months if {
	_has_valid_override
	_rj.verdict == "EXERCISE_TERMINATION_OPTION"
	is_number(_t.termination_option_months)
} else := _t.noncancelable_term_months if {
	_has_valid_override
	_rj.verdict == "EXCLUDE_RENEWAL_OPTION"
} else := input.computed.effective_lease_term_months if {
	is_number(input.computed.effective_lease_term_months)
} else := _t.noncancelable_term_months + _t.renewal_option_months if {
	_renewal_included
} else := _t.termination_option_months if {
	_termination_exercised
	is_number(_t.termination_option_months)
} else := _t.noncancelable_term_months if {
	not _term_ambiguous
} else := null

# Short-term lease practical expedient (ASC 842-20-25-2)
# Required leaves: null/omitted purchase option fields must NOT equate to "NO".
_no_reasonably_certain_purchase_option if {
	common.is_no(object.get(_t, "purchase_option_exists", null))
}

_no_reasonably_certain_purchase_option if {
	common.is_no(object.get(_t, "purchase_option_reasonably_certain", null))
}

_short_term_eligible if {
	is_number(effective_lease_term_months)
	effective_lease_term_months <= _short_term_max
	_no_reasonably_certain_purchase_option
}

short_term_exempt_applied if {
	common.is_yes(_t.elects_short_term_lease_exemption)
	_short_term_eligible
}

policy_violations contains v if {
	common.is_yes(_t.elects_short_term_lease_exemption)
	is_number(effective_lease_term_months)
	not _short_term_eligible
	v := {
		"violation_code": "INELIGIBLE_SHORT_TERM_LEASE_EXEMPTION",
		"gate": "asc842_lease_term",
		"asc_pointers": ["ASC 842-20-25-2"],
	}
}

# Strict discount rate hierarchy (ASC 842-20-30-3, ASU 2021-09)
_elects_rf if {
	common.is_yes(_t.elects_risk_free_discount_rate_this_deal)
}

policy_violations contains v if {
	common.entity_is_pbe == "YES"
	_elects_rf
	v := {
		"violation_code": "PROHIBITED_PBE_RISK_FREE_DISCOUNT_RATE",
		"gate": "asc842_lease_term",
		"asc_pointers": ["ASC 842-20-30-3", "ASU 2021-09"],
	}
}

selected_discount_rate_source := "IMPLICIT_RATE" if {
	common.is_yes(_t.rate_implicit_in_lease_readily_determinable)
	is_number(_t.implicit_rate_pct)
} else := "RISK_FREE_RATE_ASU_2021_09" if {
	common.entity_is_pbe == "NO"
	_elects_rf
	is_number(_t.treasury_risk_free_rate_pct)
} else := "COLLATERALIZED_IBR" if {
	is_number(_t.collateralized_ibr_pct)
} else := "UNAVAILABLE"

selected_discount_rate_pct := _t.implicit_rate_pct if {
	selected_discount_rate_source == "IMPLICIT_RATE"
} else := _t.treasury_risk_free_rate_pct if {
	selected_discount_rate_source == "RISK_FREE_RATE_ASU_2021_09"
} else := _t.collateralized_ibr_pct if {
	selected_discount_rate_source == "COLLATERALIZED_IBR"
} else := null

# Three-valued raw status / effective status
raw_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_term_ambiguous
} else := "SHORT_TERM_EXEMPT" if {
	short_term_exempt_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	selected_discount_rate_source == "UNAVAILABLE"
} else := "TERM_AND_RATE_DETERMINED"

effective_status := raw_status

ambiguity_reasons contains r if {
	_term_ambiguous
	r := "LEASE_TERM_OPTION_COMPULSION_UNCLEAR"
}

ambiguity_reasons contains r if {
	not _term_ambiguous
	not short_term_exempt_applied
	selected_discount_rate_source == "UNAVAILABLE"
	r := "DISCOUNT_RATE_UNAVAILABLE"
}

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_lease_term",
		"node_id": "ASC842-H003",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-30-1",
			"ASC 842-10-30-2",
			"ASC 842-20-30-3",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-30-1"
cited_asc_pointers contains "ASC 842-10-30-5"

cited_asc_pointers contains "ASC 842-20-25-2" if {
	short_term_exempt_applied
}

cited_asc_pointers contains "ASC 842-20-30-3" if {
	not short_term_exempt_applied
}

cited_asc_pointers contains "ASU 2021-09" if {
	selected_discount_rate_source == "RISK_FREE_RATE_ASU_2021_09"
}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H003"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G003": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
