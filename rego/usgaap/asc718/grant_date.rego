package usgaap.asc718.grant_date

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 2 (ASC718-B002 / ASC718-G003): Grant-Date Establishment & Pre-Grant Service
# Bare pointers: ASC 718-10-25-5, ASC 718-10-55-80, ASC 718-10-55-81, ASC 718-10-55-108

_g := input.facts.grant_date
_v := input.facts.valuation_inputs

_approval_satisfied if {
	common.is_yes(_g.board_or_authorized_approval_obtained)
}

_approval_satisfied if {
	common.is_no(_g.board_or_authorized_approval_obtained)
	common.is_yes(_g.remaining_approval_is_perfunctory_only)
}

_approval_not_met if {
	common.is_no(_g.board_or_authorized_approval_obtained)
	common.is_no(_g.remaining_approval_is_perfunctory_only)
}

_approval_unclear if {
	common.is_unclear(_g.board_or_authorized_approval_obtained)
}

_approval_unclear if {
	common.is_no(_g.board_or_authorized_approval_obtained)
	common.is_unclear(_g.remaining_approval_is_perfunctory_only)
}

_grant_date_criteria_met if {
	common.is_yes(_g.mutual_understanding_of_key_terms)
	_approval_satisfied
	common.is_yes(_g.grantee_exposed_to_equity_risk_and_rewards)
}

_grant_date_definitely_unmet if {
	common.is_no(_g.mutual_understanding_of_key_terms)
}

_grant_date_definitely_unmet if {
	_approval_not_met
}

_grant_date_definitely_unmet if {
	common.is_no(_g.grantee_exposed_to_equity_risk_and_rewards)
}

_grant_date_ambiguous if {
	not _grant_date_definitely_unmet
	common.is_unclear(_g.mutual_understanding_of_key_terms)
}

_grant_date_ambiguous if {
	not _grant_date_definitely_unmet
	_approval_unclear
}

_grant_date_ambiguous if {
	not _grant_date_definitely_unmet
	common.is_unclear(_g.grantee_exposed_to_equity_risk_and_rewards)
}

raw_status := "GRANT_DATE_ESTABLISHED" if {
	_grant_date_criteria_met
} else := "PRE_GRANT_SERVICE_INCEPTION_REMEASURE" if {
	_grant_date_definitely_unmet
	common.is_yes(_g.service_inception_precedes_grant_date)
} else := "NO_GRANT_DATE_NO_RECOGNITION" if {
	_grant_date_definitely_unmet
	common.is_no(_g.service_inception_precedes_grant_date)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_grant_date_ambiguous
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_rj := input.resolved_judgments.asc718_grant_date

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {
		"GRANT_DATE_ESTABLISHED",
		"PRE_GRANT_SERVICE_INCEPTION_REMEASURE",
		"NO_GRANT_DATE_NO_RECOGNITION",
	}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

default period_end_remeasurement_required := false

period_end_remeasurement_required if {
	effective_status == "PRE_GRANT_SERVICE_INCEPTION_REMEASURE"
}

exogenous_valuation_boundary := {
	"valuation_is_exogenous": true,
	"model_used": _v.exogenous_valuation_model_used,
	"fair_value_per_unit_usd": object.get(_v, "exogenous_fair_value_per_unit_usd", null),
	"intrinsic_value_per_unit_usd": object.get(_v, "exogenous_intrinsic_value_per_unit_usd", null),
	"period_end_remeasurement_until_grant_date": period_end_remeasurement_required,
}

ambiguity_reasons contains "MUTUAL_UNDERSTANDING_OR_APPROVAL_UNCLEAR" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc718_grant_date",
		"node_id": "ASC718-H002",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 718-10-25-5", "ASC 718-10-55-80", "ASC 718-10-55-108"],
	}
}

cited_asc_pointers contains "ASC 718-10-25-5"
cited_asc_pointers contains "ASC 718-10-55-80"

cited_asc_pointers contains "ASC 718-10-55-81" if {
	common.is_yes(_g.remaining_approval_is_perfunctory_only)
}

cited_asc_pointers contains "ASC 718-10-55-108" if {
	period_end_remeasurement_required
}

policy_violations := set()

_emitted := ["ASC718-H002"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_trace_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC718-G003": {
		"status": _trace_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
