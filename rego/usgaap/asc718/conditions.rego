package usgaap.asc718.conditions

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 4 (ASC718-B004): Vesting Condition Taxonomy (G006) & Attribution/Forfeiture (G007)
# Bare pointers: ASC 718-10-20, ASC 718-10-25-13, ASC 718-10-35-3, ASC 718-10-35-8, ASC 718-10-35-1D, ASU 2025-04

_h := input.facts.header
_s := input.facts.scope
_cond := input.facts.conditions

# ---------------------------------------------------------------------------
# Gate G006: Vesting Condition Taxonomy (Service, Performance, Market, Other)
# ---------------------------------------------------------------------------

default has_performance_condition := false

has_performance_condition if {
	common.is_yes(_cond.has_entity_ops_performance_condition)
}

has_performance_condition if {
	common.is_yes(_cond.has_customer_purchase_performance_condition)
}

default has_market_condition := false

has_market_condition if {
	common.is_yes(_cond.has_market_condition)
}

default has_other_condition := false

has_other_condition if {
	common.is_yes(_cond.has_other_vesting_or_exercisability_condition)
}

# Any "other" condition forces Liability classification override under OVERRIDE_FIRST
default forces_liability_override := false

forces_liability_override if {
	g006_effective_status == "OTHER_CONDITION_LIABILITY_OVERRIDE"
}

g006_ambiguous if {
	not has_other_condition
	common.is_unclear(_cond.has_other_vesting_or_exercisability_condition)
}

g006_ambiguous if {
	not has_other_condition
	has_performance_condition
	common.is_unclear(_cond.performance_condition_achievement_probable)
}

g006_raw_status := "OTHER_CONDITION_LIABILITY_OVERRIDE" if {
	has_other_condition
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	g006_ambiguous
} else := "COMBINED_PERFORMANCE_AND_MARKET" if {
	has_performance_condition
	has_market_condition
} else := "PERFORMANCE_CONDITION" if {
	has_performance_condition
} else := "MARKET_CONDITION" if {
	has_market_condition
} else := "SERVICE_ONLY"

_g006_rj := input.resolved_judgments.asc718_vesting_conditions

_g006_has_valid_override if {
	_g006_rj.verified_gates_passed == true
	_g006_rj.verdict in {
		"SERVICE_ONLY",
		"PERFORMANCE_CONDITION",
		"MARKET_CONDITION",
		"COMBINED_PERFORMANCE_AND_MARKET",
		"OTHER_CONDITION_LIABILITY_OVERRIDE",
	}
}

g006_effective_status := _g006_rj.verdict if {
	g006_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g006_has_valid_override
} else := g006_raw_status

active_condition_types contains "SERVICE" if {
	common.is_yes(_cond.has_service_condition)
}

active_condition_types contains "PERFORMANCE_ENTITY_OPS" if {
	common.is_yes(_cond.has_entity_ops_performance_condition)
}

active_condition_types contains "PERFORMANCE_CUSTOMER_PURCHASE" if {
	common.is_yes(_cond.has_customer_purchase_performance_condition)
}

active_condition_types contains "MARKET" if {
	has_market_condition
}

active_condition_types contains "OTHER_LIABILITY_TRIGGER" if {
	has_other_condition
}

# ---------------------------------------------------------------------------
# Gate G007: Attribution Schedule & Forfeiture Policy (incl. ASU 2025-04)
# ---------------------------------------------------------------------------

default _asu_2025_04_customer_service_forfeiture_block := false

_asu_2025_04_customer_service_forfeiture_block if {
	_s.counterparty_type == "CUSTOMER"
	common.is_yes(_h.policy_effective_asu_2025_04)
	common.is_yes(_cond.has_service_condition)
}

default forfeiture_as_incurred_blocked := false

forfeiture_as_incurred_blocked if {
	_asu_2025_04_customer_service_forfeiture_block
	common.is_yes(_cond.elects_account_for_forfeitures_as_incurred)
}

forfeiture_policy_outcome := "ESTIMATE_FORFEITURES_MANDATORY_ASU_2025_04" if {
	_asu_2025_04_customer_service_forfeiture_block
} else := "ACCOUNT_FOR_FORFEITURES_AS_INCURRED" if {
	common.is_yes(_cond.elects_account_for_forfeitures_as_incurred)
} else := "ESTIMATE_FORFEITURES"

attribution_method := "CLIFF_SINGLE_TRANCHE" if {
	_cond.vesting_schedule_type == "CLIFF"
} else := "GRADED_ACCELERATED_TRANCHE_MANDATORY" if {
	_cond.vesting_schedule_type == "GRADED"
	has_performance_condition
} else := "GRADED_ACCELERATED_TRANCHE_MANDATORY" if {
	_cond.vesting_schedule_type == "GRADED"
	has_market_condition
} else := "GRADED_STRAIGHT_LINE_WITH_VESTED_FLOOR" if {
	_cond.vesting_schedule_type == "GRADED"
	common.is_yes(_cond.elects_straight_line_attribution_for_graded_service)
} else := "GRADED_ACCELERATED_TRANCHE"

g007_effective_status := "FORFEITURE_AS_INCURRED_BLOCKED_ASU_2025_04" if {
	forfeiture_as_incurred_blocked
} else := "GRADED_ACCELERATED_TRANCHE_MANDATORY" if {
	_cond.vesting_schedule_type == "GRADED"
	has_performance_condition
} else := "GRADED_ACCELERATED_TRANCHE_MANDATORY" if {
	_cond.vesting_schedule_type == "GRADED"
	has_market_condition
} else := "GRADED_STRAIGHT_LINE_WITH_VESTED_FLOOR" if {
	_cond.vesting_schedule_type == "GRADED"
	common.is_yes(_cond.elects_straight_line_attribution_for_graded_service)
} else := "GRADED_ACCELERATED_TRANCHE" if {
	_cond.vesting_schedule_type == "GRADED"
} else := "CLIFF_SINGLE_TRANCHE"

policy_violations contains v if {
	forfeiture_as_incurred_blocked
	v := {
		"code": "ASU_2025_04_CUSTOMER_FORFEITURE_AS_INCURRED_PROHIBITED",
		"gate": "ASC718-G007",
		"asc_pointers": ["ASU 2025-04", "ASC 718-10-35-1D"],
	}
}

ambiguity_reasons contains "VESTING_CONDITION_OR_PROBABILITY_UNCLEAR" if {
	g006_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc718_vesting_conditions",
		"node_id": "ASC718-H004",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 718-10-20", "ASC 718-10-25-13"],
	}
}

cited_asc_pointers contains "ASC 718-10-20"
cited_asc_pointers contains "ASC 718-10-35-3"
cited_asc_pointers contains "ASC 718-10-35-8"

cited_asc_pointers contains "ASC 718-10-25-13" if {
	has_other_condition
}

cited_asc_pointers contains "ASC 718-10-35-1D" if {
	_asu_2025_04_customer_service_forfeiture_block
}

cited_asc_pointers contains "ASU 2025-04" if {
	common.is_yes(_cond.has_customer_purchase_performance_condition)
}

cited_asc_pointers contains "ASU 2025-04" if {
	_asu_2025_04_customer_service_forfeiture_block
}

_g006_emitted := ["ASC718-H004"] if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_g006_trace_status := "BLOCKED" if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC718-G006": {
		"status": _g006_trace_status,
		"effective_status": g006_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g006_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC718-G007": {
		"status": "EVALUATED",
		"effective_status": g007_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
