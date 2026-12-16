package usgaap.asc718.scope

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 1 (ASC718-B001): Scope, Profits Interest (G001) & Counterparty Hooks (G002)
# Bare pointers: ASC 718-10-15-3, ASC 718-10-15-5, ASC 718-10-55-138, ASU 2024-01, ASU 2025-04, ASC 606-10-32-25, ASC 710-10-15-4, ASC 480-10-15-3, ASC 815-10-15-74, ASC 805-30-30-9

_h := input.facts.header
_s := input.facts.scope

# ---------------------------------------------------------------------------
# Gate G001: Scope & Profits Interest (ASU 2024-01 vs. ASC 710 / ASC 480 / ASC 815)
# ---------------------------------------------------------------------------

g001_raw_status := "OUT_OF_SCOPE" if {
	common.is_yes(_s.counterparty_receives_equity_for_financing_or_dividend)
} else := "OUT_OF_SCOPE" if {
	common.is_no(_h.exchange_for_goods_or_services)
} else := "ROUTE_TO_ASC480" if {
	common.is_yes(_s.freestanding_asc480_mandatory_redemption_scope)
} else := "ROUTE_TO_ASC815" if {
	common.is_yes(_s.post_vesting_freestanding_derivative_asc815_scope)
} else := "ROUTE_TO_ASC710_CASH_BONUS" if {
	common.is_yes(_s.is_profits_interest_award)
	common.is_yes(_s.pi_payout_tied_solely_to_operating_metrics_or_cash_bonus)
	common.is_no(_s.pi_has_substantive_exit_or_equity_distribution_rights)
} else := "IN_SCOPE_ASC718" if {
	common.is_yes(_s.is_profits_interest_award)
	common.is_yes(_s.pi_has_substantive_exit_or_equity_distribution_rights)
	common.is_no(_s.pi_payout_tied_solely_to_operating_metrics_or_cash_bonus)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.is_yes(_s.is_profits_interest_award)
	g001_pi_ambiguous
} else := "ROUTE_TO_ASC710_CASH_BONUS" if {
	common.is_yes(_s.is_profits_interest_award)
	common.is_no(_s.pi_has_substantive_exit_or_equity_distribution_rights)
} else := "OUT_OF_SCOPE" if {
	common.is_no(_s.settled_in_entity_equity_or_indexed_to_share_value)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	g001_scope_ambiguous
} else := "IN_SCOPE_ASC718"

g001_pi_ambiguous if {
	common.is_unclear(_s.pi_has_substantive_exit_or_equity_distribution_rights)
}

g001_pi_ambiguous if {
	common.is_unclear(_s.pi_payout_tied_solely_to_operating_metrics_or_cash_bonus)
}

g001_pi_ambiguous if {
	common.is_yes(_s.pi_has_substantive_exit_or_equity_distribution_rights)
	common.is_yes(_s.pi_payout_tied_solely_to_operating_metrics_or_cash_bonus)
}

g001_scope_ambiguous if {
	common.is_unclear(_h.exchange_for_goods_or_services)
}

g001_scope_ambiguous if {
	common.is_unclear(_s.settled_in_entity_equity_or_indexed_to_share_value)
}

g001_scope_ambiguous if {
	common.is_unclear(_s.is_profits_interest_award)
}

_g001_rj := input.resolved_judgments.asc718_scope_profits_interest

_g001_has_valid_override if {
	_g001_rj.verified_gates_passed == true
	_g001_rj.verdict in {
		"IN_SCOPE_ASC718",
		"ROUTE_TO_ASC710_CASH_BONUS",
		"ROUTE_TO_ASC480",
		"ROUTE_TO_ASC815",
		"OUT_OF_SCOPE",
	}
}

g001_effective_status := _g001_rj.verdict if {
	g001_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g001_has_valid_override
} else := g001_raw_status

ambiguity_reasons contains r if {
	g001_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	common.is_yes(_s.is_profits_interest_award)
	r := "PROFITS_INTEREST_SUBSTANTIVE_CHARACTERISTICS_UNCLEAR"
}

ambiguity_reasons contains r if {
	g001_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not common.is_yes(_s.is_profits_interest_award)
	r := "SHARE_BASED_SCOPE_BOUNDARY_UNCLEAR"
}

active_judgment_handoffs contains h if {
	g001_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc718_scope_profits_interest",
		"node_id": "ASC718-H001",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 718-10-15-3", "ASU 2024-01", "ASC 710-10-15-4"],
	}
}

# ---------------------------------------------------------------------------
# Gate G002: Counterparty & Cross-Topic Hook (Employee, Vendor, Customer / ASU 2025-04)
# ---------------------------------------------------------------------------

default asu_2025_04_active := false

asu_2025_04_active if {
	common.is_yes(_h.policy_effective_asu_2025_04)
}

default customer_asc606_revenue_reduction := false

customer_asc606_revenue_reduction if {
	_s.counterparty_type == "CUSTOMER"
	common.is_no(_s.customer_award_for_distinct_good_or_service)
}

default asc606_vc_constraint_bypassed := false

asc606_vc_constraint_bypassed if {
	customer_asc606_revenue_reduction
	asu_2025_04_active
}

default hook_asc805_replacement_award := false

hook_asc805_replacement_award if {
	common.is_yes(_h.is_replacement_award_in_business_combination)
}

g002_effective_status := "CUSTOMER_ASC606_REVENUE_REDUCTION_NO_VC_CONSTRAINT" if {
	_s.counterparty_type == "CUSTOMER"
	common.is_no(_s.customer_award_for_distinct_good_or_service)
	asu_2025_04_active
} else := "CUSTOMER_ASC606_REVENUE_REDUCTION" if {
	_s.counterparty_type == "CUSTOMER"
	common.is_no(_s.customer_award_for_distinct_good_or_service)
} else := "CUSTOMER_DISTINCT_GOOD_OR_SERVICE_COST" if {
	_s.counterparty_type == "CUSTOMER"
	common.is_yes(_s.customer_award_for_distinct_good_or_service)
} else := "NONEMPLOYEE_VENDOR_COMPENSATION" if {
	_s.counterparty_type == "NONEMPLOYEE_VENDOR"
} else := "EMPLOYEE_COMPENSATION"

_vc_constraint_applies := false if {
	asc606_vc_constraint_bypassed
} else := true

outbound_handoffs contains env if {
	g001_effective_status == "IN_SCOPE_ASC718"
	customer_asc606_revenue_reduction
	env := {
		"handoff_type": "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION",
		"caller_topic": "ASC_718",
		"callee_topic": "ASC_606",
		"callee_port": "customer_consideration_reduction.decision",
		"authority_pointers": ["ASC 718-10-15-3", "ASC 606-10-32-25", "ASU 2025-04"],
		"payload": {
			"award_id": _h.award_id,
			"counterparty_type": _s.counterparty_type,
			"asu_2025_04_active": asu_2025_04_active,
			"variable_consideration_constraint_applies": _vc_constraint_applies,
		},
	}
}

outbound_handoffs contains env if {
	g001_effective_status == "IN_SCOPE_ASC718"
	hook_asc805_replacement_award
	env := {
		"handoff_type": "RESERVED_REPLACEMENT_AWARD_HOOK",
		"caller_topic": "ASC_718",
		"callee_topic": "ASC_805",
		"callee_port": "replacement_award.decision",
		"authority_pointers": ["ASC 805-30-30-9", "ASC 718-10-30-2"],
		"payload": {
			"award_id": _h.award_id,
			"reserved_hook": "hooks.asc805_replacement_award",
		},
	}
}

cited_asc_pointers contains "ASC 718-10-15-3"
cited_asc_pointers contains "ASC 718-10-15-5"

cited_asc_pointers contains "ASU 2024-01" if {
	common.is_yes(_s.is_profits_interest_award)
}

cited_asc_pointers contains "ASC 710-10-15-4" if {
	g001_effective_status == "ROUTE_TO_ASC710_CASH_BONUS"
}

cited_asc_pointers contains "ASC 480-10-15-3" if {
	g001_effective_status == "ROUTE_TO_ASC480"
}

cited_asc_pointers contains "ASC 815-10-15-74" if {
	g001_effective_status == "ROUTE_TO_ASC815"
}

cited_asc_pointers contains "ASC 606-10-32-25" if {
	customer_asc606_revenue_reduction
}

cited_asc_pointers contains "ASU 2025-04" if {
	_s.counterparty_type == "CUSTOMER"
	asu_2025_04_active
}

cited_asc_pointers contains "ASC 805-30-30-9" if {
	hook_asc805_replacement_award
}

policy_violations := set()

_g001_emitted := ["ASC718-H001"] if {
	g001_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC718-G001": {
		"status": _g001_trace_status,
		"effective_status": g001_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g001_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC718-G002": {
		"status": "EVALUATED",
		"effective_status": g002_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}

_g001_trace_status := "BLOCKED" if {
	g001_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"
