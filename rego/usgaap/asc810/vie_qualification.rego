package usgaap.asc810.vie_qualification

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 2 (ASC810-B002): Variable Interest & Decision-Maker Fee (G003) + VIE Characteristics (G004)
# Bare pointers: ASC 810-10-15-14, ASC 810-10-55-37, ASC 810-10-55-37D, ASU 2015-02, ASU 2018-17

_h := input.facts.header
_vq := input.facts.vie_qualification

# ---------------------------------------------------------------------------
# Gate G003: Variable Interest & Decision-Maker Fee Exemption (ASU 2018-17)
# ---------------------------------------------------------------------------

g003_effective_status := "DECISION_MAKER_FEE_EXEMPT_NO_VARIABLE_INTEREST" if {
	common.is_yes(_vq.is_decision_maker_or_service_provider)
	common.is_yes(_vq.decision_maker_fee_is_commensurate_and_at_market)
	common.is_yes(_vq.other_interests_including_proportional_cc_related_party_are_insignificant)
} else := "NO_CONSOLIDATION_NO_VARIABLE_INTEREST" if {
	common.is_no(_vq.holds_contractual_or_ownership_variable_interest)
} else := "HOLDS_VARIABLE_INTEREST_EVALUATE_VIE"

# ---------------------------------------------------------------------------
# Gate G004: VIE Qualification Characteristics (OVERRIDE_FIRST)
# ---------------------------------------------------------------------------

_is_lp_or_similar if {
	_h.entity_legal_form in {"LIMITED_PARTNERSHIP", "LLC_SIMILAR_TO_LP"}
}

_equity_lacks_control_characteristics if {
	common.is_no(_vq.equity_group_at_risk_has_power_to_direct_significant_activities)
}

_equity_lacks_control_characteristics if {
	common.is_no(_vq.equity_group_at_risk_has_obligation_to_absorb_expected_losses)
}

_equity_lacks_control_characteristics if {
	common.is_no(_vq.equity_group_at_risk_has_right_to_receive_expected_residual_returns)
}

g004_effective_status := "VIE_INSUFFICIENT_EQUITY_AT_RISK" if {
	common.is_no(_vq.equity_investment_at_risk_is_sufficient_for_expected_losses)
} else := "VIE_LP_LACKS_KICKOUT_OR_PARTICIPATING_RIGHTS" if {
	_is_lp_or_similar
	common.is_no(_vq.lp_has_substantive_simple_majority_kickout_or_participating_rights)
} else := "VIE_EQUITY_GROUP_LACKS_CONTROL_CHARACTERISTICS" if {
	_equity_lacks_control_characteristics
} else := "VIE_ANTI_ABUSE_DISPROPORTIONATE_VOTING" if {
	common.is_yes(_vq.voting_rights_disproportionate_to_economic_obligations_or_returns)
	common.is_yes(_vq.substantially_all_activities_involve_disproportionately_few_voting_party)
} else := "VOTING_INTEREST_ENTITY"

entity_is_vie := true if {
	g004_effective_status != "VOTING_INTEREST_ENTITY"
} else := false

cited_asc_pointers contains "ASC 810-10-15-14"
cited_asc_pointers contains "ASC 810-10-55-37"

cited_asc_pointers contains "ASC 810-10-55-37D" if {
	common.is_yes(_vq.is_decision_maker_or_service_provider)
}

cited_asc_pointers contains "ASU 2018-17" if {
	g003_effective_status == "DECISION_MAKER_FEE_EXEMPT_NO_VARIABLE_INTEREST"
}

cited_asc_pointers contains "ASU 2015-02" if {
	_is_lp_or_similar
}

outbound_handoffs := set()
policy_violations := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC810-G003": {
		"status": "EVALUATED",
		"effective_status": g003_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC810-G004": {
		"status": "EVALUATED",
		"effective_status": g004_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
