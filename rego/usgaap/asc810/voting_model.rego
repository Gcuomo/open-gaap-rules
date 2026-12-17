package usgaap.asc810.voting_model

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 4 (ASC810-B004): Voting Interest Control Gate (G007 — Corp & LP Kick-Out, ASU 2015-02)
# Bare pointers: ASC 810-10-15-8, ASC 810-10-25-2, ASC 810-10-25-10, ASU 2015-02, ASC 323-10-15-6, ASC 321-10-15-5

_h := input.facts.header
_vm := input.facts.voting_model
_vq := input.facts.vie_qualification

_is_lp_or_similar if {
	_h.entity_legal_form in {"LIMITED_PARTNERSHIP", "LLC_SIMILAR_TO_LP"}
}

# ---------------------------------------------------------------------------
# Gate G007: Voting Interest Control Gate (Corp >50% & LP Single-LP Kick-Out)
# ---------------------------------------------------------------------------

g007_effective_status := "DO_NOT_CONSOLIDATE_LP_GP_NO_VOE_CONTROL" if {
	_is_lp_or_similar
	common.is_yes(_vm.is_general_partner_of_limited_partnership)
} else := "CONSOLIDATE_VOE_LP_SINGLE_LP_KICKOUT" if {
	_is_lp_or_similar
	common.is_yes(_vm.single_limited_partner_holds_over_50pct_substantive_kickout_rights)
} else := "CONSOLIDATE_VOE_LP_SINGLE_LP_PARTICIPATING" if {
	_is_lp_or_similar
	common.is_yes(_vm.single_limited_partner_holds_substantive_participating_rights)
} else := "DO_NOT_CONSOLIDATE" if {
	_is_lp_or_similar
} else := "DO_NOT_CONSOLIDATE_SUBSTANTIVE_PARTICIPATING_RIGHTS" if {
	common.is_yes(_vm.holds_greater_than_fifty_percent_voting_interest)
	common.is_yes(_vm.noncontrolling_holders_have_substantive_participating_rights)
} else := "CONSOLIDATE_VOE_CORP_MAJORITY_VOTING" if {
	common.is_yes(_vm.holds_greater_than_fifty_percent_voting_interest)
} else := "DO_NOT_CONSOLIDATE"

voe_consolidate := true if {
	g007_effective_status in {
		"CONSOLIDATE_VOE_CORP_MAJORITY_VOTING",
		"CONSOLIDATE_VOE_LP_SINGLE_LP_KICKOUT",
		"CONSOLIDATE_VOE_LP_SINGLE_LP_PARTICIPATING",
	}
} else := false

unconsolidated_investment_handoff_required := true if {
	not voe_consolidate
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated in {"EQUITY_METHOD_ASC323", "EQUITY_SECURITY_ASC321"}
} else := false

_fallback_topic := "ASC_323" if {
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated == "EQUITY_METHOD_ASC323"
} else := "ASC_321"

_fallback_port := "equity_method.decision" if {
	_vq.holds_equity_method_or_fair_value_investment_if_unconsolidated == "EQUITY_METHOD_ASC323"
} else := "equity_security.decision"

outbound_handoffs contains env if {
	unconsolidated_investment_handoff_required
	env := {
		"handoff_id": "ASC810-H004",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_810",
		"callee_topic": _fallback_topic,
		"callee_port": _fallback_port,
		"authority_pointers": ["ASC 323-10-15-6", "ASC 321-10-15-5"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"voe_status": g007_effective_status,
			"fallback_classification": _vq.holds_equity_method_or_fair_value_investment_if_unconsolidated,
		},
	}
}

cited_asc_pointers contains "ASC 810-10-15-8"
cited_asc_pointers contains "ASC 810-10-25-2"

cited_asc_pointers contains "ASC 810-10-25-10" if {
	g007_effective_status == "DO_NOT_CONSOLIDATE_SUBSTANTIVE_PARTICIPATING_RIGHTS"
}

cited_asc_pointers contains "ASU 2015-02" if {
	_is_lp_or_similar
}

cited_asc_pointers contains "ASC 323-10-15-6" if {
	unconsolidated_investment_handoff_required
	_fallback_topic == "ASC_323"
}

cited_asc_pointers contains "ASC 321-10-15-5" if {
	unconsolidated_investment_handoff_required
	_fallback_topic == "ASC_321"
}

policy_violations := set()
active_judgment_handoffs := set()

_g007_emitted := ["ASC810-H004"] if {
	unconsolidated_investment_handoff_required
} else := []

proof_trace := {
	"ASC810-G007": {
		"status": "EVALUATED",
		"effective_status": g007_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g007_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
