package usgaap.asc350.private_entity

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 6 (ASC350-B006): Non-PBE Goodwill Alternatives (G010 — ASC 350-20 PCC & ASU 2021-03)
# Bare pointers: ASC 350-20-15-4, ASC 350-20-35-63, ASC 350-20-35-66, ASC 350-20-35-83, ASU 2021-03, ASC 805-20-15-2

_h := input.facts.header
_pe := input.facts.private_entity

# ---------------------------------------------------------------------------
# Gate G010: Non-PBE Goodwill Alternatives (<=10yr Amort, Entity-Level, ASU 2021-03)
# ---------------------------------------------------------------------------

_any_pcc_goodwill_election if {
	common.is_yes(_pe.elects_pcc_goodwill_straight_line_amortization_10yr)
}

_any_pcc_goodwill_election if {
	common.is_yes(_pe.elects_pcc_entity_level_impairment_testing)
}

_any_pcc_goodwill_election if {
	common.is_yes(_pe.elects_pcc_triggering_event_only_testing)
}

_any_pcc_goodwill_election if {
	common.is_yes(_pe.elects_asu_2021_03_period_end_trigger_evaluation)
}

_any_pcc_goodwill_election if {
	common.is_yes(_pe.paired_with_asc805_pcc_intangible_alternative)
}

g010_effective_status := "PBE_PCC_GOODWILL_INELIGIBLE_VIOLATION" if {
	common.entity_is_pbe == "YES"
	_any_pcc_goodwill_election
} else := "PBE_NOT_ELIGIBLE" if {
	common.entity_is_pbe == "YES"
} else := "PCC_AMORTIZATION_EXCEEDS_10YR_VIOLATION" if {
	common.is_yes(_pe.elects_pcc_goodwill_straight_line_amortization_10yr)
	common.is_no(_pe.pcc_amortization_period_ten_years_or_less)
} else := "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED" if {
	_any_pcc_goodwill_election
} else := "NON_PBE_STANDARD_GOODWILL_MODEL"

elected_alternatives contains "PCC_GOODWILL_STRAIGHT_LINE_AMORTIZATION_10YR" if {
	g010_effective_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	common.is_yes(_pe.elects_pcc_goodwill_straight_line_amortization_10yr)
}

elected_alternatives contains "PCC_ENTITY_LEVEL_IMPAIRMENT_TESTING" if {
	g010_effective_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	common.is_yes(_pe.elects_pcc_entity_level_impairment_testing)
}

elected_alternatives contains "PCC_TRIGGERING_EVENT_ONLY_TESTING" if {
	g010_effective_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	common.is_yes(_pe.elects_pcc_triggering_event_only_testing)
}

elected_alternatives contains "ASU_2021_03_PERIOD_END_TRIGGER_EVALUATION" if {
	g010_effective_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	common.is_yes(_pe.elects_asu_2021_03_period_end_trigger_evaluation)
}

asc805_pcc_pairing_active := true if {
	g010_effective_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	common.is_yes(_pe.paired_with_asc805_pcc_intangible_alternative)
} else := true if {
	common.is_yes(_h.originated_from_business_combination_asc805)
} else := false

outbound_handoffs contains env if {
	asc805_pcc_pairing_active
	env := {
		"handoff_id": "ASC350-H001",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_805",
		"callee_port": "pcc_goodwill_pairing.decision",
		"authority_pointers": ["ASC 350-20-15-4", "ASC 805-20-15-2"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"pcc_intangible_pairing_elected": common.tri_state(_pe.paired_with_asc805_pcc_intangible_alternative) == "YES",
			"originated_from_business_combination": common.tri_state(_h.originated_from_business_combination_asc805) == "YES",
		},
	}
}

policy_violations contains "PBE_ELECTED_NON_PBE_PCC_GOODWILL_ALTERNATIVE" if {
	g010_effective_status == "PBE_PCC_GOODWILL_INELIGIBLE_VIOLATION"
}

policy_violations contains "PCC_GOODWILL_AMORTIZATION_PERIOD_EXCEEDS_10_YEARS" if {
	g010_effective_status == "PCC_AMORTIZATION_EXCEEDS_10YR_VIOLATION"
}

cited_asc_pointers contains "ASC 350-20-15-4"

cited_asc_pointers contains "ASC 350-20-35-63" if {
	common.is_yes(_pe.elects_pcc_goodwill_straight_line_amortization_10yr)
}

cited_asc_pointers contains "ASC 350-20-35-66" if {
	common.is_yes(_pe.elects_pcc_entity_level_impairment_testing)
}

cited_asc_pointers contains "ASC 350-20-35-83" if {
	common.is_yes(_pe.elects_asu_2021_03_period_end_trigger_evaluation)
}

cited_asc_pointers contains "ASU 2021-03" if {
	common.is_yes(_pe.elects_asu_2021_03_period_end_trigger_evaluation)
}

cited_asc_pointers contains "ASC 805-20-15-2" if {
	asc805_pcc_pairing_active
}

active_judgment_handoffs := set()

_g010_emitted := ["ASC350-H001"] if {
	asc805_pcc_pairing_active
} else := []

proof_trace := {
	"ASC350-G010": {
		"status": "EVALUATED",
		"effective_status": g010_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g010_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
