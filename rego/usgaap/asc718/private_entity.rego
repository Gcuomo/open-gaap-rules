package usgaap.asc718.private_entity

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 6 (ASC718-B006 / ASC718-G010): Non-PBE Practical Expedients
# Bare pointers: ASC 718-10-30-20, ASC 718-10-30-20B, ASC 718-30-30-2, ASC 718-10-55-37, ASU 2021-07

_p := input.facts.private_entity

_any_expedient_elected if {
	common.is_yes(_p.elects_intrinsic_value_for_liabilities)
}

_any_expedient_elected if {
	common.is_yes(_p.elects_calculated_value_volatility)
}

_any_expedient_elected if {
	common.is_yes(_p.elects_expected_term_practical_expedient)
}

_any_expedient_elected if {
	common.is_yes(_p.elects_409a_reasonable_application_expedient)
}

elected_expedients contains "INTRINSIC_VALUE_FOR_LIABILITIES" if {
	common.is_non_pbe
	common.is_yes(_p.elects_intrinsic_value_for_liabilities)
}

elected_expedients contains "CALCULATED_VALUE_VOLATILITY" if {
	common.is_non_pbe
	common.is_yes(_p.elects_calculated_value_volatility)
}

elected_expedients contains "EXPECTED_TERM_PRACTICAL_EXPEDIENT" if {
	common.is_non_pbe
	common.is_yes(_p.elects_expected_term_practical_expedient)
}

elected_expedients contains "SECTION_409A_REASONABLE_APPLICATION" if {
	common.is_non_pbe
	common.is_yes(_p.elects_409a_reasonable_application_expedient)
}

effective_status := "PBE_EXPEDIENTS_INELIGIBLE_VIOLATION" if {
	not common.is_non_pbe
	_any_expedient_elected
} else := "PBE_NOT_ELIGIBLE" if {
	not common.is_non_pbe
} else := "NON_PBE_INTRINSIC_VALUE_LIABILITY_ELECTED" if {
	common.is_non_pbe
	common.is_yes(_p.elects_intrinsic_value_for_liabilities)
} else := "NON_PBE_VALUATION_EXPEDIENTS_ELECTED" if {
	common.is_non_pbe
	count(elected_expedients) > 0
} else := "NON_PBE_FAIR_VALUE_DEFAULT"

policy_violations contains v if {
	not common.is_non_pbe
	_any_expedient_elected
	v := {
		"code": "PBE_CANNOT_ELECT_NON_PBE_ASC718_EXPEDIENTS",
		"gate": "ASC718-G010",
		"asc_pointers": ["ASC 718-10-30-20", "ASC 718-30-30-2", "ASU 2021-07"],
	}
}

cited_asc_pointers contains "ASC 718-30-30-2" if {
	common.is_non_pbe
	common.is_yes(_p.elects_intrinsic_value_for_liabilities)
}

cited_asc_pointers contains "ASC 718-10-30-20" if {
	common.is_non_pbe
	common.is_yes(_p.elects_calculated_value_volatility)
}

cited_asc_pointers contains "ASC 718-10-30-20B" if {
	common.is_non_pbe
	common.is_yes(_p.elects_expected_term_practical_expedient)
}

cited_asc_pointers contains "ASU 2021-07" if {
	common.is_non_pbe
	common.is_yes(_p.elects_409a_reasonable_application_expedient)
}

proof_trace := {
	"ASC718-G010": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
