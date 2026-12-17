package usgaap.asc810.private_entity

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 6 (ASC810-B006): Private Company Common-Control VIE Alternative (G010 — ASU 2018-17)
# Bare pointers: ASC 810-10-15-17AD, ASC 810-10-15-17AE, ASU 2018-17

_sc := input.facts.scope
_pe := input.facts.private_entity

# ---------------------------------------------------------------------------
# Gate G010: Private Company Common-Control VIE Alternative (4-Part Gate)
# ---------------------------------------------------------------------------

_four_part_pcc_criteria_met if {
	common.is_yes(_pe.common_control_exists_between_reporting_and_legal_entity)
	common.is_yes(_pe.legal_entity_is_not_a_pbe)
	common.is_yes(_pe.common_control_parent_is_not_a_pbe)
	common.is_no(_pe.reporting_entity_has_direct_or_indirect_voe_controlling_interest)
}

g010_effective_status := "PBE_COMMON_CONTROL_VIE_ALTERNATIVE_VIOLATION" if {
	common.entity_is_pbe == "YES"
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
} else := "PBE_NOT_ELIGIBLE" if {
	common.entity_is_pbe == "YES"
} else := "NFP_OR_EBP_INELIGIBLE_FOR_PCC_VIE_ALTERNATIVE" if {
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
	common.is_yes(_pe.reporting_entity_is_nfp_or_ebp_excluded_from_pcc_alternative)
} else := "NON_PBE_COMMON_CONTROL_VIE_BYPASS_TO_VOE" if {
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
	_four_part_pcc_criteria_met
} else := "NON_PBE_COMMON_CONTROL_CRITERIA_UNMET_APPLY_VIE" if {
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
} else := "NON_PBE_STANDARD_VIE_EVALUATION"

pcc_vie_bypass_active := true if {
	g010_effective_status == "NON_PBE_COMMON_CONTROL_VIE_BYPASS_TO_VOE"
} else := false

policy_violations contains "PBE_ELECTED_NON_PBE_COMMON_CONTROL_VIE_ALTERNATIVE" if {
	g010_effective_status == "PBE_COMMON_CONTROL_VIE_ALTERNATIVE_VIOLATION"
}

cited_asc_pointers contains "ASC 810-10-15-17AD"

cited_asc_pointers contains "ASC 810-10-15-17AE" if {
	pcc_vie_bypass_active
}

cited_asc_pointers contains "ASU 2018-17" if {
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
}

outbound_handoffs := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC810-G010": {
		"status": "EVALUATED",
		"effective_status": g010_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
