package usgaap.asc810.primary_beneficiary

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 3 (ASC810-B003): Primary Beneficiary Dual-Prong (G005) & Related-Party Tiebreaker / Silos (G006)
# Bare pointers: ASC 810-10-25-38A, ASC 810-10-25-38D, ASC 810-10-25-44, ASC 810-10-25-57

_pb := input.facts.primary_beneficiary

# ---------------------------------------------------------------------------
# Gate G005: Primary Beneficiary Dual-Prong Test (Unilateral Power + Economics)
# ---------------------------------------------------------------------------

g005_effective_status := "NO_PRIMARY_BENEFICIARY_SHARED_POWER_DEADLOCK" if {
	common.is_yes(_pb.power_is_shared_requiring_mutual_consent_deadlock)
} else := "PRIMARY_BENEFICIARY_CONSOLIDATE_VIE" if {
	common.is_yes(_pb.has_unilateral_power_over_most_significant_activities)
	common.is_yes(_pb.has_potentially_significant_loss_obligation_or_benefit_right)
} else := "NO_SINGLE_PRIMARY_BENEFICIARY_CHECK_RELATED_PARTIES"

# ---------------------------------------------------------------------------
# Gate G006: Related-Party Tiebreaker & Silo Consolidation
# ---------------------------------------------------------------------------

g006_effective_status := "CONSOLIDATE_SILO_DEEMED_SEPARATE_ENTITY" if {
	common.is_yes(_pb.specified_assets_are_sole_source_of_payment_for_specified_liabilities_silo)
	common.is_yes(_pb.reporting_entity_is_primary_beneficiary_of_silo)
} else := "CONSOLIDATE_VIE_COMMON_CONTROL_TIEBREAKER" if {
	common.is_yes(_pb.related_party_group_under_common_control_meets_pb_collectively)
	common.is_yes(_pb.reporting_entity_most_closely_associated_in_common_control_group)
} else := "CONSOLIDATE_VIE_DE_FACTO_AGENT_TIEBREAKER" if {
	common.is_yes(_pb.related_party_de_facto_agent_exists_outside_common_control)
	common.is_yes(_pb.reporting_entity_most_closely_associated_among_de_facto_agents)
} else := "NO_PRIMARY_BENEFICIARY_DO_NOT_CONSOLIDATE"

vie_consolidate := true if {
	g005_effective_status == "PRIMARY_BENEFICIARY_CONSOLIDATE_VIE"
} else := true if {
	g006_effective_status in {
		"CONSOLIDATE_SILO_DEEMED_SEPARATE_ENTITY",
		"CONSOLIDATE_VIE_COMMON_CONTROL_TIEBREAKER",
		"CONSOLIDATE_VIE_DE_FACTO_AGENT_TIEBREAKER",
	}
} else := false

cited_asc_pointers contains "ASC 810-10-25-38A"

cited_asc_pointers contains "ASC 810-10-25-38D" if {
	g005_effective_status == "NO_PRIMARY_BENEFICIARY_SHARED_POWER_DEADLOCK"
}

cited_asc_pointers contains "ASC 810-10-25-44" if {
	g006_effective_status in {
		"CONSOLIDATE_VIE_COMMON_CONTROL_TIEBREAKER",
		"CONSOLIDATE_VIE_DE_FACTO_AGENT_TIEBREAKER",
	}
}

cited_asc_pointers contains "ASC 810-10-25-57" if {
	g006_effective_status == "CONSOLIDATE_SILO_DEEMED_SEPARATE_ENTITY"
}

outbound_handoffs := set()
policy_violations := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC810-G005": {
		"status": "EVALUATED",
		"effective_status": g005_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC810-G006": {
		"status": "EVALUATED",
		"effective_status": g006_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
