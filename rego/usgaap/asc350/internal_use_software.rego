package usgaap.asc350.internal_use_software

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 4 (ASC350-B004): CCA Scoping (G006), Capitalization Start Gate (G007), Cost Eligibility/Upgrades/Cessation (G008)
# Bare pointers: ASC 350-40-15-4A, ASC 350-40-25-1, ASC 350-40-25-12, ASC 350-40-25-14, ASC 350-40-30-1, ASC 350-40-35-1, ASC 350-50-25-1, ASU 2018-15, ASU 2025-06, ASC 360-10-35-17, ASC 985-20-25-1

_h := input.facts.header
_sc := input.facts.scope
_sw := input.facts.internal_use_software

# ---------------------------------------------------------------------------
# Gate G006: Cloud Computing Arrangement (CCA) 2-Prong License vs. Hosting Service
# ---------------------------------------------------------------------------

g006_effective_status := "NOT_A_CLOUD_COMPUTING_ARRANGEMENT" if {
	common.is_no(_sc.is_cloud_computing_hosting_arrangement)
} else := "CCA_SOFTWARE_LICENSE_350_40" if {
	common.is_yes(_sc.is_cloud_computing_hosting_arrangement)
	common.is_yes(_sw.cca_right_to_take_possession_without_significant_penalty)
	common.is_yes(_sw.cca_feasible_to_run_on_own_or_third_party_hardware)
} else := "CCA_HOSTING_SERVICE_DEFER_IMPLEMENTATION_350_40" if {
	common.is_yes(_sc.is_cloud_computing_hosting_arrangement)
	common.is_yes(_sw.cca_incurs_implementation_costs)
} else := "CCA_HOSTING_SERVICE_EXPENSE_AS_INCURRED"

# ---------------------------------------------------------------------------
# Gate G007: Capitalization Start Gate (Legacy Stages vs. ASU 2025-06 Uncertainty)
# OVERRIDE_FIRST when policy_effective_asu_2025_06 == YES:
#   Any significant development uncertainty (novel/unproven functionality OR
#   unidentified/revising significant performance requirements) blocks capitalization.
# ---------------------------------------------------------------------------

asu_2025_06_active := true if {
	common.is_yes(_h.policy_effective_asu_2025_06)
} else := false

g007_effective_status := "EXPENSE_BLOCKED_NOVEL_FUNCTIONALITY_UNCERTAINTY" if {
	common.is_yes(_h.policy_effective_asu_2025_06)
	common.is_yes(_sw.has_novel_or_unproven_functionality_unresolved)
} else := "EXPENSE_BLOCKED_UNSTABLE_REQUIREMENTS_UNCERTAINTY" if {
	common.is_yes(_h.policy_effective_asu_2025_06)
	common.is_yes(_sw.significant_performance_requirements_unidentified_or_revising)
} else := "ASU2025_06_CAPITALIZE_WEBSITE_ABSORBED_350_40" if {
	common.is_yes(_h.policy_effective_asu_2025_06)
	common.is_yes(_sw.management_authorized_and_committed_to_funding)
	common.is_yes(_sw.probable_project_completed_for_intended_use)
	common.is_yes(_sw.is_website_development_initiative)
} else := "ASU2025_06_CAPITALIZE_SOFTWARE_350_40" if {
	common.is_yes(_h.policy_effective_asu_2025_06)
	common.is_yes(_sw.management_authorized_and_committed_to_funding)
	common.is_yes(_sw.probable_project_completed_for_intended_use)
} else := "ASU2025_06_EXPENSE_COMMITMENT_OR_PROBABILITY_UNMET" if {
	common.is_yes(_h.policy_effective_asu_2025_06)
} else := "LEGACY_STAGE_EXPENSE_PRELIMINARY" if {
	_sw.legacy_software_project_stage == "PRELIMINARY_PROJECT"
} else := "LEGACY_STAGE_EXPENSE_POST_IMPLEMENTATION" if {
	_sw.legacy_software_project_stage == "POST_IMPLEMENTATION"
} else := "LEGACY_STAGE_CAPITALIZE_APP_DEV" if {
	_sw.legacy_software_project_stage == "APPLICATION_DEVELOPMENT"
	common.is_yes(_sw.management_authorized_and_committed_to_funding)
	common.is_yes(_sw.probable_project_completed_for_intended_use)
} else := "LEGACY_STAGE_EXPENSE_CRITERIA_UNMET"

# ---------------------------------------------------------------------------
# Gate G008: Cost Eligibility, Post-Go-Live Upgrades & Capitalization Cessation
# ---------------------------------------------------------------------------

_has_eligible_dev_costs if {
	common.is_yes(_sw.incurs_direct_coding_configuration_or_testing_costs)
}

_has_eligible_dev_costs if {
	common.is_yes(_sw.incurs_external_third_party_vendor_development_fees)
}

_has_eligible_dev_costs if {
	common.is_yes(_sw.incurs_automated_data_conversion_software_costs)
}

g008_effective_status := "LATER_EXTERNAL_MARKETING_RECOUP_COSTS_ASC985_20" if {
	common.is_yes(_sw.software_marketed_externally_after_internal_use_commenced)
} else := "STALLED_MID_PROJECT_IMPAIRMENT_ASC360" if {
	common.is_yes(_sw.probable_completion_ceased_mid_project)
} else := "CAPITALIZE_POST_GO_LIVE_FUNCTIONALITY_UPGRADE" if {
	common.is_yes(_sw.software_substantially_complete_and_ready_for_use)
	common.is_yes(_sw.post_go_live_upgrade_adds_additional_functionality)
} else := "CEASE_CAPITALIZATION_READY_FOR_USE" if {
	common.is_yes(_sw.software_substantially_complete_and_ready_for_use)
} else := "CAPITALIZE_ELIGIBLE_DEV_COSTS_EXPENSE_INELIGIBLE" if {
	_has_eligible_dev_costs
} else := "EXPENSE_INELIGIBLE_COSTS_ONLY"

ineligible_costs_expensed := true if {
	common.is_yes(_sw.incurs_training_manual_conversion_ga_or_maintenance_costs)
} else := false

stalled_software_asc360_handoff := true if {
	g008_effective_status == "STALLED_MID_PROJECT_IMPAIRMENT_ASC360"
} else := false

later_external_marketing_asc985_handoff := true if {
	g008_effective_status == "LATER_EXTERNAL_MARKETING_RECOUP_COSTS_ASC985_20"
} else := false

outbound_handoffs contains env if {
	stalled_software_asc360_handoff
	env := {
		"handoff_id": "ASC350-H002",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_360",
		"callee_port": "long_lived_asset_impairment.decision",
		"authority_pointers": ["ASC 350-40-35-1", "ASC 360-10-35-17"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"reason": "MID_PROJECT_PROBABLE_COMPLETION_CEASED",
		},
	}
}

outbound_handoffs contains env if {
	later_external_marketing_asc985_handoff
	env := {
		"handoff_id": "ASC350-H003",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_985_20",
		"callee_port": "external_software.decision",
		"authority_pointers": ["ASC 350-40-35-7", "ASC 985-20-25-1"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"reason": "POST_INTERNAL_USE_EXTERNAL_MARKETING",
		},
	}
}

cited_asc_pointers contains "ASC 350-40-25-1"
cited_asc_pointers contains "ASC 350-40-30-1"

cited_asc_pointers contains "ASC 350-40-15-4A" if {
	common.is_yes(_sc.is_cloud_computing_hosting_arrangement)
}

cited_asc_pointers contains "ASU 2018-15" if {
	g006_effective_status == "CCA_HOSTING_SERVICE_DEFER_IMPLEMENTATION_350_40"
}

cited_asc_pointers contains "ASU 2025-06" if {
	asu_2025_06_active
}

cited_asc_pointers contains "ASC 350-50-25-1" if {
	common.is_yes(_sw.is_website_development_initiative)
}

cited_asc_pointers contains "ASC 350-40-25-12" if {
	g008_effective_status == "CAPITALIZE_POST_GO_LIVE_FUNCTIONALITY_UPGRADE"
}

cited_asc_pointers contains "ASC 350-40-25-14" if {
	g008_effective_status == "CEASE_CAPITALIZATION_READY_FOR_USE"
}

cited_asc_pointers contains "ASC 350-40-35-1" if {
	stalled_software_asc360_handoff
}

cited_asc_pointers contains "ASC 360-10-35-17" if {
	stalled_software_asc360_handoff
}

policy_violations := set()
active_judgment_handoffs := set()

_g008_emitted := ["ASC350-H002"] if {
	stalled_software_asc360_handoff
} else := ["ASC350-H003"] if {
	later_external_marketing_asc985_handoff
} else := []

proof_trace := {
	"ASC350-G006": {
		"status": "EVALUATED",
		"effective_status": g006_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC350-G007": {
		"status": "EVALUATED",
		"effective_status": g007_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC350-G008": {
		"status": "EVALUATED",
		"effective_status": g008_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g008_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
