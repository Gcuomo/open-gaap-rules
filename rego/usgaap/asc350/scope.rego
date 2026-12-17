package usgaap.asc350.scope

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 1 (ASC350-B001): Scope, Subtopic Routing & Software Carve-Outs (G001)
# Bare pointers: ASC 350-20-15-1, ASC 350-30-15-1, ASC 350-40-15-2, ASC 350-40-15-4A, ASC 350-50-15-1, ASC 350-60-15-1, ASC 985-20-15-1, ASC 730-10-15-4

_h := input.facts.header
_sc := input.facts.scope

# ---------------------------------------------------------------------------
# Gate G001: Scope & Subtopic Routing (OVERRIDE_FIRST for external & R&D carve-outs)
# ---------------------------------------------------------------------------

g001_effective_status := "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20" if {
	common.is_yes(_sc.has_substantive_plan_to_market_software_externally)
} else := "CARVE_OUT_RD_SOFTWARE_ASC730" if {
	common.is_yes(_sc.software_is_rd_pilot_or_lacks_alternative_future_use)
} else := "ROUTE_GOODWILL_350_20" if {
	_h.asset_subtopic_candidate == "GOODWILL_350_20"
} else := "ROUTE_GOODWILL_350_20" if {
	common.is_yes(_sc.is_acquired_or_recognized_goodwill)
} else := "ROUTE_CRYPTO_ASSET_350_60" if {
	_h.asset_subtopic_candidate == "CRYPTO_ASSET_350_60"
} else := "ROUTE_INTERNAL_USE_SOFTWARE_350_40" if {
	_h.asset_subtopic_candidate in {"INTERNAL_USE_SOFTWARE_350_40", "WEBSITE_DEVELOPMENT_350_50"}
} else := "ROUTE_INTERNAL_USE_SOFTWARE_350_40" if {
	common.is_yes(_sc.is_cloud_computing_hosting_arrangement)
} else := "ROUTE_GENERAL_INTANGIBLE_350_30"

outbound_handoffs contains env if {
	g001_effective_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
	env := {
		"handoff_id": "ASC350-H003",
		"handoff_type": "CARVE_OUT_TO_ASC985_20",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_985_20",
		"callee_port": "external_software.decision",
		"authority_pointers": ["ASC 350-40-15-7", "ASC 985-20-15-1"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"reason": "SUBSTANTIVE_PLAN_TO_MARKET_EXTERNALLY",
		},
	}
}

outbound_handoffs contains env if {
	g001_effective_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
	env := {
		"handoff_id": "ASC350-H004",
		"handoff_type": "CARVE_OUT_TO_ASC730",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_730",
		"callee_port": "rd_software.decision",
		"authority_pointers": ["ASC 350-40-15-7", "ASC 730-10-15-4"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"reason": "RD_PILOT_OR_NO_ALTERNATIVE_FUTURE_USE",
		},
	}
}

cited_asc_pointers contains "ASC 350-20-15-1" if {
	g001_effective_status == "ROUTE_GOODWILL_350_20"
}

cited_asc_pointers contains "ASC 350-30-15-1" if {
	g001_effective_status == "ROUTE_GENERAL_INTANGIBLE_350_30"
}

cited_asc_pointers contains "ASC 350-40-15-2" if {
	g001_effective_status == "ROUTE_INTERNAL_USE_SOFTWARE_350_40"
}

cited_asc_pointers contains "ASC 350-50-15-1" if {
	_h.asset_subtopic_candidate == "WEBSITE_DEVELOPMENT_350_50"
}

cited_asc_pointers contains "ASC 350-60-15-1" if {
	g001_effective_status == "ROUTE_CRYPTO_ASSET_350_60"
}

cited_asc_pointers contains "ASC 985-20-15-1" if {
	g001_effective_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
}

cited_asc_pointers contains "ASC 730-10-15-4" if {
	g001_effective_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
}

policy_violations := set()

active_judgment_handoffs := set()

_g001_emitted := ["ASC350-H003"] if {
	g001_effective_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
} else := ["ASC350-H004"] if {
	g001_effective_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
} else := []

proof_trace := {
	"ASC350-G001": {
		"status": "EVALUATED",
		"effective_status": g001_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g001_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
