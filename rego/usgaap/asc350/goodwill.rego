package usgaap.asc350.goodwill

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 2 (ASC350-B002): Goodwill Triggering, Step 0 (G002) & Quantitative Impairment (G003)
# Bare pointers: ASC 350-20-35-3A, ASC 350-20-35-3C, ASC 350-20-35-8A, ASC 350-20-35-13, ASC 350-20-35-28, ASC 350-20-35-33, ASC 350-20-40-2

_gw := input.facts.goodwill

# ---------------------------------------------------------------------------
# Gate G002: Goodwill Testing Trigger & Qualitative Step 0 Screen
# ---------------------------------------------------------------------------

_testing_triggered if {
	common.is_yes(_gw.annual_goodwill_testing_date_reached)
}

_testing_triggered if {
	common.is_yes(_gw.interim_goodwill_triggering_event_occurred)
}

g002_effective_status := "NO_TESTING_TRIGGER_THIS_PERIOD" if {
	common.is_no(_gw.annual_goodwill_testing_date_reached)
	common.is_no(_gw.interim_goodwill_triggering_event_occurred)
} else := "STEP0_QUALITATIVE_PASSED_NO_QUANT_TEST" if {
	_testing_triggered
	common.is_yes(_gw.elects_qualitative_step0_assessment)
	common.is_no(_gw.step0_more_likely_than_not_impaired)
} else := "PROCEED_TO_QUANTITATIVE_IMPAIRMENT_TEST"

# ---------------------------------------------------------------------------
# Gate G003: Goodwill Quantitative Impairment Cap, Reversal Prohibition & Disposal
# ---------------------------------------------------------------------------

g003_effective_status := "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION" if {
	common.is_yes(_gw.prior_goodwill_impairment_reversal_requested)
} else := "RECOGNIZE_GOODWILL_IMPAIRMENT_CAPPED_AT_BALANCE" if {
	common.is_yes(_gw.reporting_unit_carrying_amount_exceeds_fair_value)
	common.is_yes(_gw.impairment_excess_exceeds_reporting_unit_goodwill_balance)
} else := "RECOGNIZE_GOODWILL_IMPAIRMENT_LOSS" if {
	common.is_yes(_gw.reporting_unit_carrying_amount_exceeds_fair_value)
} else := "NO_GOODWILL_IMPAIRMENT"

partial_disposal_goodwill_allocation_required := true if {
	common.is_yes(_gw.partial_reporting_unit_disposal_occurred)
} else := false

zero_or_negative_carrying_disclosure_required := true if {
	common.is_yes(_gw.reporting_unit_has_zero_or_negative_carrying_amount)
} else := false

reporting_unit_level_valid := true if {
	common.is_yes(_gw.reporting_unit_identified_at_operating_segment_or_below)
} else := false

policy_violations contains "GOODWILL_IMPAIRMENT_REVERSAL_PROHIBITED" if {
	g003_effective_status == "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION"
}

cited_asc_pointers contains "ASC 350-20-35-28"
cited_asc_pointers contains "ASC 350-20-35-33"

cited_asc_pointers contains "ASC 350-20-35-3A" if {
	common.is_yes(_gw.elects_qualitative_step0_assessment)
}

cited_asc_pointers contains "ASC 350-20-35-3C" if {
	common.is_yes(_gw.interim_goodwill_triggering_event_occurred)
}

cited_asc_pointers contains "ASC 350-20-35-8A" if {
	g003_effective_status in {
		"RECOGNIZE_GOODWILL_IMPAIRMENT_CAPPED_AT_BALANCE",
		"RECOGNIZE_GOODWILL_IMPAIRMENT_LOSS",
	}
}

cited_asc_pointers contains "ASC 350-20-35-13" if {
	g003_effective_status == "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION"
}

cited_asc_pointers contains "ASC 350-20-40-2" if {
	partial_disposal_goodwill_allocation_required
}

outbound_handoffs := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC350-G002": {
		"status": "EVALUATED",
		"effective_status": g002_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC350-G003": {
		"status": "EVALUATED",
		"effective_status": g003_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
