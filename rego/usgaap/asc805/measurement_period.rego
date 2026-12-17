package usgaap.asc805.measurement_period

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 5 (ASC805-B005 / ASC805-G009): Measurement Period Cutoff (12m/365d) & Pushdown Election
# Bare pointers: ASC 805-10-25-13, ASC 805-10-25-14, ASC 805-10-25-17, ASC 805-50-25-4, ASC 250-10-45-23, ASU 2015-16

_h := input.facts.header
_mp := input.facts.measurement_period

default mp_event_active := false

mp_event_active if {
	common.is_yes(_h.has_measurement_period_adjustment_event)
}

default within_measurement_period_cap := false

within_measurement_period_cap if {
	_mp.days_elapsed_since_acquisition_date <= 365
}

effective_status := "NO_MEASUREMENT_PERIOD_ADJUSTMENT" if {
	not mp_event_active
} else := "ERROR_CORRECTION_ASC250" if {
	common.is_yes(_mp.prior_period_error_in_initial_accounting)
} else := "ADJUST_GOODWILL_IN_PERIOD_IDENTIFIED_NO_RESTATEMENT" if {
	within_measurement_period_cap
	common.is_yes(_mp.adjustment_facts_existed_at_acquisition_date)
	common.is_yes(_mp.information_unavailable_at_acquisition_close)
} else := "RECOGNIZE_IN_POST_ACQUISITION_EARNINGS"

pushdown_accounting_status := "IRREVOCABLE_PUSHDOWN_ELECTED_STANDALONE" if {
	common.is_yes(_mp.acquiree_elects_standalone_pushdown_accounting)
} else := "NO_PUSHDOWN_ELECTION"

cited_asc_pointers contains "ASC 805-10-25-13" if {
	mp_event_active
}

cited_asc_pointers contains "ASC 805-10-25-14" if {
	mp_event_active
}

cited_asc_pointers contains "ASC 805-10-25-17" if {
	effective_status == "ADJUST_GOODWILL_IN_PERIOD_IDENTIFIED_NO_RESTATEMENT"
}

cited_asc_pointers contains "ASU 2015-16" if {
	effective_status == "ADJUST_GOODWILL_IN_PERIOD_IDENTIFIED_NO_RESTATEMENT"
}

cited_asc_pointers contains "ASC 250-10-45-23" if {
	effective_status == "ERROR_CORRECTION_ASC250"
}

cited_asc_pointers contains "ASC 805-50-25-4" if {
	pushdown_accounting_status == "IRREVOCABLE_PUSHDOWN_ELECTED_STANDALONE"
}

policy_violations := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC805-G009": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
