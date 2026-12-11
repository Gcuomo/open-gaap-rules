package usgaap.asc606.predicates.series_criteria

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 delivery cadence and progress-measure uniformity rollup.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	object.get(item, "series_facts", null) != null
}

_facts(item) := item.series_facts

evaluate(item, _, _) := "YES" if {
	f := _facts(item)
	object.get(f, "delivery_cadence", "UNCLEAR") == "CONTINUOUS_STAND_READY"
	common.tri_state(object.get(f, "underlying_service_varies_by_period", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "progress_measure_identical_all_periods", "UNCLEAR")) == "YES"
} else := "NO" if {
	f := _facts(item)
	object.get(f, "delivery_cadence", "UNCLEAR") == "MILESTONE_DELIVERABLES"
} else := "NO" if {
	f := _facts(item)
	common.tri_state(object.get(f, "underlying_service_varies_by_period", "UNCLEAR")) == "YES"
} else := "NO" if {
	f := _facts(item)
	common.tri_state(object.get(f, "progress_measure_identical_all_periods", "UNCLEAR")) == "NO"
} else := "UNCLEAR"
