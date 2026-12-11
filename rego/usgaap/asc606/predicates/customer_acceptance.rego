package usgaap.asc606.predicates.customer_acceptance

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 customer acceptance specs & ERP pass-rate telemetry rollup.
# Pure multi-item helpers taking (pit_facts, computed, policy).

has_facts(pit) if {
	object.get(pit, "acceptance_facts", null) != null
}

_facts(pit) := pit.acceptance_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "acceptance", {})

_min_pass_rate(policy) := object.get(_cfg(policy), "min_historical_pass_rate_pct", 0.95)

_min_sample(policy) := object.get(_cfg(policy), "min_historical_sample_count", 10)

evaluate(pit, _, policy) := "DEFER_PENDING_CUSTOMER_ACCEPTANCE" if {
	f := _facts(pit)
	common.tri_state(object.get(f, "is_trial_or_evaluation_period", "UNCLEAR")) == "YES"
} else := "DEFER_PENDING_CUSTOMER_ACCEPTANCE" if {
	f := _facts(pit)
	common.tri_state(object.get(f, "acceptance_uses_objective_specs_only", "UNCLEAR")) == "NO"
} else := "ACCEPTANCE_FORMALITY_RECOGNIZE" if {
	f := _facts(pit)
	common.tri_state(object.get(f, "is_trial_or_evaluation_period", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "acceptance_uses_objective_specs_only", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "vendor_can_verify_specs_pre_shipment", "UNCLEAR")) == "YES"
	rate := object.get(f, "erp_historical_acceptance_pass_rate_24m", null)
	sample := object.get(f, "erp_acceptance_sample_count_24m", null)
	rate != null
	sample != null
	sample >= _min_sample(policy)
	rate >= _min_pass_rate(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
