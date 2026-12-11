package usgaap.asc606.predicates.context_distinctness

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 engineering implementation/integration telemetry rollup.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	object.get(item, "context_integration_facts", null) != null
}

_facts(item) := item.context_integration_facts

evaluate(item, _, _) := "SEPARATELY_IDENTIFIABLE" if {
	f := _facts(item)
	object.get(f, "modifies_core_source_code_vs_config_only", "UNCLEAR") == "CONFIG_ONLY"
	common.tri_state(object.get(f, "third_party_partners_routinely_implement", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "customer_can_go_live_independently", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "single_combined_acceptance_milestone", "UNCLEAR")) == "NO"
} else := "INTEGRATED_NON_DISTINCT" if {
	f := _facts(item)
	object.get(f, "modifies_core_source_code_vs_config_only", "UNCLEAR") == "CORE_SOURCE_REWRITE"
	common.tri_state(object.get(f, "customer_can_go_live_independently", "UNCLEAR")) == "NO"
} else := "INTEGRATED_NON_DISTINCT" if {
	f := _facts(item)
	common.tri_state(object.get(f, "single_combined_acceptance_milestone", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "customer_can_go_live_independently", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "third_party_partners_routinely_implement", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS"
