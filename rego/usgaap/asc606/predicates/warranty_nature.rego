package usgaap.asc606.predicates.warranty_nature

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 operational/legal warranty telemetry rollup.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	wo := object.get(item, "warranty_and_option_terms", {})
	object.get(wo, "warranty_facts", null) != null
}

_facts(item) := item.warranty_and_option_terms.warranty_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "warranty", {})

_max_multiplier(policy) := object.get(_cfg(policy), "standard_duration_max_multiplier", 1.5)

evaluate(item, _, policy) := "SERVICE_WARRANTY_DISTINCT_PO" if {
	f := _facts(item)
	common.tri_state(object.get(f, "includes_non_defect_services", "UNCLEAR")) == "YES"
} else := "ASSURANCE_WARRANTY_ASC460" if {
	f := _facts(item)
	common.tri_state(object.get(f, "includes_non_defect_services", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "warranty_required_by_law", "UNCLEAR")) == "YES"
} else := "ASSURANCE_WARRANTY_ASC460" if {
	f := _facts(item)
	common.tri_state(object.get(f, "includes_non_defect_services", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "warranty_required_by_law", "UNCLEAR")) == "NO"
	wm := object.get(f, "warranty_months", null)
	pm := object.get(f, "standard_peer_warranty_months", null)
	wm != null
	pm != null
	pm > 0
	wm <= pm * _max_multiplier(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
