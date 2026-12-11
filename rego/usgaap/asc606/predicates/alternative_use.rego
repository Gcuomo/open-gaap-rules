package usgaap.asc606.predicates.alternative_use

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 operational rollup for contractual redirection bars and rework/BOM economics.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	ot := object.get(item, "over_time_facts", {})
	object.get(ot, "alternative_use_facts", null) != null
}

_facts(item) := item.over_time_facts.alternative_use_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "alternative_use", {})

_rework_trivial_max(policy) := object.get(_cfg(policy), "rework_trivial_max_pct", 0.05)

_rework_prohibitive_min(policy) := object.get(_cfg(policy), "rework_prohibitive_min_pct", 0.25)

_custom_bom_prohibitive_min(policy) := object.get(_cfg(policy), "custom_bom_prohibitive_min_pct", 0.80)

_rework_ratio(item, computed) := ratio if {
	ratios := object.get(computed, "alternative_use_rework_ratios", {})
	ratio := ratios[item.item_id]
	ratio != null
} else := rw / cp if {
	f := _facts(item)
	rw := object.get(f, "estimated_rework_cost_usd", null)
	cp := object.get(f, "contract_price_usd", null)
	rw != null
	cp != null
	cp > 0
}

# Contractual prohibition short-circuits ahead of numeric rework/BOM evaluation.
evaluate(item, computed, policy) := "NO_ALTERNATIVE_USE" if {
	f := _facts(item)
	common.tri_state(object.get(f, "contract_prohibits_redirection", "UNCLEAR")) == "YES"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	f := _facts(item)
	common.tri_state(object.get(f, "contract_prohibits_redirection", "UNCLEAR")) == "UNCLEAR"
} else := "NO_ALTERNATIVE_USE" if {
	f := _facts(item)
	common.tri_state(f.contract_prohibits_redirection) == "NO"
	bom := object.get(f, "erp_custom_bom_cost_pct", null)
	bom != null
	bom >= _custom_bom_prohibitive_min(policy)
} else := "NO_ALTERNATIVE_USE" if {
	f := _facts(item)
	common.tri_state(f.contract_prohibits_redirection) == "NO"
	ratio := _rework_ratio(item, computed)
	ratio >= _rework_prohibitive_min(policy)
} else := "HAS_ALTERNATIVE_USE" if {
	f := _facts(item)
	common.tri_state(f.contract_prohibits_redirection) == "NO"
	bom := object.get(f, "erp_custom_bom_cost_pct", null)
	bom != null
	bom < _custom_bom_prohibitive_min(policy)
	ratio := _rework_ratio(item, computed)
	ratio <= _rework_trivial_max(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
