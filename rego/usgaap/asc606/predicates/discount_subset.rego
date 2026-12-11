package usgaap.asc606.predicates.discount_subset

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 ERP historical bundle-discount matching rollup.
# Pure helpers taking (bundle_discount_terms, computed, policy).

has_facts(disc) if {
	object.get(disc, "erp_subset_facts", null) != null
}

_facts(disc) := disc.erp_subset_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "discount_subset", {})

_max_variance(policy) := object.get(_cfg(policy), "historical_match_max_variance_pct", 0.02)

_variance_pct(disc, computed) := v if {
	v := object.get(computed, "subset_discount_variance_pct", null)
	v != null
} else := abs(curr - hist) if {
	f := _facts(disc)
	curr := object.get(f, "current_contract_discount_pct", null)
	hist := object.get(f, "subset_bundle_historical_discount_pct", null)
	curr != null
	hist != null
}

evaluate(disc, computed, policy) := "QUALIFIES_SUBSET_32_37" if {
	f := _facts(disc)
	common.tri_state(object.get(f, "subset_skus_regularly_sold_standalone", "UNCLEAR")) == "YES"
	v := _variance_pct(disc, computed)
	v <= _max_variance(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
