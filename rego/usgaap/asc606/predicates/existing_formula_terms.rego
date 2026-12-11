package usgaap.asc606.predicates.existing_formula_terms

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 rate-card, volume-tier, and SKU-catalog telemetry rollup for existing-term exercises.
# Pure helpers taking (facts, computed, policy).

has_facts(facts) if {
	object.get(facts, "existing_formula_facts", null) != null
}

_facts(facts) := facts.existing_formula_facts

evaluate(facts, _, _) := "CONTRACT_MODIFICATION" if {
	f := _facts(facts)
	common.tri_state(object.get(f, "adds_new_sku_not_in_original_contract", "UNCLEAR")) == "YES"
} else := "CONTRACT_MODIFICATION" if {
	f := _facts(facts)
	common.tri_state(object.get(f, "new_unit_price_matches_original_rate_card_or_index", "UNCLEAR")) == "NO"
} else := "CONTRACT_MODIFICATION" if {
	f := _facts(facts)
	common.tri_state(object.get(f, "new_volume_within_original_min_max_tiers", "UNCLEAR")) == "NO"
} else := "EXISTING_CONTRACT_OPERATION" if {
	f := _facts(facts)
	common.tri_state(object.get(f, "new_unit_price_matches_original_rate_card_or_index", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "new_volume_within_original_min_max_tiers", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "adds_new_sku_not_in_original_contract", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
