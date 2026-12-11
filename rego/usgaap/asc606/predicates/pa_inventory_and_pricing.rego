package usgaap.asc606.predicates.pa_inventory_and_pricing

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 supplier-commitment and resale-pricing operational rollup.
# Pure multi-item helpers taking (principal_agent_obj, computed, policy).

has_facts(pa) if {
	object.get(pa, "inventory_and_pricing_facts", null) != null
}

_facts(pa) := pa.inventory_and_pricing_facts

inventory_risk(pa, _, _) := "YES" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "entity_commits_nonrefundable_min_to_supplier", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "entity_has_unconditional_return_right_to_supplier", "UNCLEAR")) == "NO"
} else := "YES" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "entity_takes_title_before_customer_order", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "entity_has_unconditional_return_right_to_supplier", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "entity_commits_nonrefundable_min_to_supplier", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "entity_takes_title_before_customer_order", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "entity_has_unconditional_return_right_to_supplier", "UNCLEAR")) == "YES"
} else := "UNCLEAR"

pricing_discretion(pa, _, _) := "YES" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "supplier_sets_fixed_or_capped_resale_price", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "entity_retains_100pct_price_variance", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "entity_paid_fixed_commission_pct", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "supplier_sets_fixed_or_capped_resale_price", "UNCLEAR")) == "YES"
} else := "NO" if {
	f := _facts(pa)
	common.tri_state(object.get(f, "entity_paid_fixed_commission_pct", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "entity_retains_100pct_price_variance", "UNCLEAR")) == "NO"
} else := "UNCLEAR"
