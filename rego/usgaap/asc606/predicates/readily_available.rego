package usgaap.asc606.predicates.readily_available

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 ERP catalog and open-interface operational rollup for standalone benefit capability.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	object.get(item, "readily_available_facts", null) != null
}

_facts(item) := item.readily_available_facts

evaluate(item, _, _) := "YES" if {
	f := _facts(item)
	inv := object.get(f, "erp_standalone_sku_invoices_24m", null)
	inv != null
	inv > 0
} else := "YES" if {
	f := _facts(item)
	common.tri_state(object.get(f, "uses_open_standard_interfaces", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "certified_third_party_integrators_exist", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "requires_proprietary_vendor_only_component", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(item)
	inv := object.get(f, "erp_standalone_sku_invoices_24m", null)
	inv == 0
	common.tri_state(object.get(f, "requires_proprietary_vendor_only_component", "UNCLEAR")) == "YES"
	common.tri_state(object.get(f, "certified_third_party_integrators_exist", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(item)
	inv := object.get(f, "erp_standalone_sku_invoices_24m", null)
	inv == 0
	common.tri_state(object.get(f, "uses_open_standard_interfaces", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "certified_third_party_integrators_exist", "UNCLEAR")) == "NO"
} else := "UNCLEAR"
