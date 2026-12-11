package usgaap.asc606.predicates.ip_functionality

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 operational rollup for IP utility characteristics.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	ip := object.get(item, "ip_license_terms", {})
	object.get(ip, "operational_facts", null) != null
}

_facts(item) := item.ip_license_terms.operational_facts

_has_unclear(f) if {
	object.get(f, "asset_capability", "UNCLEAR") == "UNCLEAR"
}

_has_unclear(f) if {
	object.get(f, "operates_if_vendor_ceases_activity", "UNCLEAR") == "UNCLEAR"
}

_has_unclear(f) if {
	common.tri_state(object.get(f, "requires_continuous_vendor_data_or_content_feed", "UNCLEAR")) == "UNCLEAR"
}

evaluate(item, _, _) := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	f := _facts(item)
	_has_unclear(f)
} else := "FUNCTIONAL_IP" if {
	f := _facts(item)
	f.asset_capability in {"EXECUTES_CODE", "FORMULA_OR_PATENT", "FIXED_MEDIA"}
	f.operates_if_vendor_ceases_activity == "YES_FULL_UTILITY"
	common.tri_state(f.requires_continuous_vendor_data_or_content_feed) == "NO"
	object.get(f, "erp_sold_without_pcs_or_updates", "NO_HISTORY") in {"YES", "NO_HISTORY"}
} else := "SYMBOLIC_IP" if {
	f := _facts(item)
	f.asset_capability == "BRAND_OR_TRADEMARK_ONLY"
	f.operates_if_vendor_ceases_activity in {"DEGRADES_RAPIDLY", "NO_UTILITY"}
} else := "SYMBOLIC_IP" if {
	f := _facts(item)
	f.asset_capability != "HYBRID"
	f.operates_if_vendor_ceases_activity == "NO_UTILITY"
	common.tri_state(f.requires_continuous_vendor_data_or_content_feed) == "YES"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
