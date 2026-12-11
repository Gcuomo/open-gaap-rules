package usgaap.asc606.predicates.over_time_transfer

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 operational proxies for simultaneous consumption and WIP title/site control.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	ot := object.get(item, "over_time_facts", {})
	object.get(ot, "over_time_ab_facts", null) != null
}

_facts(item) := item.over_time_facts.over_time_ab_facts

evaluate_25_27a(item, _, _) := "YES" if {
	f := _facts(item)
	common.tri_state(object.get(f, "replacement_vendor_would_reperform_prior_work", "UNCLEAR")) == "NO"
} else := "NO" if {
	f := _facts(item)
	common.tri_state(object.get(f, "replacement_vendor_would_reperform_prior_work", "UNCLEAR")) == "YES"
} else := "UNCLEAR"

evaluate_25_27b(item, _, _) := "YES" if {
	f := _facts(item)
	common.tri_state(object.get(f, "customer_holds_legal_title_to_wip", "UNCLEAR")) == "YES"
} else := "NO" if {
	f := _facts(item)
	common.tri_state(object.get(f, "work_performed_on_customer_premises_or_tenant", "UNCLEAR")) == "NO"
	common.tri_state(object.get(f, "customer_holds_legal_title_to_wip", "UNCLEAR")) == "NO"
} else := "UNCLEAR"
