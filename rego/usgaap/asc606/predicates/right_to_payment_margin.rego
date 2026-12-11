package usgaap.asc606.predicates.right_to_payment_margin

import rego.v1

# Layer 0 contractual payout-formula and margin rollup for progress-payment eligibility.
# Pure multi-item helpers taking (item, computed, policy).

has_facts(item) if {
	ot := object.get(item, "over_time_facts", {})
	object.get(ot, "payment_margin_facts", null) != null
}

_facts(item) := item.over_time_facts.payment_margin_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "right_to_payment", {})

_min_margin(policy) := object.get(_cfg(policy), "min_reasonable_margin_pct", 0.05)

is_cost_only(item) if {
	has_facts(item)
	object.get(_facts(item), "termination_payout_formula", "UNCLEAR") == "COST_ONLY"
}

evaluate(item, _, policy) := "FAILS_COST_ONLY_OR_NONE" if {
	f := _facts(item)
	object.get(f, "termination_payout_formula", "UNCLEAR") in {"COST_ONLY", "NONE"}
} else := "QUALIFIES_REASONABLE_MARGIN" if {
	f := _facts(item)
	f.termination_payout_formula == "COST_PLUS_MARKUP"
	markup := object.get(f, "contractual_markup_pct", null)
	markup != null
	markup >= _min_margin(policy)
} else := "QUALIFIES_REASONABLE_MARGIN" if {
	f := _facts(item)
	f.termination_payout_formula == "PRO_RATA_CONTRACT_PRICE"
	margin := object.get(f, "estimated_contract_margin_pct", null)
	margin != null
	margin >= _min_margin(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
