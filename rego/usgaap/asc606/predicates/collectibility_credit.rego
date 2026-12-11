package usgaap.asc606.predicates.collectibility_credit

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 credit rating, AR aging, and cash/LC collateral telemetry rollup.
# Pure helpers taking (contract_terms, computed, policy).

has_facts(ct) if {
	object.get(ct, "collectibility_credit_facts", null) != null
}

_facts(ct) := ct.collectibility_credit_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "collectibility", {})

_max_clear_ar(policy) := object.get(_cfg(policy), "max_clear_ar_past_due_90d_usd", 0.0)

_full_collateral_min(policy) := object.get(_cfg(policy), "full_collateral_min_coverage_pct", 1.0)

evaluate(ct, _, policy) := "COLLECTIBLE_PROBABLE" if {
	f := _facts(ct)
	cov := object.get(f, "upfront_cash_or_lc_coverage_pct", null)
	cov != null
	cov >= _full_collateral_min(policy)
} else := "NOT_COLLECTIBLE" if {
	f := _facts(ct)
	common.tri_state(object.get(f, "active_bankruptcy_or_insolvency_flag", "UNCLEAR")) == "YES"
	cov := object.get(f, "upfront_cash_or_lc_coverage_pct", null)
	cov != null
	cov < _full_collateral_min(policy)
} else := "COLLECTIBLE_PROBABLE" if {
	f := _facts(ct)
	object.get(f, "external_credit_grade", "UNRATED") == "INVESTMENT_GRADE"
	ar90 := object.get(f, "erp_customer_ar_past_due_90d_usd", null)
	ar90 != null
	ar90 <= _max_clear_ar(policy)
	common.tri_state(object.get(f, "active_bankruptcy_or_insolvency_flag", "UNCLEAR")) == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
