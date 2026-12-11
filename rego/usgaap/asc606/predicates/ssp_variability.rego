package usgaap.asc606.predicates.ssp_variability

import rego.v1

import data.usgaap.asc606.predicates.common

# Layer 0 ERP standalone-sales dispersion rollup for SSP observability and residual eligibility.
# Pure multi-item helpers taking (obs, computed, policy).

has_facts(obs) if {
	object.get(obs, "ssp_variability_facts", null) != null
}

_facts(obs) := obs.ssp_variability_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "ssp_variability", {})

_min_sample(policy) := object.get(_cfg(policy), "min_sample_sales_12m", 5)

_obs_cluster_min(policy) := object.get(_cfg(policy), "observable_cluster_min_pct", 0.75)

_hv_cluster_max(policy) := object.get(_cfg(policy), "highly_variable_max_cluster_pct", 0.40)

_hv_ratio_min(policy) := object.get(_cfg(policy), "highly_variable_min_price_ratio", 2.0)

_coverage_pct(obs, computed) := cov if {
	by_item := object.get(computed, "ssp_corridor_coverage_pct", {})
	cov := by_item[obs.item_id]
	cov != null
} else := in_c / tot if {
	f := _facts(obs)
	tot := object.get(f, "erp_sku_standalone_sales_count_12m", null)
	in_c := object.get(f, "erp_standalone_sales_in_corridor_count_12m", null)
	tot != null
	in_c != null
	tot > 0
}

_min_max_ratio(obs, computed) := ratio if {
	by_item := object.get(computed, "ssp_min_max_ratio", {})
	ratio := by_item[obs.item_id]
	ratio != null
} else := max_p / min_p if {
	f := _facts(obs)
	min_p := object.get(f, "erp_min_standalone_price_usd", null)
	max_p := object.get(f, "erp_max_standalone_price_usd", null)
	min_p != null
	max_p != null
	min_p > 0
}

evaluate(obs, computed, policy) := "RESIDUAL_ELIGIBLE_UNCERTAIN" if {
	f := _facts(obs)
	sales := object.get(f, "erp_sku_standalone_sales_count_12m", null)
	sales == 0
	common.tri_state(object.get(f, "sku_has_established_list_price", "UNCLEAR")) == "NO"
} else := "OBSERVABLE_CLUSTERED" if {
	f := _facts(obs)
	sales := object.get(f, "erp_sku_standalone_sales_count_12m", null)
	sales != null
	sales >= _min_sample(policy)
	cov := _coverage_pct(obs, computed)
	cov >= _obs_cluster_min(policy)
} else := "RESIDUAL_ELIGIBLE_HIGHLY_VARIABLE" if {
	f := _facts(obs)
	sales := object.get(f, "erp_sku_standalone_sales_count_12m", null)
	sales != null
	sales >= _min_sample(policy)
	cov := _coverage_pct(obs, computed)
	cov <= _hv_cluster_max(policy)
	ratio := _min_max_ratio(obs, computed)
	ratio >= _hv_ratio_min(policy)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"
