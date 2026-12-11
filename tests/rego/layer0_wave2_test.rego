package usgaap.asc606.layer0_wave2_test

import rego.v1

import data.usgaap.asc606.overlays.principal_vs_agent as pa
import data.usgaap.asc606.step1_contract
import data.usgaap.asc606.step4_allocation
import data.usgaap.asc606.step5_recognition

_policy := {
	"asc606": {
		"step1_contract": {"substantive_termination_penalty_min_pct": 15.0},
		"step4_allocation": {"ssp_corridor_pct": 15.0},
		"ssp_variability": {
			"min_sample_sales_12m": 5,
			"observable_cluster_min_pct": 0.75,
			"highly_variable_max_cluster_pct": 0.40,
			"highly_variable_min_price_ratio": 2.00,
		},
		"discount_subset": {"historical_match_max_variance_pct": 0.02},
		"right_to_payment": {"min_reasonable_margin_pct": 0.05},
		"collectibility": {
			"max_clear_ar_past_due_90d_usd": 0.0,
			"full_collateral_min_coverage_pct": 1.0,
		},
	},
}

_two_distinct_items := [
	{
		"item_id": "SKU-A",
		"item_category": "SERVICE",
		"sold_standalone_in_catalog": true,
		"customer_can_benefit_with_readily_available_resources": "YES",
		"requires_significant_integration_service": "NO",
		"significantly_modifies_or_customizes_existing_items": "NO",
		"highly_interdependent_or_interrelated": "NO",
		"part_of_single_series_under_25_14b": "NO",
	},
	{
		"item_id": "SKU-B",
		"item_category": "SERVICE",
		"sold_standalone_in_catalog": true,
		"customer_can_benefit_with_readily_available_resources": "YES",
		"requires_significant_integration_service": "NO",
		"significantly_modifies_or_customizes_existing_items": "NO",
		"highly_interdependent_or_interrelated": "NO",
		"part_of_single_series_under_25_14b": "NO",
	},
]

test_wave2_ssp_variability_clustering_residual_and_thin_sample if {
	# High clustering (80% >= 75%, n=20) blocks residual approach; zero history + no list clears residual
	clustered_vs_uncertain := {
		"facts": {
			"promised_items": _two_distinct_items,
			"allocation_terms": {
				"ssp_observations": [
					{
						"item_id": "SKU-A",
						"has_observable_standalone_sales": false,
						"standalone_price_variability": "HIGHLY_VARIABLE_WIDE_RANGE",
						"proposed_estimation_method": "RESIDUAL_APPROACH",
						"ssp_variability_facts": {
							"erp_sku_standalone_sales_count_12m": 20,
							"erp_standalone_sales_in_corridor_count_12m": 16,
							"erp_min_standalone_price_usd": 950,
							"erp_max_standalone_price_usd": 1050,
							"sku_has_established_list_price": "YES",
						},
					},
					{
						"item_id": "SKU-B",
						"has_observable_standalone_sales": false,
						"standalone_price_variability": "NARROW_CORRIDOR",
						"proposed_estimation_method": "RESIDUAL_APPROACH",
						"ssp_variability_facts": {
							"erp_sku_standalone_sales_count_12m": 0,
							"erp_standalone_sales_in_corridor_count_12m": 0,
							"erp_min_standalone_price_usd": null,
							"erp_max_standalone_price_usd": null,
							"sku_has_established_list_price": "NO",
						},
					},
				],
				"bundle_discount_terms": {
					"has_bundle_discount": false,
					"regularly_sells_each_distinct_item_standalone": false,
					"regularly_sells_subset_at_discount": false,
					"subset_item_ids": [],
					"discount_substantially_same_as_standalone_subset_discount": "NOT_APPLICABLE",
				},
				"variable_allocation_terms": {
					"has_variable_consideration_to_allocate": false,
					"variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
					"target_item_ids": [],
					"allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
				},
			},
		},
		"computed": {"ssp_corridor_coverage_pct": {"SKU-A": 0.80}},
		"resolved_judgments": {},
	}
	res := step4_allocation.ssp_item_results with input as clustered_vs_uncertain with data.company_policy as _policy
	res["SKU-A"].raw_status == "OBSERVABLE_SSP_32_32"
	res["SKU-A"].residual_eligible_32_34c == false
	res["SKU-B"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	res["SKU-B"].residual_eligible_32_34c == true

	# Prohibited residual proposal on clustered SKU-A triggers policy violation
	viols := step4_allocation.policy_violations with input as clustered_vs_uncertain with data.company_policy as _policy
	some v in viols
	v.code == "PROHIBITED_RESIDUAL_APPROACH_32_34C"
	v.item_id == "SKU-A"

	# Thin sample (n=3 < 5) triggers STEP4_RESIDUAL_ELIGIBILITY_JUDGMENT
	thin_sample := object.union(clustered_vs_uncertain, {
		"facts": {
			"promised_items": _two_distinct_items,
			"allocation_terms": object.union(clustered_vs_uncertain.facts.allocation_terms, {
				"ssp_observations": [
					clustered_vs_uncertain.facts.allocation_terms.ssp_observations[0],
					{
						"item_id": "SKU-B",
						"has_observable_standalone_sales": true,
						"standalone_price_variability": "NARROW_CORRIDOR",
						"proposed_estimation_method": "NONE",
						"ssp_variability_facts": {
							"erp_sku_standalone_sales_count_12m": 3,
							"erp_standalone_sales_in_corridor_count_12m": 2,
							"erp_min_standalone_price_usd": 500,
							"erp_max_standalone_price_usd": 1200,
							"sku_has_established_list_price": "NO",
						},
					},
				],
			}),
		},
	})
	handoffs := step4_allocation.active_judgment_handoffs with input as thin_sample with data.company_policy as _policy
	some h in handoffs
	h.item_id == "SKU-B"
	h.code == "STEP4_RESIDUAL_ELIGIBILITY_JUDGMENT"
}

test_wave2_discount_subset_erp_variance_matching if {
	three_items := array.concat(_two_distinct_items, [object.union(_two_distinct_items[0], {"item_id": "SKU-C"})])
	base_disc := {
		"facts": {
			"promised_items": three_items,
			"allocation_terms": {
				"ssp_observations": [],
				"bundle_discount_terms": {
					"has_bundle_discount": true,
					"regularly_sells_each_distinct_item_standalone": false,
					"regularly_sells_subset_at_discount": false,
					"subset_item_ids": ["SKU-A", "SKU-B"],
					"discount_substantially_same_as_standalone_subset_discount": "NO",
					"erp_subset_facts": {
						"subset_skus_regularly_sold_standalone": "YES",
						"subset_bundle_historical_discount_pct": 0.15,
						"current_contract_discount_pct": 0.16,
					},
				},
				"variable_allocation_terms": {
					"has_variable_consideration_to_allocate": false,
					"variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
					"target_item_ids": [],
					"allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
				},
			},
		},
		"computed": {"subset_discount_variance_pct": 0.01},
		"resolved_judgments": {},
	}
	step4_allocation.discount_raw_status == "ALLOCATE_DISCOUNT_TO_SUBSET_32_37" with input as base_disc with data.company_policy as _policy

	# Variance 0.06 > 0.02 cap -> STEP4_DISCOUNT_SUBSET_JUDGMENT
	wide_var := object.union(base_disc, {"computed": {"subset_discount_variance_pct": 0.06}})
	step4_allocation.discount_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as wide_var with data.company_policy as _policy
	handoffs := step4_allocation.active_judgment_handoffs with input as wide_var with data.company_policy as _policy
	some h in handoffs
	h.code == "STEP4_DISCOUNT_SUBSET_JUDGMENT"
}

test_wave2_right_to_payment_margin_cost_only_markup_and_gray_zone if {
	base_ot := {
		"item_id": "CUSTOM-1",
		"item_category": "GOOD",
		"over_time_facts": {
			"customer_simultaneously_receives_and_consumes_benefits": "NO",
			"another_entity_would_not_need_to_reperform_work": "NO",
			"entity_creates_or_enhances_asset_customer_controls": "NO",
			"asset_has_alternative_use_to_entity": "NO_CONTRACTUAL_RESTRICTION",
			"enforceable_right_to_payment_for_performance_completed": true,
			"termination_payment_includes_reasonable_profit_margin": "YES_COST_PLUS_REASONABLE_MARGIN",
		},
		"point_in_time_facts": {
			"has_customer_acceptance_clause": "NO",
			"acceptance_criteria_objectively_verifiable_by_entity": "NOT_APPLICABLE",
			"is_bill_and_hold_arrangement": false,
			"bill_and_hold_substantive_reason_customer_requested": false,
			"bill_and_hold_product_separately_identified": false,
			"bill_and_hold_ready_for_physical_transfer": false,
			"bill_and_hold_entity_cannot_use_or_redirect_product": false,
			"legal_title_transferred": true,
			"physical_possession_transferred": true,
			"significant_risks_and_rewards_transferred": true,
		},
	}

	# COST_ONLY deterministically fails 25-27(c) -> POINT_IN_TIME_25_30 + trap
	cost_only := object.union(base_ot, {
		"over_time_facts": object.union(base_ot.over_time_facts, {
			"payment_margin_facts": {
				"termination_payout_formula": "COST_ONLY",
				"contractual_markup_pct": 0.0,
				"estimated_contract_margin_pct": 0.25,
			},
		}),
	})
	res_co := step5_recognition.item_results["CUSTOM-1"] with input as {"facts": {"promised_items": [cost_only]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy
	res_co.raw_status == "POINT_IN_TIME_25_30"
	"COST_ONLY_NO_REASONABLE_MARGIN_25_29" in res_co.traps_detected

	# COST_PLUS_MARKUP with 12% >= 5% -> OVER_TIME_25_27C
	markup_ok := object.union(base_ot, {
		"over_time_facts": object.union(base_ot.over_time_facts, {
			"payment_margin_facts": {
				"termination_payout_formula": "COST_PLUS_MARKUP",
				"contractual_markup_pct": 0.12,
				"estimated_contract_margin_pct": null,
			},
		}),
	})
	step5_recognition.item_results["CUSTOM-1"].raw_status == "OVER_TIME_25_27C" with input as {"facts": {"promised_items": [markup_ok]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# Low margin (2% < 5%) -> STEP5_RIGHT_TO_PAYMENT_MARGIN_JUDGMENT
	low_margin := object.union(base_ot, {
		"over_time_facts": object.union(base_ot.over_time_facts, {
			"payment_margin_facts": {
				"termination_payout_formula": "COST_PLUS_MARKUP",
				"contractual_markup_pct": 0.02,
				"estimated_contract_margin_pct": 0.02,
			},
		}),
	})
	res_lm := step5_recognition.item_results["CUSTOM-1"] with input as {"facts": {"promised_items": [low_margin]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy
	res_lm.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in res_lm.ambiguity_reasons
	h.code == "STEP5_RIGHT_TO_PAYMENT_MARGIN_JUDGMENT"
}

test_wave2_collectibility_credit_and_pa_inventory_pricing if {
	base_step1 := {
		"facts": {
			"contract_terms": {
				"enforceability": {
					"approval_form": "EXECUTED_WRITTEN_CONTRACT",
					"parties_committed_to_perform": true,
					"legal_enforceability_disputed": false,
					"customary_business_practice_history": false,
				},
				"identifiable_rights_to_goods_or_services": "YES",
				"identifiable_payment_terms": "YES",
				"commercial_substance_expected_cash_flow_change": "CLEAR_ECONOMIC_CHANGE",
				"collectibility": {
					"customer_credit_tier": "MIXED_OR_UNVERIFIED",
					"upfront_deposit_or_collateral_covers_exposure": false,
					"prior_writeoffs_or_bankruptcy_indicator": false,
					"explicit_or_implicit_price_concession_history": false,
				},
				"collectibility_credit_facts": {
					"external_credit_grade": "INVESTMENT_GRADE",
					"erp_customer_ar_past_due_90d_usd": 0.0,
					"upfront_cash_or_lc_coverage_pct": 0.0,
					"active_bankruptcy_or_insolvency_flag": "NO",
				},
				"termination_rights": {
					"stated_duration_months": 12,
					"either_party_can_terminate_without_compensation": false,
					"customer_can_terminate_for_convenience": false,
					"termination_penalty_type": "NONE",
					"enforceable_notice_period_months": 1,
				},
				"cash_before_contract": {
					"nonrefundable_cash_received": false,
					"entity_has_remaining_obligation_to_transfer": true,
					"contract_terminated_and_nonrefundable": false,
					"consideration_received_substantially_all_and_nonrefundable": false,
				},
				"related_contracts": {
					"entered_at_or_near_same_time_with_same_customer": false,
					"negotiated_as_package_single_commercial_objective": false,
					"consideration_interdependent_across_contracts": false,
					"goods_or_services_form_single_po_across_contracts": false,
				},
			},
		},
		"computed": {"total_contract_price_usd": 100000, "nonrefundable_cash_received_usd": 0, "termination_penalty_usd": 0, "termination_penalty_pct_of_remaining": 0},
		"resolved_judgments": {},
	}
	step1_contract.effective_status == "CONTRACT_EXISTS" with input as base_step1 with data.company_policy as _policy

	# Active bankruptcy without full collateral -> CONTRACT_NOT_EXIST
	bankrupt := object.union(base_step1, {
		"facts": {
			"contract_terms": object.union(base_step1.facts.contract_terms, {
				"collectibility_credit_facts": {
					"external_credit_grade": "SUB_INVESTMENT",
					"erp_customer_ar_past_due_90d_usd": 50000.0,
					"upfront_cash_or_lc_coverage_pct": 0.20,
					"active_bankruptcy_or_insolvency_flag": "YES",
				},
			}),
		},
	})
	step1_contract.effective_status == "CONTRACT_NOT_EXIST" with input as bankrupt with data.company_policy as _policy

	# Unrated without full coverage -> AMBIGUOUS_NEEDS_JUDGMENT (step1_collectibility)
	unrated := object.union(base_step1, {
		"facts": {
			"contract_terms": object.union(base_step1.facts.contract_terms, {
				"collectibility_credit_facts": {
					"external_credit_grade": "UNRATED",
					"erp_customer_ar_past_due_90d_usd": 0.0,
					"upfront_cash_or_lc_coverage_pct": 0.25,
					"active_bankruptcy_or_insolvency_flag": "NO",
				},
			}),
		},
	})
	step1_contract.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as unrated with data.company_policy as _policy

	# P/A inventory_and_pricing_facts derives Principal cleanly even if legacy booleans were false
	pa_in := {
		"facts": {"promised_items": [{
			"item_id": "RESELL-1",
			"involves_third_party_supplier": true,
			"principal_agent": {
				"entity_is_sole_contracting_party": true,
				"third_party_hosts_and_operates_infrastructure": "NO",
				"entity_can_direct_third_party_without_customer_consent": "YES",
				"entity_owns_tier1_sla_remediation": "YES",
				"entity_holds_pre_sale_inventory_risk": false,
				"entity_has_pricing_discretion": false,
				"pass_through_refund_on_cancellation": false,
				"entity_bears_customer_credit_risk": false,
				"entity_can_unilaterally_substitute_supplier": true,
				"proposed_role": null,
				"proposed_relies_on_credit_risk": false,
				"proposed_uses_indicator_counting_only": false,
				"inventory_and_pricing_facts": {
					"entity_commits_nonrefundable_min_to_supplier": "YES",
					"entity_takes_title_before_customer_order": "YES",
					"entity_has_unconditional_return_right_to_supplier": "NO",
					"supplier_sets_fixed_or_capped_resale_price": "NO",
					"entity_retains_100pct_price_variance": "YES",
					"entity_paid_fixed_commission_pct": "NO",
				},
			},
		}]},
		"resolved_judgments": {},
	}
	pa.item_results["RESELL-1"].raw_status == "PRINCIPAL_GROSS" with input as pa_in
}
