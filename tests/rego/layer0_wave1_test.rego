package usgaap.asc606.layer0_wave1_test

import rego.v1

import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.predicates.pricing
import data.usgaap.asc606.step3_price
import data.usgaap.asc606.step5_recognition

_policy := {
	"asc606": {
		"step3_price": {
			"elect_1yr_financing_expedient": true,
			"elect_sales_tax_exclusion": true,
			"vc_estimation_method_defaults": {
				"BINARY_TWO_OUTCOMES": "MOST_LIKELY_AMOUNT",
				"CONTINUOUS_OR_MANY_OUTCOMES": "EXPECTED_VALUE",
			},
		},
		"contract_modifications": {
			"ssp_tolerance_band_pct": 5.0,
			"selling_cost_adjustment_max_pct": 10.0,
		},
		"alternative_use": {
			"rework_trivial_max_pct": 0.05,
			"rework_prohibitive_min_pct": 0.25,
			"custom_bom_prohibitive_min_pct": 0.80,
		},
		"concession_history": {
			"min_sample_invoices_24m": 10,
			"clear_no_history_max_freq_pct": 0.02,
			"alert_freq_min_pct": 0.05,
			"alert_avg_dollar_pct": 0.05,
		},
	},
}

_base_ip_item := {
	"item_id": "LIC-1",
	"item_category": "IP_LICENSE",
	"ip_license_terms": {
		"has_significant_standalone_functionality": false,
		"functionality_derived_from_ongoing_entity_activities": true,
		"entity_expected_to_undertake_activities_changing_ip_form_or_functionality": true,
		"customer_ability_to_benefit_depends_on_ongoing_activities": true,
		"license_term_type": "TIME_LIMITED",
		"consideration_includes_sales_or_usage_based_royalty": false,
		"ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
	},
	"over_time_facts": {
		"customer_simultaneously_receives_and_consumes_benefits": "NO",
		"another_entity_would_not_need_to_reperform_work": "NO",
		"entity_creates_or_enhances_asset_customer_controls": "NO",
		"asset_has_alternative_use_to_entity": "YES",
		"enforceable_right_to_payment_for_performance_completed": false,
		"termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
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

test_wave1_ip_functionality_operational_facts_and_non_fallback if {
	# Functional IP derived from operational facts even when legacy booleans say symbolic
	func_item := object.union(_base_ip_item, {
		"ip_license_terms": object.union(_base_ip_item.ip_license_terms, {
			"operational_facts": {
				"asset_capability": "EXECUTES_CODE",
				"operates_if_vendor_ceases_activity": "YES_FULL_UTILITY",
				"requires_continuous_vendor_data_or_content_feed": "NO",
				"erp_sold_without_pcs_or_updates": "YES",
			},
		}),
	})
	step5_recognition.item_results["LIC-1"].raw_status == "POINT_IN_TIME_FUNCTIONAL_IP" with input as {"facts": {"promised_items": [func_item]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# Symbolic IP derived from brand-only operational facts
	sym_item := object.union(_base_ip_item, {
		"ip_license_terms": object.union(_base_ip_item.ip_license_terms, {
			"has_significant_standalone_functionality": true,
			"functionality_derived_from_ongoing_entity_activities": false,
			"entity_expected_to_undertake_activities_changing_ip_form_or_functionality": false,
			"operational_facts": {
				"asset_capability": "BRAND_OR_TRADEMARK_ONLY",
				"operates_if_vendor_ceases_activity": "DEGRADES_RAPIDLY",
				"requires_continuous_vendor_data_or_content_feed": "NO",
				"erp_sold_without_pcs_or_updates": "NO_HISTORY",
			},
		}),
	})
	step5_recognition.item_results["LIC-1"].raw_status == "OVER_TIME_SYMBOLIC_IP" with input as {"facts": {"promised_items": [sym_item]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# Non-fallback rule: UNCLEAR operational_facts routes to AMBIGUOUS_NEEDS_JUDGMENT (never legacy fallback)
	unclear_item := object.union(_base_ip_item, {
		"ip_license_terms": object.union(_base_ip_item.ip_license_terms, {
			"has_significant_standalone_functionality": true,
			"functionality_derived_from_ongoing_entity_activities": false,
			"entity_expected_to_undertake_activities_changing_ip_form_or_functionality": false,
			"operational_facts": {
				"asset_capability": "HYBRID",
				"operates_if_vendor_ceases_activity": "UNCLEAR",
				"requires_continuous_vendor_data_or_content_feed": "NO",
				"erp_sold_without_pcs_or_updates": "NO_HISTORY",
			},
		}),
	})
	step5_recognition.item_results["LIC-1"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as {"facts": {"promised_items": [unclear_item]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy
}

test_wave1_alternative_use_contractual_short_circuit_and_gray_band if {
	base_build := {
		"item_id": "BUILD-1",
		"item_category": "GOOD",
		"over_time_facts": {
			"customer_simultaneously_receives_and_consumes_benefits": "NO",
			"another_entity_would_not_need_to_reperform_work": "NO",
			"entity_creates_or_enhances_asset_customer_controls": "NO",
			"asset_has_alternative_use_to_entity": "YES",
			"enforceable_right_to_payment_for_performance_completed": true,
			"termination_payment_includes_reasonable_profit_margin": "YES_COST_PLUS_REASONABLE_MARGIN",
		},
		"point_in_time_facts": _base_ip_item.point_in_time_facts,
	}

	# 1. Contractual prohibition short-circuits ahead of null rework/BOM -> OVER_TIME_25_27C
	contract_bar := object.union(base_build, {
		"over_time_facts": object.union(base_build.over_time_facts, {
			"alternative_use_facts": {
				"contract_prohibits_redirection": "YES",
				"erp_custom_bom_cost_pct": null,
				"estimated_rework_cost_usd": null,
				"contract_price_usd": null,
			},
		}),
	})
	step5_recognition.item_results["BUILD-1"].raw_status == "OVER_TIME_25_27C" with input as {"facts": {"promised_items": [contract_bar]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 2. High rework ratio (0.30 >= 0.25) -> NO_ALTERNATIVE_USE -> OVER_TIME_25_27C
	high_rework := object.union(base_build, {
		"over_time_facts": object.union(base_build.over_time_facts, {
			"alternative_use_facts": {
				"contract_prohibits_redirection": "NO",
				"erp_custom_bom_cost_pct": 0.40,
				"estimated_rework_cost_usd": 30000,
				"contract_price_usd": 100000,
			},
		}),
	})
	step5_recognition.item_results["BUILD-1"].raw_status == "OVER_TIME_25_27C" with input as {"facts": {"promised_items": [high_rework]}, "computed": {"alternative_use_rework_ratios": {"BUILD-1": 0.30}}, "resolved_judgments": {}} with data.company_policy as _policy

	# 3. Trivial rework (0.02 <= 0.05) + low custom BOM (0.10 < 0.80) -> HAS_ALTERNATIVE_USE -> POINT_IN_TIME_25_30
	trivial_rework := object.union(base_build, {
		"over_time_facts": object.union(base_build.over_time_facts, {
			"alternative_use_facts": {
				"contract_prohibits_redirection": "NO",
				"erp_custom_bom_cost_pct": 0.10,
				"estimated_rework_cost_usd": 2000,
				"contract_price_usd": 100000,
			},
		}),
	})
	step5_recognition.item_results["BUILD-1"].raw_status == "POINT_IN_TIME_25_30" with input as {"facts": {"promised_items": [trivial_rework]}, "computed": {"alternative_use_rework_ratios": {"BUILD-1": 0.02}}, "resolved_judgments": {}} with data.company_policy as _policy

	# 4. Gray band rework (0.15 between 0.05 and 0.25) -> ALTERNATIVE_USE_ECONOMIC_LOSS_TEST citing 55-8 & 55-9
	gray_rework := object.union(base_build, {
		"over_time_facts": object.union(base_build.over_time_facts, {
			"alternative_use_facts": {
				"contract_prohibits_redirection": "NO",
				"erp_custom_bom_cost_pct": 0.40,
				"estimated_rework_cost_usd": 15000,
				"contract_price_usd": 100000,
			},
		}),
	})
	gray_res := step5_recognition.item_results["BUILD-1"] with input as {"facts": {"promised_items": [gray_rework]}, "computed": {"alternative_use_rework_ratios": {"BUILD-1": 0.15}}, "resolved_judgments": {}} with data.company_policy as _policy
	gray_res.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in gray_res.ambiguity_reasons
	h.code == "ALTERNATIVE_USE_ECONOMIC_LOSS_TEST"
	"ASC 606-10-55-8" in h.pointers
	"ASC 606-10-55-9" in h.pointers
}

test_wave1_concession_history_step3_and_mod_pricing if {
	# Clean low-frequency history (1/100 = 1% <= 2%, avg 1% < 5%) -> NO_IMPLIED_CONCESSION
	clean_step3 := {
		"facts": {
			"pricing_terms": {
				"payment_currency": "USD",
				"has_variable_consideration": false,
				"has_significant_financing_terms": false,
				"consideration_payable_to_customer": false,
				"concession_history_facts": {
					"erp_segment_invoice_count_24m": 100,
					"erp_segment_credit_memo_count_24m": 1,
					"avg_concession_pct_of_invoice": 0.01,
					"credit_memos_stem_solely_from_quality_defects": "NO",
				},
			},
		},
		"computed": {"concession_frequency_pct": 0.01},
		"resolved_judgments": {},
	}
	step3_price.concession_history_raw_status == "NO_IMPLIED_CONCESSION" with input as clean_step3 with data.company_policy as _policy
	step3_price.effective_status == "TRANSACTION_PRICE_DETERMINED" with input as clean_step3 with data.company_policy as _policy

	# Elevated frequency (8/100 = 8% >= 5%) -> IMPLIED_CONCESSION_HISTORY_EVALUATION handoff + Pass-2 lock
	alert_step3 := object.union(clean_step3, {
		"facts": {
			"pricing_terms": object.union(clean_step3.facts.pricing_terms, {
				"concession_history_facts": {
					"erp_segment_invoice_count_24m": 100,
					"erp_segment_credit_memo_count_24m": 8,
					"avg_concession_pct_of_invoice": 0.07,
					"credit_memos_stem_solely_from_quality_defects": "NO",
				},
			}),
		},
		"computed": {"concession_frequency_pct": 0.08},
	})
	step3_price.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as alert_step3 with data.company_policy as _policy
	handoffs := step3_price.active_judgment_handoffs with input as alert_step3 with data.company_policy as _policy
	some h in handoffs
	h.gate == "step3_concession_history"
	h.code == "IMPLIED_CONCESSION_HISTORY_EVALUATION"
	"ASC 606-10-32-6" in h.pointers
	"ASC 606-10-32-7" in h.pointers

	# Verified Pass-2 resolves cleanly
	resolved_step3 := object.union(alert_step3, {
		"resolved_judgments": {
			"step3_concession_history": {"verdict": "NO_IMPLIED_CONCESSION", "verified_gates_passed": true},
		},
	})
	step3_price.effective_status == "TRANSACTION_PRICE_DETERMINED" with input as resolved_step3 with data.company_policy as _policy

	# Modification pricing predicate blocks REFLECTS_SSP when concession history alerts
	mod_pricing_alert := {
		"facts": {
			"enforceability": {"price_determination_status": "FIXED_IN_AMENDMENT"},
			"pricing": {
				"mechanism": "OBSERVABLE_CATALOG_SSP",
				"discount_rationale": "NONE",
				"price_change_is_zero": false,
				"concession_history_facts": {
					"erp_segment_invoice_count_24m": 50,
					"erp_segment_credit_memo_count_24m": 6,
					"avg_concession_pct_of_invoice": 0.08,
					"credit_memos_stem_solely_from_quality_defects": "NO",
				},
			},
		},
		"computed": {
			"incremental_price_usd": 50000,
			"ssp_variance_pct": 1.0,
			"concession_frequency_pct": 0.12,
		},
		"resolved_judgments": {},
	}
	pricing.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as mod_pricing_alert with data.company_policy as _policy
}

test_wave1_readily_available_facts_multi_item_and_non_fallback if {
	base_item := {
		"item_id": "MOD-1",
		"sold_standalone_in_catalog": true,
		"customer_can_benefit_with_readily_available_resources": "NO",
		"requires_significant_integration_service": "NO",
		"significantly_modifies_or_customizes_existing_items": "NO",
		"highly_interdependent_or_interrelated": "NO",
		"part_of_single_series_under_25_14b": "NO",
	}

	# Standalone ERP invoices > 0 -> YES -> DISTINCT (overrides legacy NO)
	erp_sold := object.union(base_item, {
		"readily_available_facts": {
			"erp_standalone_sku_invoices_24m": 24,
			"uses_open_standard_interfaces": "NO",
			"certified_third_party_integrators_exist": "NO",
			"requires_proprietary_vendor_only_component": "NO",
		},
	})
	distinctness.classify_item(erp_sold) == "DISTINCT"

	# Open interface + 3rd party integrators + non-proprietary -> YES -> DISTINCT
	open_std := object.union(base_item, {
		"readily_available_facts": {
			"erp_standalone_sku_invoices_24m": 0,
			"uses_open_standard_interfaces": "YES",
			"certified_third_party_integrators_exist": "YES",
			"requires_proprietary_vendor_only_component": "NO",
		},
	})
	distinctness.classify_item(open_std) == "DISTINCT"

	# 0 ERP sales + proprietary vendor-only + no integrators -> NO -> NON_DISTINCT
	proprietary := object.union(base_item, {
		"customer_can_benefit_with_readily_available_resources": "YES",
		"readily_available_facts": {
			"erp_standalone_sku_invoices_24m": 0,
			"uses_open_standard_interfaces": "NO",
			"certified_third_party_integrators_exist": "NO",
			"requires_proprietary_vendor_only_component": "YES",
		},
	})
	distinctness.classify_item(proprietary) == "NON_DISTINCT"

	# Non-fallback rule: null/UNCLEAR readily_available_facts -> AMBIGUOUS (never legacy YES)
	unclear_ra := object.union(base_item, {
		"customer_can_benefit_with_readily_available_resources": "YES",
		"readily_available_facts": {
			"erp_standalone_sku_invoices_24m": null,
			"uses_open_standard_interfaces": "UNCLEAR",
			"certified_third_party_integrators_exist": "UNCLEAR",
			"requires_proprietary_vendor_only_component": "UNCLEAR",
		},
	})
	distinctness.classify_item(unclear_ra) == "AMBIGUOUS"
}
