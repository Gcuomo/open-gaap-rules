package usgaap.asc606.layer0_wave3_test

import rego.v1

import data.usgaap.asc606.overlays.warranties_and_rights as wr
import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.predicates.existing_formula
import data.usgaap.asc606.step2_obligations
import data.usgaap.asc606.step5_recognition

_policy := {
	"asc606": {
		"warranty": {"standard_duration_max_multiplier": 1.5},
		"acceptance": {
			"min_historical_pass_rate_pct": 0.95,
			"min_historical_sample_count": 10,
		},
	},
}

_base_pit_item := {
	"item_id": "EQUIP-1",
	"item_category": "GOOD",
	"over_time_facts": {
		"customer_simultaneously_receives_and_consumes_benefits": "NO",
		"another_entity_would_not_need_to_reperform_work": "NO",
		"entity_creates_or_enhances_asset_customer_controls": "NO",
		"asset_has_alternative_use_to_entity": "YES",
		"enforceable_right_to_payment_for_performance_completed": false,
		"termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
	},
	"point_in_time_facts": {
		"has_customer_acceptance_clause": "YES",
		"acceptance_criteria_objectively_verifiable_by_entity": "NO_SUBJECTIVE_CUSTOMER_SATISFACTION",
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

test_wave3_warranty_nature_law_multiplier_service_and_unclear if {
	# 1. Includes non-defect services -> SERVICE_WARRANTY_DISTINCT_PO
	svc_war := {
		"facts": {"promised_items": [{
			"item_id": "WAR-1",
			"item_category": "WARRANTY",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": "NO",
				"grants_future_discount_option": false,
				"option_discount_is_incremental_to_similar_customers": null,
				"warranty_facts": {
					"warranty_required_by_law": "NO",
					"warranty_months": 12,
					"standard_peer_warranty_months": 12,
					"includes_non_defect_services": "YES",
				},
			},
		}]},
		"resolved_judgments": {},
	}
	wr.item_results["WAR-1"].raw_status == "SERVICE_WARRANTY_DISTINCT_PO" with input as svc_war with data.company_policy as _policy

	# 2. Required by law + no non-defect services -> ASSURANCE_WARRANTY_ASC460
	law_war := object.union(svc_war, {
		"facts": {"promised_items": [{
			"item_id": "WAR-1",
			"item_category": "WARRANTY",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": "YES",
				"grants_future_discount_option": false,
				"option_discount_is_incremental_to_similar_customers": null,
				"warranty_facts": {
					"warranty_required_by_law": "YES",
					"warranty_months": 24,
					"standard_peer_warranty_months": 12,
					"includes_non_defect_services": "NO",
				},
			},
		}]},
	})
	wr.item_results["WAR-1"].raw_status == "ASSURANCE_WARRANTY_ASC460" with input as law_war with data.company_policy as _policy

	# 3. Duration exceeds 1.5x peer multiplier (36m > 12m * 1.5) -> AMBIGUOUS_NEEDS_JUDGMENT
	long_war := object.union(svc_war, {
		"facts": {"promised_items": [{
			"item_id": "WAR-1",
			"item_category": "WARRANTY",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": "NO",
				"grants_future_discount_option": false,
				"option_discount_is_incremental_to_similar_customers": null,
				"warranty_facts": {
					"warranty_required_by_law": "NO",
					"warranty_months": 36,
					"standard_peer_warranty_months": 12,
					"includes_non_defect_services": "NO",
				},
			},
		}]},
	})
	wr.item_results["WAR-1"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as long_war with data.company_policy as _policy
}

test_wave3_customer_acceptance_formality_deferral_and_gray_zone if {
	# 1. Objective specs + pre-shipment verification + 98% pass rate (n=25) -> POINT_IN_TIME_25_30
	formality := object.union(_base_pit_item, {
		"point_in_time_facts": object.union(_base_pit_item.point_in_time_facts, {
			"acceptance_facts": {
				"acceptance_uses_objective_specs_only": "YES",
				"vendor_can_verify_specs_pre_shipment": "YES",
				"erp_historical_acceptance_pass_rate_24m": 0.98,
				"erp_acceptance_sample_count_24m": 25,
				"is_trial_or_evaluation_period": "NO",
			},
		}),
	})
	step5_recognition.item_results["EQUIP-1"].raw_status == "POINT_IN_TIME_25_30" with input as {"facts": {"promised_items": [formality]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 2. Trial period -> DEFER_PENDING_CUSTOMER_ACCEPTANCE
	trial := object.union(_base_pit_item, {
		"point_in_time_facts": object.union(_base_pit_item.point_in_time_facts, {
			"acceptance_facts": {
				"acceptance_uses_objective_specs_only": "YES",
				"vendor_can_verify_specs_pre_shipment": "YES",
				"erp_historical_acceptance_pass_rate_24m": 0.99,
				"erp_acceptance_sample_count_24m": 50,
				"is_trial_or_evaluation_period": "YES",
			},
		}),
	})
	step5_recognition.item_results["EQUIP-1"].raw_status == "DEFER_PENDING_CUSTOMER_ACCEPTANCE" with input as {"facts": {"promised_items": [trial]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 3. Low sample count (n=4 < 10) -> AMBIGUOUS_NEEDS_JUDGMENT with CUSTOMER_ACCEPTANCE_UNCLEAR
	thin_acc := object.union(_base_pit_item, {
		"point_in_time_facts": object.union(_base_pit_item.point_in_time_facts, {
			"acceptance_facts": {
				"acceptance_uses_objective_specs_only": "YES",
				"vendor_can_verify_specs_pre_shipment": "YES",
				"erp_historical_acceptance_pass_rate_24m": 0.98,
				"erp_acceptance_sample_count_24m": 4,
				"is_trial_or_evaluation_period": "NO",
			},
		}),
	})
	res_thin := step5_recognition.item_results["EQUIP-1"] with input as {"facts": {"promised_items": [thin_acc]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy
	res_thin.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in res_thin.ambiguity_reasons
	h.code == "CUSTOMER_ACCEPTANCE_UNCLEAR"
	"ASC 606-10-55-83" in h.pointers
}

test_wave3_series_and_context_distinctness_rollups if {
	base_item := {
		"item_id": "SVC-1",
		"item_category": "SERVICE",
		"sold_standalone_in_catalog": true,
		"customer_can_benefit_with_readily_available_resources": "YES",
		"requires_significant_integration_service": "YES",
		"significantly_modifies_or_customizes_existing_items": "YES",
		"highly_interdependent_or_interrelated": "YES",
		"part_of_single_series_under_25_14b": "NO",
	}

	# Continuous stand-ready + config-only separate implementation -> DISTINCT_PO with orthogonal series flag
	series_sep := object.union(base_item, {
		"series_facts": {
			"delivery_cadence": "CONTINUOUS_STAND_READY",
			"underlying_service_varies_by_period": "NO",
			"progress_measure_identical_all_periods": "YES",
		},
		"context_integration_facts": {
			"modifies_core_source_code_vs_config_only": "CONFIG_ONLY",
			"third_party_partners_routinely_implement": "YES",
			"customer_can_go_live_independently": "YES",
			"single_combined_acceptance_milestone": "NO",
		},
	})
	step2_obligations.item_results["SVC-1"].raw_status == "DISTINCT_PO" with input as {"facts": {"promised_items": [series_sep]}, "resolved_judgments": {}} with data.company_policy as _policy
	step2_obligations.item_results["SVC-1"].is_series_25_14b == true with input as {"facts": {"promised_items": [series_sep]}, "resolved_judgments": {}} with data.company_policy as _policy
	"SVC-1" in step2_obligations.series_po_ids with input as {"facts": {"promised_items": [series_sep]}, "resolved_judgments": {}} with data.company_policy as _policy

	# Core source rewrite + cannot go live independently -> BUNDLED_NON_DISTINCT
	integrated := object.union(base_item, {
		"series_facts": {
			"delivery_cadence": "MILESTONE_DELIVERABLES",
			"underlying_service_varies_by_period": "YES",
			"progress_measure_identical_all_periods": "NO",
		},
		"context_integration_facts": {
			"modifies_core_source_code_vs_config_only": "CORE_SOURCE_REWRITE",
			"third_party_partners_routinely_implement": "NO",
			"customer_can_go_live_independently": "NO",
			"single_combined_acceptance_milestone": "YES",
		},
	})
	distinctness.classify_item(integrated) == "NON_DISTINCT"

	# Stepped phases or minor extensions -> AMBIGUOUS (non-fallback)
	gray_ctx := object.union(base_item, {
		"requires_significant_integration_service": "NO",
		"significantly_modifies_or_customizes_existing_items": "NO",
		"highly_interdependent_or_interrelated": "NO",
		"series_facts": {
			"delivery_cadence": "MILESTONE_DELIVERABLES",
			"underlying_service_varies_by_period": "NO",
			"progress_measure_identical_all_periods": "NO",
		},
		"context_integration_facts": {
			"modifies_core_source_code_vs_config_only": "MINOR_EXTENSIONS",
			"third_party_partners_routinely_implement": "YES",
			"customer_can_go_live_independently": "UNCLEAR",
			"single_combined_acceptance_milestone": "NO",
		},
	})
	distinctness.classify_item(gray_ctx) == "AMBIGUOUS"
}

test_wave3_over_time_ab_and_existing_formula_terms if {
	# 1. replacement_vendor_would_reperform == NO -> OVER_TIME_25_27A
	ot_a := object.union(_base_pit_item, {
		"point_in_time_facts": object.union(_base_pit_item.point_in_time_facts, {"has_customer_acceptance_clause": "NO"}),
		"over_time_facts": object.union(_base_pit_item.over_time_facts, {
			"over_time_ab_facts": {
				"replacement_vendor_would_reperform_prior_work": "NO",
				"work_performed_on_customer_premises_or_tenant": "NO",
				"customer_holds_legal_title_to_wip": "NO",
			},
		}),
	})
	step5_recognition.item_results["EQUIP-1"].raw_status == "OVER_TIME_25_27A" with input as {"facts": {"promised_items": [ot_a]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 2. customer_holds_legal_title_to_wip == YES -> OVER_TIME_25_27B
	ot_b := object.union(ot_a, {
		"over_time_facts": object.union(ot_a.over_time_facts, {
			"over_time_ab_facts": {
				"replacement_vendor_would_reperform_prior_work": "YES",
				"work_performed_on_customer_premises_or_tenant": "YES",
				"customer_holds_legal_title_to_wip": "YES",
			},
		}),
	})
	step5_recognition.item_results["EQUIP-1"].raw_status == "OVER_TIME_25_27B" with input as {"facts": {"promised_items": [ot_b]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 3. On customer premises without WIP legal title -> AMBIGUOUS_NEEDS_JUDGMENT (25-27(b))
	ot_b_gray := object.union(ot_a, {
		"over_time_facts": object.union(ot_a.over_time_facts, {
			"over_time_ab_facts": {
				"replacement_vendor_would_reperform_prior_work": "YES",
				"work_performed_on_customer_premises_or_tenant": "YES",
				"customer_holds_legal_title_to_wip": "NO",
			},
		}),
	})
	step5_recognition.item_results["EQUIP-1"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as {"facts": {"promised_items": [ot_b_gray]}, "computed": {}, "resolved_judgments": {}} with data.company_policy as _policy

	# 4. Existing formula facts: matching rate card & volume & no new SKU -> EXISTING_CONTRACT_OPERATION
	ef_clean := {
		"facts": {
			"existing_formula": {
				"triggered_by_existing_contract_clause": true,
				"pricing_formula_specified_in_original_contract": true,
				"exercise_adds_uncontemplated_scope_or_terms": "YES",
				"clause_type": "PREDEFINED_VOLUME_TIER",
				"requires_mutual_renegotiation": false,
			},
			"existing_formula_facts": {
				"new_unit_price_matches_original_rate_card_or_index": "YES",
				"new_volume_within_original_min_max_tiers": "YES",
				"adds_new_sku_not_in_original_contract": "NO",
			},
		},
		"resolved_judgments": {},
	}
	existing_formula.raw_status == "EXISTING_CONTRACT_OPERATION" with input as ef_clean

	# Adds new SKU -> CONTRACT_MODIFICATION
	ef_mod := object.union(ef_clean, {
		"facts": object.union(ef_clean.facts, {
			"existing_formula_facts": {
				"new_unit_price_matches_original_rate_card_or_index": "YES",
				"new_volume_within_original_min_max_tiers": "YES",
				"adds_new_sku_not_in_original_contract": "YES",
			},
		}),
	})
	existing_formula.raw_status == "CONTRACT_MODIFICATION" with input as ef_mod

	# UNCLEAR existing_formula_facts -> AMBIGUOUS_NEEDS_JUDGMENT (non-fallback)
	ef_unclear := object.union(ef_clean, {
		"facts": object.union(ef_clean.facts, {
			"existing_formula": object.union(ef_clean.facts.existing_formula, {"exercise_adds_uncontemplated_scope_or_terms": "NO"}),
			"existing_formula_facts": {
				"new_unit_price_matches_original_rate_card_or_index": "UNCLEAR",
				"new_volume_within_original_min_max_tiers": "YES",
				"adds_new_sku_not_in_original_contract": "NO",
			},
		}),
	})
	existing_formula.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as ef_unclear
}
