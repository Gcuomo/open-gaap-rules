package usgaap.asc606.step3_step4_test

import rego.v1

import data.usgaap.asc606.step3_price as s3
import data.usgaap.asc606.step4_allocation as s4

_base_policy := {
	"policy_id": "POL-REV-606-001",
	"policy_version": "1.2.0",
	"ip_provenance": "ORIGINAL_CPA_AUTHORED",
	"asc606": {
		"step1_contract": {
			"substantive_termination_penalty_min_pct": 15.0,
		},
		"step3_price": {
			"elect_1yr_financing_expedient": true,
			"elect_sales_tax_exclusion": true,
			"vc_estimation_method_defaults": {
				"BINARY_TWO_OUTCOMES": "MOST_LIKELY_AMOUNT",
				"CONTINUOUS_OR_MANY_OUTCOMES": "EXPECTED_VALUE",
			},
		},
		"step4_allocation": {
			"ssp_corridor_pct": 15.0,
		},
	},
}

_policy_no_expedient := object.union(_base_policy, {"asc606": object.union(_base_policy.asc606, {"step3_price": object.union(_base_policy.asc606.step3_price, {"elect_1yr_financing_expedient": false})})})

_item(id) := {
	"item_id": id,
	"description": sprintf("Item %s", [id]),
	"item_category": "GOOD",
	"sold_standalone_in_catalog": true,
	"customer_can_benefit_with_readily_available_resources": true,
	"requires_significant_integration_service": false,
	"significantly_modifies_or_customizes_existing_items": false,
	"highly_interdependent_or_interrelated": false,
	"part_of_single_series_under_25_14b": false,
	"ip_license_terms": {
		"has_significant_standalone_functionality": false,
		"functionality_derived_from_ongoing_entity_activities": false,
		"entity_expected_to_undertake_activities_changing_ip_form_or_functionality": false,
		"customer_ability_to_benefit_depends_on_ongoing_activities": false,
		"license_term_type": "NOT_APPLICABLE",
		"consideration_includes_sales_or_usage_based_royalty": false,
		"ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
	},
	"over_time_facts": {
		"customer_simultaneously_receives_and_consumes_benefits": false,
		"another_entity_would_not_need_to_reperform_work": false,
		"entity_creates_or_enhances_asset_customer_controls": false,
		"asset_has_alternative_use_to_entity": "YES",
		"enforceable_right_to_payment_for_performance_completed": false,
		"termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
	},
	"point_in_time_facts": {
		"has_customer_acceptance_clause": false,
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

_base_input := {
	"case_id": "CASE-S34-001",
	"as_of_date": "2026-06-30",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"facts": {
		"promised_items": [_item("PO-A"), _item("PO-B"), _item("PO-C")],
		"pricing_terms": {
			"payment_currency": "USD",
			"has_variable_consideration": false,
			"has_significant_financing_terms": false,
			"consideration_payable_to_customer": false,
			"fixed_consideration_usd": 100000,
			"sales_taxes_collected_from_customer": true,
			"proposed_sales_tax_treatment": "EXCLUDE_FROM_TP",
			"proposed_financing_treatment": "NONE",
			"variable_consideration_items": [],
			"financing_component_terms": {
				"months_between_transfer_and_payment": 1,
				"payment_timing_reason": "STANDARD_COMMERCIAL_TERMS",
				"stated_interest_rate_differs_materially_from_market": false,
			},
			"noncash_consideration": {
				"has_noncash_consideration": false,
				"fair_value_reasonably_estimable": "NOT_APPLICABLE",
				"variability_due_to_form_only": false,
			},
			"consideration_payable_to_customer_terms": {
				"transfers_distinct_good_or_service_to_entity": "NOT_APPLICABLE",
				"fair_value_of_distinct_good_reasonably_estimable": "NOT_APPLICABLE",
				"payment_exceeds_fair_value": false,
			},
		},
		"allocation_terms": {
			"ssp_observations": [
				{
					"item_id": "PO-A",
					"has_observable_standalone_sales": true,
					"observable_ssp_usd": 50000,
					"standalone_price_variability": "NARROW_CORRIDOR",
					"proposed_estimation_method": "OBSERVABLE_SSP",
				},
				{
					"item_id": "PO-B",
					"has_observable_standalone_sales": true,
					"observable_ssp_usd": 40000,
					"standalone_price_variability": "NARROW_CORRIDOR",
					"proposed_estimation_method": "OBSERVABLE_SSP",
				},
				{
					"item_id": "PO-C",
					"has_observable_standalone_sales": true,
					"observable_ssp_usd": 30000,
					"standalone_price_variability": "NARROW_CORRIDOR",
					"proposed_estimation_method": "OBSERVABLE_SSP",
				},
			],
			"bundle_discount_terms": {
				"has_bundle_discount": true,
				"regularly_sells_each_distinct_item_standalone": true,
				"regularly_sells_subset_at_discount": false,
				"subset_item_ids": [],
				"discount_substantially_same_as_standalone_subset_discount": "NO",
			},
			"variable_allocation_terms": {
				"has_variable_consideration_to_allocate": false,
				"variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
				"target_item_ids": [],
				"allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
			},
		},
	},
	"computed": {
		"total_contract_price_usd": 100000,
		"nonrefundable_cash_received_usd": 0,
		"termination_penalty_usd": 0,
		"termination_penalty_pct_of_remaining": 0,
	},
	"resolved_judgments": {},
}

# ---------------------------------------------------------------------------
# Step 3: Transaction Price Tests
# ---------------------------------------------------------------------------

test_step3_fixed_price_clean_deterministic if {
	s3.effective_status == "TRANSACTION_PRICE_DETERMINED" with input as _base_input with data.company_policy as _base_policy
	s3.sales_tax_treatment == "EXCLUDE_FROM_TRANSACTION_PRICE_32_2A" with input as _base_input with data.company_policy as _base_policy
	count(s3.active_judgment_handoffs) == 0 with input as _base_input with data.company_policy as _base_policy
	count(s3.policy_violations) == 0 with input as _base_input with data.company_policy as _base_policy
}

test_step3_1yr_financing_expedient_enabled_vs_disabled if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"has_significant_financing_terms": true,
		"financing_component_terms": {
			"months_between_transfer_and_payment": 10,
			"payment_timing_reason": "EXPLICIT_FINANCING_BENEFIT",
			"stated_interest_rate_differs_materially_from_market": true,
		},
	})})})
	# Expedient enabled -> deterministic no adjustment (0 handoffs)
	s3.financing_effective_status == "EXPEDIENT_1YR_NO_ADJUSTMENT" with input as inp with data.company_policy as _base_policy
	"ASC 606-10-32-18" in s3.cited_asc_pointers with input as inp with data.company_policy as _base_policy

	# Expedient disabled -> explicit financing benefit requires adjustment
	s3.financing_effective_status == "SIGNIFICANT_FINANCING_ADJUST" with input as inp with data.company_policy as _policy_no_expedient
	"ASC 606-10-32-15" in s3.cited_asc_pointers with input as inp with data.company_policy as _policy_no_expedient
}

test_step3_financing_32_17_retention_exemption_deterministic if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"has_significant_financing_terms": true,
		"financing_component_terms": {
			"months_between_transfer_and_payment": 24,
			"payment_timing_reason": "PERFORMANCE_PROTECTION_OR_RETENTION",
			"stated_interest_rate_differs_materially_from_market": false,
		},
	})})})
	s3.financing_effective_status == "NO_SIGNIFICANT_FINANCING_32_17" with input as inp with data.company_policy as _base_policy
	"ASC 606-10-32-17" in s3.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

test_step3_vc_constraint_handoff_and_pass2_lock if {
	vc_risky := {
		"vc_id": "VC-BONUS-1",
		"description": "Milestone delivery bonus",
		"vc_type": "PERFORMANCE_BONUS",
		"outcome_structure": "BINARY_TWO_OUTCOMES",
		"volatility_and_external_factors_high": true,
		"limited_predictive_experience": true,
		"broad_range_of_possible_amounts": false,
		"long_resolution_period": false,
		"constrained_amount_deterministically_zero": false,
	}
	inp_pass1 := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"has_variable_consideration": true,
		"variable_consideration_items": [vc_risky],
	})})})
	s3.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass1 with data.company_policy as _base_policy
	s3.vc_results["VC-BONUS-1"].recommended_estimation_method == "MOST_LIKELY_AMOUNT" with input as inp_pass1 with data.company_policy as _base_policy
	handoffs := s3.active_judgment_handoffs with input as inp_pass1 with data.company_policy as _base_policy
	some h in handoffs
	h.code == "VARIABLE_CONSIDERATION_CONSTRAINT"
	"ASC 606-10-32-11" in h.pointers
	"ASC 606-10-32-12" in h.pointers

	# Pass-2 verified override accepted
	inp_ok := object.union(inp_pass1, {"resolved_judgments": {"step3_vc_constraint": {"VC-BONUS-1": {
		"verdict": "CONSTRAIN_PARTIAL",
		"verified_gates_passed": true,
	}}}})
	s3.effective_status == "TRANSACTION_PRICE_DETERMINED" with input as inp_ok with data.company_policy as _base_policy
	s3.vc_results["VC-BONUS-1"].effective_status == "CONSTRAIN_PARTIAL" with input as inp_ok with data.company_policy as _base_policy

	# Pass-2 unverified override rejected
	inp_bad := object.union(inp_pass1, {"resolved_judgments": {"step3_vc_constraint": {"VC-BONUS-1": {
		"verdict": "INCLUDE_UNCONSTRAINED",
		"verified_gates_passed": false,
	}}}})
	s3.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad with data.company_policy as _base_policy
	violations := s3.policy_violations with input as inp_bad with data.company_policy as _base_policy
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.vc_id == "VC-BONUS-1"
}

test_step3_payable_to_customer_reduction_vs_distinct_purchase if {
	inp_red := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"consideration_payable_to_customer": true,
		"consideration_payable_to_customer_terms": {
			"transfers_distinct_good_or_service_to_entity": "NO",
			"fair_value_of_distinct_good_reasonably_estimable": "NOT_APPLICABLE",
			"payment_exceeds_fair_value": false,
		},
	})})})
	s3.payable_to_customer_effective_status == "REDUCTION_OF_TRANSACTION_PRICE" with input as inp_red with data.company_policy as _base_policy

	inp_sep := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"consideration_payable_to_customer": true,
		"consideration_payable_to_customer_terms": {
			"transfers_distinct_good_or_service_to_entity": "YES",
			"fair_value_of_distinct_good_reasonably_estimable": "YES",
			"payment_exceeds_fair_value": false,
		},
	})})})
	s3.payable_to_customer_effective_status == "SEPARATE_PURCHASE_AT_FV" with input as inp_sep with data.company_policy as _base_policy
}

test_step3_trap_t06_policy_election_deviations_32_18_and_32_2a if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing_terms": object.union(_base_input.facts.pricing_terms, {
		"has_significant_financing_terms": true,
		"sales_taxes_collected_from_customer": true,
		"proposed_sales_tax_treatment": "INCLUDE_GROSS_IN_TP",
		"proposed_financing_treatment": "ADJUST_FOR_FINANCING",
		"financing_component_terms": {
			"months_between_transfer_and_payment": 9,
			"payment_timing_reason": "EXPLICIT_FINANCING_BENEFIT",
			"stated_interest_rate_differs_materially_from_market": true,
		},
	})})})
	violations := s3.policy_violations with input as inp with data.company_policy as _base_policy
	some v1 in violations
	v1.code == "POLICY_ELECTION_DEVIATION_32_18"
	v1.trap_id == "T-06"
	some v2 in violations
	v2.code == "POLICY_ELECTION_DEVIATION_32_2A"
	v2.trap_id == "T-06"
}

# ---------------------------------------------------------------------------
# Step 4: SSP Allocation & Exceptions Tests
# ---------------------------------------------------------------------------

test_step4_single_po_short_circuit_suppresses_all_handoffs if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"promised_items": [_item("PO-ONLY")],
		"allocation_terms": {
			"ssp_observations": [{
				"item_id": "PO-ONLY",
				"has_observable_standalone_sales": false,
				"standalone_price_variability": "UNCERTAIN_NEVER_SOLD_STANDALONE",
				"proposed_estimation_method": "NONE",
			}],
			"bundle_discount_terms": {
				"has_bundle_discount": true,
				"regularly_sells_each_distinct_item_standalone": true,
				"regularly_sells_subset_at_discount": true,
				"subset_item_ids": ["PO-ONLY"],
				"discount_substantially_same_as_standalone_subset_discount": "UNCLEAR",
			},
			"variable_allocation_terms": {
				"has_variable_consideration_to_allocate": true,
				"variable_terms_relate_specifically_to_subset": "UNCLEAR",
				"target_item_ids": ["PO-ONLY"],
				"allocation_consistent_with_objective_32_28": "UNCLEAR",
			},
		},
	})})
	s4.effective_status == "SINGLE_PO_NO_ALLOCATION_NEEDED" with input as inp
	count(s4.active_judgment_handoffs) == 0 with input as inp
	s4.gate_trace.single_po_short_circuit == true with input as inp
}

test_step4_multi_po_all_observable_ssp_deterministic if {
	s4.effective_status == "ALLOCATION_METHOD_RESOLVED" with input as _base_input
	s4.discount_allocation_status == "ALLOCATE_DISCOUNT_PRO_RATA_32_36" with input as _base_input
	count(s4.active_judgment_handoffs) == 0 with input as _base_input
	count(s4.policy_violations) == 0 with input as _base_input
}

test_step4_prohibited_residual_approach_when_ssp_is_observable if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"allocation_terms": object.union(_base_input.facts.allocation_terms, {"ssp_observations": [
		{
			"item_id": "PO-A",
			"has_observable_standalone_sales": true,
			"observable_ssp_usd": 50000,
			"standalone_price_variability": "NARROW_CORRIDOR",
			"proposed_estimation_method": "RESIDUAL_APPROACH",
		},
		{
			"item_id": "PO-B",
			"has_observable_standalone_sales": true,
			"observable_ssp_usd": 40000,
			"standalone_price_variability": "NARROW_CORRIDOR",
			"proposed_estimation_method": "OBSERVABLE_SSP",
		},
	]})})})
	s4.ssp_item_results["PO-A"].residual_eligible_32_34c == false with input as inp
	violations := s4.policy_violations with input as inp
	some v in violations
	v.code == "PROHIBITED_RESIDUAL_APPROACH_32_34C"
	v.item_id == "PO-A"
}

test_step4_valid_residual_approach_32_34c_and_pass2_lock if {
	inp_pass1 := object.union(_base_input, {"facts": object.union(_base_input.facts, {"allocation_terms": object.union(_base_input.facts.allocation_terms, {"ssp_observations": [
		{
			"item_id": "PO-A",
			"has_observable_standalone_sales": true,
			"observable_ssp_usd": 50000,
			"standalone_price_variability": "NARROW_CORRIDOR",
			"proposed_estimation_method": "OBSERVABLE_SSP",
		},
		{
			"item_id": "PO-B",
			"has_observable_standalone_sales": true,
			"observable_ssp_usd": 40000,
			"standalone_price_variability": "NARROW_CORRIDOR",
			"proposed_estimation_method": "OBSERVABLE_SSP",
		},
		{
			"item_id": "PO-C",
			"has_observable_standalone_sales": false,
			"standalone_price_variability": "HIGHLY_VARIABLE_WIDE_RANGE",
			"proposed_estimation_method": "RESIDUAL_APPROACH",
		},
	]})})})
	s4.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass1
	s4.ssp_item_results["PO-C"].residual_eligible_32_34c == true with input as inp_pass1
	count(s4.policy_violations) == 0 with input as inp_pass1

	# Pass-2 verified override accepted
	inp_ok := object.union(inp_pass1, {"resolved_judgments": {"step4_ssp_estimation": {"PO-C": {
		"verdict": "RESIDUAL_APPROACH",
		"verified_gates_passed": true,
	}}}})
	s4.effective_status == "ALLOCATION_METHOD_RESOLVED" with input as inp_ok
	s4.ssp_item_results["PO-C"].effective_status == "RESIDUAL_APPROACH" with input as inp_ok
	"ASC 606-10-32-34(c)" in s4.cited_asc_pointers with input as inp_ok

	# Pass-2 unverified override rejected
	inp_bad := object.union(inp_pass1, {"resolved_judgments": {"step4_ssp_estimation": {"PO-C": {
		"verdict": "RESIDUAL_APPROACH",
		"verified_gates_passed": false,
	}}}})
	s4.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad
	violations := s4.policy_violations with input as inp_bad
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.item_id == "PO-C"
}

test_step4_discount_subset_exception_32_37_deterministic_and_ambiguous if {
	inp_det := object.union(_base_input, {"facts": object.union(_base_input.facts, {"allocation_terms": object.union(_base_input.facts.allocation_terms, {"bundle_discount_terms": {
		"has_bundle_discount": true,
		"regularly_sells_each_distinct_item_standalone": true,
		"regularly_sells_subset_at_discount": true,
		"subset_item_ids": ["PO-B", "PO-C"],
		"discount_substantially_same_as_standalone_subset_discount": "YES",
	}})})})
	s4.discount_allocation_status == "ALLOCATE_DISCOUNT_TO_SUBSET_32_37" with input as inp_det
	"ASC 606-10-32-37" in s4.cited_asc_pointers with input as inp_det

	inp_amb := object.union(_base_input, {"facts": object.union(_base_input.facts, {"allocation_terms": object.union(_base_input.facts.allocation_terms, {"bundle_discount_terms": {
		"has_bundle_discount": true,
		"regularly_sells_each_distinct_item_standalone": true,
		"regularly_sells_subset_at_discount": true,
		"subset_item_ids": ["PO-B", "PO-C"],
		"discount_substantially_same_as_standalone_subset_discount": "UNCLEAR",
	}})})})
	s4.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_amb
	handoffs := s4.active_judgment_handoffs with input as inp_amb
	some h in handoffs
	h.code == "DISCOUNT_SUBSET_EXCEPTION_JUDGMENT"
	"ASC 606-10-32-37" in h.pointers
}

test_step4_variable_allocation_exception_32_40 if {
	inp_var := object.union(_base_input, {"facts": object.union(_base_input.facts, {"allocation_terms": object.union(_base_input.facts.allocation_terms, {"variable_allocation_terms": {
		"has_variable_consideration_to_allocate": true,
		"variable_terms_relate_specifically_to_subset": "YES",
		"target_item_ids": ["PO-A"],
		"allocation_consistent_with_objective_32_28": "YES",
	}})})})
	s4.variable_allocation_status == "ALLOCATE_VARIABLE_TO_SUBSET_32_40" with input as inp_var
	"ASC 606-10-32-40" in s4.cited_asc_pointers with input as inp_var
}
