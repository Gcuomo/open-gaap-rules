package usgaap.asc606.sprint3a_pipeline_test

import rego.v1

import data.usgaap.asc606.overlays.asc340_40_costs as costs
import data.usgaap.asc606.overlays.principal_vs_agent as pa
import data.usgaap.asc606.overlays.warranties_and_rights as wr
import data.usgaap.asc606.pipeline
import data.usgaap.asc606.step2_obligations as s2
import data.usgaap.asc606.step4_allocation as s4
import data.usgaap.asc606.step5_recognition as s5

_base_policy := {
	"policy_id": "POL-REV-606-001",
	"policy_version": "1.3.0",
	"ip_provenance": "ORIGINAL_CPA_AUTHORED",
	"asc340_40": {
		"elect_short_term_commission_expedient": true,
		"max_expedient_months": 12,
		"policy_directives": {
			"force_expense_all_commissions_regardless_of_term": false,
		},
	},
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
		"principal_agent_precedents": {
			"require_control_first_memo_for_mixed_indicators": true,
			"prohibit_legacy_605_45_credit_risk": true,
		},
	},
}

_std_item(id) := {
	"item_id": id,
	"description": sprintf("Hardware %s", [id]),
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
	"case_id": "CASE-S3A-001",
	"as_of_date": "2026-06-30",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"facts": {
		"scope": {
			"contract_counterparty_is_customer": true,
			"contract_counterparty_is_collaborator_sharing_risks": false,
			"contains_lease_component_asc842": false,
			"contains_insurance_component_asc944": false,
			"contains_financial_instrument_asc310_815_860": false,
			"contains_guarantee_asc460": false,
			"is_nonmonetary_exchange_between_same_line_of_business": false,
			"contains_asc606_goods_or_services": true,
			"other_standard_specifies_separation_or_initial_measurement": "NOT_APPLICABLE",
		},
		"contract_terms": {
			"enforceability": {
				"approval_form": "EXECUTED_WRITTEN_CONTRACT",
				"parties_committed_to_perform": true,
				"legal_enforceability_disputed": false,
				"customary_business_practice_history": false,
			},
			"identifiable_rights_to_goods_or_services": true,
			"identifiable_payment_terms": true,
			"commercial_substance_expected_cash_flow_change": "CLEAR_ECONOMIC_CHANGE",
			"collectibility": {
				"customer_credit_tier": "INVESTMENT_GRADE",
				"upfront_deposit_or_collateral_covers_exposure": false,
				"prior_writeoffs_or_bankruptcy_indicator": false,
				"explicit_or_implicit_price_concession_history": false,
			},
			"termination_rights": {
				"stated_duration_months": 24,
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
		"promised_items": [_std_item("HW-1")],
		"pricing_terms": {
			"payment_currency": "USD",
			"has_variable_consideration": false,
			"has_significant_financing_terms": false,
			"consideration_payable_to_customer": false,
			"fixed_consideration_usd": 100000,
		},
		"contract_costs": {
			"incremental_acquisition_cost_usd": 8000,
			"would_be_incurred_without_contract": false,
			"amortization_period_months": 24,
			"has_anticipated_renewals": false,
			"renewal_commission_commensurate": true,
			"proposed_cost_treatment": "CAPITALIZE_AND_AMORTIZE",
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
# 1. Warranties & Material Rights + Step 2 -> Step 4 Integration
# ---------------------------------------------------------------------------

test_warranties_and_material_rights_deterministic_and_pass2_lock if {
	svc_war := object.union(_std_item("WAR-SVC"), {
		"item_category": "WARRANTY",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": true,
			"warranty_provides_service_beyond_spec_assurance": true,
			"grants_future_discount_option": false,
			"option_discount_is_incremental_to_similar_customers": false,
		},
	})
	assur_war := object.union(_std_item("WAR-ASSUR"), {
		"item_category": "WARRANTY",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": false,
			"warranty_provides_service_beyond_spec_assurance": false,
			"grants_future_discount_option": false,
			"option_discount_is_incremental_to_similar_customers": false,
		},
	})
	mat_right := object.union(_std_item("OPT-MAT"), {
		"item_category": "OPTION_RIGHT",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": false,
			"warranty_provides_service_beyond_spec_assurance": false,
			"grants_future_discount_option": true,
			"option_discount_is_incremental_to_similar_customers": true,
		},
	})
	ambig_opt := object.union(_std_item("OPT-AMB"), {
		"item_category": "OPTION_RIGHT",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": false,
			"warranty_provides_service_beyond_spec_assurance": false,
			"grants_future_discount_option": true,
			"option_discount_is_incremental_to_similar_customers": null,
		},
	})

	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [svc_war, assur_war, mat_right, ambig_opt]})})
	wr.item_results["WAR-SVC"].effective_status == "SERVICE_WARRANTY_DISTINCT_PO" with input as inp
	wr.item_results["WAR-ASSUR"].effective_status == "ASSURANCE_WARRANTY_ASC460" with input as inp
	wr.item_results["OPT-MAT"].effective_status == "MATERIAL_RIGHT_DISTINCT_PO" with input as inp
	wr.item_results["OPT-AMB"].effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp
	"WAR-ASSUR" in wr.excluded_assurance_warranty_ids with input as inp

	# Pass-2 verified override resolves OPT-AMB
	inp_ok := object.union(inp, {"resolved_judgments": {"warranties_and_rights_items": {"OPT-AMB": {
		"verdict": "NO_MATERIAL_RIGHT",
		"verified_gates_passed": true,
	}}}})
	wr.effective_status == "WARRANTIES_AND_RIGHTS_RESOLVED" with input as inp_ok
	"OPT-AMB" in wr.excluded_non_material_right_ids with input as inp_ok

	# Pass-2 unverified override rejected
	inp_bad := object.union(inp, {"resolved_judgments": {"warranties_and_rights_items": {"OPT-AMB": {
		"verdict": "NO_MATERIAL_RIGHT",
		"verified_gates_passed": false,
	}}}})
	wr.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad
	violations := wr.policy_violations with input as inp_bad
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
}

test_step2_assurance_warranty_excluded_drives_step4_single_po_short_circuit if {
	assur_war := object.union(_std_item("WAR-ASSUR"), {
		"item_category": "WARRANTY",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": false,
			"warranty_provides_service_beyond_spec_assurance": false,
			"grants_future_discount_option": false,
			"option_discount_is_incremental_to_similar_customers": false,
		},
	})
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [_std_item("HW-1"), assur_war]})})
	s2.effective_status == "OBLIGATIONS_IDENTIFIED" with input as inp
	s2.effective_po_count == 1 with input as inp
	s2.effective_distinct_po_ids == {"HW-1"} with input as inp
	# Step 4 automatically short-circuits because assurance warranty is excluded under ASC 460
	s4.effective_status == "SINGLE_PO_NO_ALLOCATION_NEEDED" with input as inp
	count(s4.active_judgment_handoffs) == 0 with input as inp
}

test_step2_series_and_bundled_obligations if {
	series_item := object.union(_std_item("SER-1"), {"part_of_single_series_under_25_14b": true})
	non_dist_1 := object.union(_std_item("INT-1"), {
		"customer_can_benefit_with_readily_available_resources": false,
		# Even ambiguous Step 5 facts on a non-distinct promise must be ignored by Step 5
		"over_time_facts": object.union(_std_item("INT-1").over_time_facts, {"customer_simultaneously_receives_and_consumes_benefits": "UNCLEAR"}),
	})
	non_dist_2 := object.union(_std_item("INT-2"), {
		"customer_can_benefit_with_readily_available_resources": false,
		"point_in_time_facts": object.union(_std_item("INT-2").point_in_time_facts, {"has_customer_acceptance_clause": "UNCLEAR"}),
	})
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"promised_items": [series_item, non_dist_1, non_dist_2],
		"allocation_terms": {
			"ssp_observations": [
				{
					"item_id": "SER-1",
					"has_observable_standalone_sales": true,
					"observable_ssp_usd": 100000,
					"standalone_price_variability": "NARROW_CORRIDOR",
					"proposed_estimation_method": "OBSERVABLE_SSP",
				},
				{
					"item_id": "INT-1",
					"has_observable_standalone_sales": false,
					"observable_ssp_usd": null,
					"standalone_price_variability": "UNCERTAIN_NEVER_SOLD_STANDALONE",
					"proposed_estimation_method": "RESIDUAL_APPROACH",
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
	})})
	s2.effective_status == "OBLIGATIONS_IDENTIFIED" with input as inp
	"SER-1" in s2.series_po_ids with input as inp
	s2.bundled_item_ids == {"INT-1", "INT-2"} with input as inp
	s2.effective_distinct_po_ids == {"SER-1"} with input as inp
	s2.effective_po_count == 1 with input as inp
	"ASC 606-10-25-14(b)" in s2.cited_asc_pointers with input as inp
	"ASC 606-10-25-22" in s2.cited_asc_pointers with input as inp
	# Step 4 short-circuits: only 1 distinct PO exists; non-distinct promises require no allocation or SSP method
	s4.effective_status == "SINGLE_PO_NO_ALLOCATION_NEEDED" with input as inp with data.company_policy as _base_policy
	s4.ssp_item_results == {} with input as inp with data.company_policy as _base_policy
	count(s4.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	count(s4.policy_violations) == 0 with input as inp with data.company_policy as _base_policy
	# Step 5 evaluates ONLY the distinct PO; non-distinct items are excluded
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp with data.company_policy as _base_policy
	count(s5.item_results) == 1 with input as inp with data.company_policy as _base_policy
	s5.item_results["SER-1"].effective_status == "POINT_IN_TIME_25_30" with input as inp with data.company_policy as _base_policy
	count(s5.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	# End-to-end pipeline resolves cleanly with ONLY SER-1 in item_recognition_outcomes
	dec := pipeline.decision with input as inp with data.company_policy as _base_policy
	dec.pipeline_status == "RESOLVED_END_TO_END"
	dec.item_recognition_outcomes == {"SER-1": "POINT_IN_TIME_25_30"}
}

test_step4_and_step5_exclude_bundled_non_distinct_items_multi_po_and_zero_distinct if {
	# Case 1: 2 distinct POs + 1 BUNDLED_NON_DISTINCT item (with unobservable SSP, prohibited residual attempt, and unclear Step 5 facts)
	po_a := _std_item("PO-A")
	po_b := _std_item("PO-B")
	non_dist := object.union(_std_item("INT-1"), {
		"customer_can_benefit_with_readily_available_resources": false,
		"over_time_facts": object.union(_std_item("INT-1").over_time_facts, {"customer_simultaneously_receives_and_consumes_benefits": "UNCLEAR"}),
	})
	inp_multi := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"promised_items": [po_a, po_b, non_dist],
		"allocation_terms": {
			"ssp_observations": [
				{
					"item_id": "PO-A",
					"has_observable_standalone_sales": true,
					"observable_ssp_usd": 60000,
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
					"item_id": "INT-1",
					"has_observable_standalone_sales": false,
					"observable_ssp_usd": null,
					"standalone_price_variability": "NARROW_CORRIDOR",
					"proposed_estimation_method": "RESIDUAL_APPROACH",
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
	})})
	s2.effective_distinct_po_ids == {"PO-A", "PO-B"} with input as inp_multi
	s2.effective_po_count == 2 with input as inp_multi
	s2.bundled_item_ids == {"INT-1"} with input as inp_multi
	# Step 4 allocates strictly to PO-A and PO-B; INT-1 produces zero SSP results, handoffs, or violations
	s4.effective_status == "ALLOCATION_METHOD_RESOLVED" with input as inp_multi with data.company_policy as _base_policy
	s4.ssp_item_results["PO-A"].effective_status == "OBSERVABLE_SSP_32_32" with input as inp_multi with data.company_policy as _base_policy
	s4.ssp_item_results["PO-B"].effective_status == "OBSERVABLE_SSP_32_32" with input as inp_multi with data.company_policy as _base_policy
	count(s4.ssp_item_results) == 2 with input as inp_multi with data.company_policy as _base_policy
	count(s4.active_judgment_handoffs) == 0 with input as inp_multi with data.company_policy as _base_policy
	count(s4.policy_violations) == 0 with input as inp_multi with data.company_policy as _base_policy
	# Step 5 evaluates strictly PO-A and PO-B; INT-1 is ignored
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp_multi with data.company_policy as _base_policy
	count(s5.item_results) == 2 with input as inp_multi with data.company_policy as _base_policy
	dec_multi := pipeline.decision with input as inp_multi with data.company_policy as _base_policy
	dec_multi.pipeline_status == "RESOLVED_END_TO_END"
	dec_multi.item_recognition_outcomes == {"PO-A": "POINT_IN_TIME_25_30", "PO-B": "POINT_IN_TIME_25_30"}

	# Case 2: All promised items are BUNDLED_NON_DISTINCT -> single COMBINED_BUNDLE_PO (ASC 606-10-25-22)
	# 2a. Unanimous over-time bundled constituents -> resolves deterministically as one COMBINED_BUNDLE_PO
	ot_bundle_1 := object.union(_std_item("FAB-1"), {
		"customer_can_benefit_with_readily_available_resources": false,
		"over_time_facts": object.union(_std_item("FAB-1").over_time_facts, {"entity_creates_or_enhances_asset_customer_controls": true}),
	})
	ot_bundle_2 := object.union(_std_item("ASM-1"), {
		"customer_can_benefit_with_readily_available_resources": false,
		"over_time_facts": object.union(_std_item("ASM-1").over_time_facts, {"entity_creates_or_enhances_asset_customer_controls": true}),
	})
	inp_all_ot := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [ot_bundle_1, ot_bundle_2]})})
	s2.is_all_bundled_single_po == true with input as inp_all_ot
	s2.effective_po_count == 1 with input as inp_all_ot
	s2.effective_distinct_po_ids == {"COMBINED_BUNDLE_PO"} with input as inp_all_ot
	s4.effective_status == "SINGLE_PO_NO_ALLOCATION_NEEDED" with input as inp_all_ot with data.company_policy as _base_policy
	count(s4.active_judgment_handoffs) == 0 with input as inp_all_ot with data.company_policy as _base_policy
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp_all_ot with data.company_policy as _base_policy
	count(s5.item_results) == 1 with input as inp_all_ot with data.company_policy as _base_policy
	s5.item_results["COMBINED_BUNDLE_PO"].effective_status == "OVER_TIME_25_27B" with input as inp_all_ot with data.company_policy as _base_policy
	dec_all_ot := pipeline.decision with input as inp_all_ot with data.company_policy as _base_policy
	dec_all_ot.pipeline_status == "RESOLVED_END_TO_END"
	dec_all_ot.item_recognition_outcomes == {"COMBINED_BUNDLE_PO": "OVER_TIME_25_27B"}

	# 2b. Conflicting Step 5 timing among all-bundled constituents -> single COMBINED_BUNDLE_PO judgment handoff + Pass-2 override
	pit_bundle := object.union(_std_item("MAT-1"), {"customer_can_benefit_with_readily_available_resources": false})
	inp_conflict := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [ot_bundle_1, pit_bundle]})})
	s5.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_conflict with data.company_policy as _base_policy
	s5.item_results["COMBINED_BUNDLE_PO"].effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_conflict with data.company_policy as _base_policy
	conflict_handoffs := s5.active_judgment_handoffs with input as inp_conflict with data.company_policy as _base_policy
	some h in conflict_handoffs
	h.item_id == "COMBINED_BUNDLE_PO"
	h.code == "COMBINED_BUNDLE_RECOGNITION_JUDGMENT"

	inp_conflict_ok := object.union(inp_conflict, {"resolved_judgments": {"step5_items": {"COMBINED_BUNDLE_PO": {
		"verdict": "OVER_TIME_25_27B",
		"verified_gates_passed": true,
	}}}})
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp_conflict_ok with data.company_policy as _base_policy
	s5.item_results["COMBINED_BUNDLE_PO"].effective_status == "OVER_TIME_25_27B" with input as inp_conflict_ok with data.company_policy as _base_policy

	# Case 3: Principal vs. Agent ignores BUNDLED_NON_DISTINCT items (even with 3rd-party supplier & gray facts)
	non_dist_3p := object.union(_std_item("INT-3P"), {
		"customer_can_benefit_with_readily_available_resources": false,
		"involves_third_party_supplier": true,
		"principal_agent": {
			"entity_is_sole_contracting_party": true,
			"third_party_controls_core_fulfillment": true,
			"entity_holds_pre_sale_inventory_risk": false,
			"pass_through_refund_on_cancellation": false,
			"entity_has_pricing_discretion": true,
			"entity_bears_customer_credit_risk": true,
			"entity_can_unilaterally_substitute_supplier": false,
			"proposed_role": "PRINCIPAL",
			"proposed_relies_on_credit_risk": true,
			"proposed_uses_indicator_counting_only": true,
		},
	})
	inp_pa := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [po_a, non_dist_3p]})})
	pa.effective_status == "NOT_APPLICABLE_NO_THIRD_PARTY" with input as inp_pa
	count(pa.active_judgment_handoffs) == 0 with input as inp_pa
	count(pa.policy_violations) == 0 with input as inp_pa

	# Case 4: Contract with ONLY excluded assurance warranty (0 distinct POs, 0 bundled items) flags NO_PERFORMANCE_OBLIGATIONS_IDENTIFIED
	only_war := object.union(_std_item("WAR-ONLY"), {
		"item_category": "WARRANTY",
		"warranty_and_option_terms": {
			"customer_can_purchase_warranty_separately": false,
			"warranty_provides_service_beyond_spec_assurance": false,
			"grants_future_discount_option": false,
			"option_discount_is_incremental_to_similar_customers": false,
		},
	})
	inp_zero := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [only_war]})})
	s2.effective_po_count == 0 with input as inp_zero
	zero_violations := s2.policy_violations with input as inp_zero
	some v in zero_violations
	v.code == "NO_PERFORMANCE_OBLIGATIONS_IDENTIFIED"
}

# ---------------------------------------------------------------------------
# 2. Principal vs. Agent (Control-First + Traps T-01 & T-02 + Pass-2 Lock)
# ---------------------------------------------------------------------------

test_principal_vs_agent_clear_principal_and_clear_agent if {
	clear_p := object.union(_std_item("PA-P"), {
		"involves_third_party_supplier": true,
		"principal_agent": {
			"entity_is_sole_contracting_party": true,
			"third_party_controls_core_fulfillment": false,
			"entity_holds_pre_sale_inventory_risk": true,
			"pass_through_refund_on_cancellation": false,
			"entity_has_pricing_discretion": true,
			"entity_bears_customer_credit_risk": false,
			"entity_can_unilaterally_substitute_supplier": true,
			"proposed_role": "PRINCIPAL",
			"proposed_relies_on_credit_risk": false,
			"proposed_uses_indicator_counting_only": false,
		},
	})
	clear_a := object.union(_std_item("PA-A"), {
		"involves_third_party_supplier": true,
		"principal_agent": {
			"entity_is_sole_contracting_party": false,
			"third_party_controls_core_fulfillment": true,
			"entity_holds_pre_sale_inventory_risk": false,
			"pass_through_refund_on_cancellation": true,
			"entity_has_pricing_discretion": false,
			"entity_bears_customer_credit_risk": true,
			"entity_can_unilaterally_substitute_supplier": false,
			"proposed_role": "AGENT",
			"proposed_relies_on_credit_risk": false,
			"proposed_uses_indicator_counting_only": false,
		},
	})
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [clear_p, clear_a]})})
	pa.effective_status == "ROLES_DETERMINED" with input as inp
	pa.item_results["PA-P"].effective_status == "PRINCIPAL_GROSS" with input as inp
	# Credit risk alone must NEVER flip clear agent to principal
	pa.item_results["PA-A"].effective_status == "AGENT_NET" with input as inp
	count(pa.policy_violations) == 0 with input as inp
}

test_principal_vs_agent_gray_area_traps_t01_t02_and_pass2_lock if {
	gray_item := object.union(_std_item("PA-GRAY"), {
		"involves_third_party_supplier": true,
		"principal_agent": {
			"entity_is_sole_contracting_party": true,
			"third_party_controls_core_fulfillment": true,
			"entity_holds_pre_sale_inventory_risk": false,
			"pass_through_refund_on_cancellation": false,
			"entity_has_pricing_discretion": true,
			"entity_bears_customer_credit_risk": true,
			"entity_can_unilaterally_substitute_supplier": false,
			"proposed_role": "PRINCIPAL",
			"proposed_relies_on_credit_risk": true,
			"proposed_uses_indicator_counting_only": true,
		},
	})
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"promised_items": [gray_item]})})
	pa.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp
	handoffs := pa.active_judgment_handoffs with input as inp
	some h in handoffs
	h.code == "PRINCIPAL_VS_AGENT_CONTROL_JUDGMENT"
	"ASC 606-10-55-36A" in h.pointers
	"ASC 606-10-55-37" in h.pointers
	"ASC 606-10-55-39A" in h.pointers

	violations := pa.policy_violations with input as inp
	some v1 in violations
	v1.code == "PROHIBITED_LEGACY_CREDIT_RISK_605_45"
	v1.trap_id == "T-01"
	some v2 in violations
	v2.code == "PROHIBITED_MECHANICAL_INDICATOR_COUNTING_55_39A"
	v2.trap_id == "T-02"

	# Pass-2 verified override resolves role
	inp_ok := object.union(inp, {"resolved_judgments": {"principal_agent_items": {"PA-GRAY": {
		"verdict": "AGENT_NET",
		"verified_gates_passed": true,
	}}}})
	pa.effective_status == "ROLES_DETERMINED" with input as inp_ok
	pa.item_results["PA-GRAY"].effective_status == "AGENT_NET" with input as inp_ok

	# Pass-2 unverified override rejected
	inp_bad := object.union(inp, {"resolved_judgments": {"principal_agent_items": {"PA-GRAY": {
		"verdict": "PRINCIPAL_GROSS",
		"verified_gates_passed": false,
	}}}})
	pa.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad
	bad_v := pa.policy_violations with input as inp_bad
	some v3 in bad_v
	v3.code == "UNVERIFIED_OVERRIDE_REJECTED"
}

# ---------------------------------------------------------------------------
# 3. ASC 340-40 Contract Costs (Expedient, Renewals, Traps T-06 & T-07)
# ---------------------------------------------------------------------------

test_asc340_40_non_incremental_and_short_term_expedient if {
	inp_non_inc := object.union(_base_input, {"facts": object.union(_base_input.facts, {"contract_costs": {
		"incremental_acquisition_cost_usd": 5000,
		"would_be_incurred_without_contract": true,
		"amortization_period_months": 36,
		"has_anticipated_renewals": false,
		"renewal_commission_commensurate": true,
		"proposed_cost_treatment": "EXPENSE_AS_INCURRED",
	}})})
	costs.effective_status == "EXPENSE_AS_INCURRED" with input as inp_non_inc with data.company_policy as _base_policy
	"ASC 340-40-25-2" in costs.cited_asc_pointers with input as inp_non_inc with data.company_policy as _base_policy

	inp_exp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"contract_costs": {
		"incremental_acquisition_cost_usd": 5000,
		"would_be_incurred_without_contract": false,
		"amortization_period_months": 12,
		"has_anticipated_renewals": false,
		"renewal_commission_commensurate": true,
		"proposed_cost_treatment": "EXPENSE_AS_INCURRED",
	}})})
	costs.effective_status == "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4" with input as inp_exp with data.company_policy as _base_policy
	"ASC 340-40-50-5" in costs.cited_asc_pointers with input as inp_exp with data.company_policy as _base_policy
	count(costs.policy_violations) == 0 with input as inp_exp with data.company_policy as _base_policy
}

test_asc340_40_renewals_handoff_and_pass2_lock if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"contract_costs": {
		"incremental_acquisition_cost_usd": 12000,
		"would_be_incurred_without_contract": false,
		"amortization_period_months": 12,
		"has_anticipated_renewals": true,
		"renewal_commission_commensurate": false,
		"proposed_cost_treatment": null,
	}})})
	costs.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp with data.company_policy as _base_policy
	handoffs := costs.active_judgment_handoffs with input as inp with data.company_policy as _base_policy
	some h in handoffs
	h.code == "ANTICIPATED_RENEWALS_AMORT_PERIOD"
	"ASC 340-40-35-1" in h.pointers

	inp_ok := object.union(inp, {"resolved_judgments": {"asc340_40_costs": {
		"verdict": "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
		"verified_gates_passed": true,
	}}})
	costs.effective_status == "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE" with input as inp_ok with data.company_policy as _base_policy
}

test_asc340_40_traps_t06_and_t07 if {
	# Trap T-06: Silent deviation from active <= 12-month expedient election
	inp_t06 := object.union(_base_input, {"facts": object.union(_base_input.facts, {"contract_costs": {
		"incremental_acquisition_cost_usd": 5000,
		"would_be_incurred_without_contract": false,
		"amortization_period_months": 12,
		"has_anticipated_renewals": false,
		"renewal_commission_commensurate": true,
		"proposed_cost_treatment": "CAPITALIZE_AND_AMORTIZE",
	}})})
	v_t06 := costs.policy_violations with input as inp_t06 with data.company_policy as _base_policy
	some v1 in v_t06
	v1.code == "SILENT_POLICY_DEVIATION"
	v1.trap_id == "T-06"

	# Trap T-07: > 12-month commission forced to expense by stale policy -> GAAP overrides!
	stale_policy := object.union(_base_policy, {"asc340_40": {
		"elect_short_term_commission_expedient": true,
		"max_expedient_months": 12,
		"policy_directives": {
			"force_expense_all_commissions_regardless_of_term": true,
		},
	}})
	inp_t07 := object.union(_base_input, {"facts": object.union(_base_input.facts, {"contract_costs": {
		"incremental_acquisition_cost_usd": 18000,
		"would_be_incurred_without_contract": false,
		"amortization_period_months": 36,
		"has_anticipated_renewals": false,
		"renewal_commission_commensurate": true,
		"proposed_cost_treatment": "EXPENSE_AS_INCURRED",
	}})})
	# Mandatory GAAP CAPITALIZE_AND_AMORTIZE must prevail
	costs.effective_status == "CAPITALIZE_AND_AMORTIZE" with input as inp_t07 with data.company_policy as stale_policy
	v_t07 := costs.policy_violations with input as inp_t07 with data.company_policy as stale_policy
	some v2 in v_t07
	v2.code == "POLICY_CONFLICT_GAAP_OVERRIDES"
	v2.trap_id == "T-07"
}

# ---------------------------------------------------------------------------
# 4. Master pipeline.rego End-to-End & Sequential Short-Circuiting Tests
# ---------------------------------------------------------------------------

test_pipeline_clean_end_to_end_resolution_zero_handoffs if {
	pipeline.pipeline_status == "RESOLVED_END_TO_END" with input as _base_input with data.company_policy as _base_policy
	count(pipeline.active_judgment_handoffs) == 0 with input as _base_input with data.company_policy as _base_policy
	count(pipeline.policy_violations) == 0 with input as _base_input with data.company_policy as _base_policy
	pipeline.stage_trace.step0_scope.executed == true with input as _base_input with data.company_policy as _base_policy
	pipeline.stage_trace.step5_recognition.executed == true with input as _base_input with data.company_policy as _base_policy
	pipeline.stage_trace.asc340_40_costs.effective_status == "CAPITALIZE_AND_AMORTIZE" with input as _base_input with data.company_policy as _base_policy
}

test_pipeline_step0_out_of_scope_short_circuits_steps_1_through_5 if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"scope": object.union(_base_input.facts.scope, {
			"contains_lease_component_asc842": true,
			"contains_asc606_goods_or_services": false,
		}),
		"contract_costs": {
			"incremental_acquisition_cost_usd": 12000,
			"would_be_incurred_without_contract": false,
			"amortization_period_months": 12,
			"has_anticipated_renewals": true,
			"renewal_commission_commensurate": false,
			"proposed_cost_treatment": null,
		},
	})})
	pipeline.pipeline_status == "OUT_OF_SCOPE" with input as inp with data.company_policy as _base_policy
	count(pipeline.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	pipeline.stage_trace.step1_contract.executed == false with input as inp with data.company_policy as _base_policy
	pipeline.stage_trace.step5_recognition.executed == false with input as inp with data.company_policy as _base_policy
	pipeline.stage_trace.asc340_40_costs.executed == false with input as inp with data.company_policy as _base_policy
}

test_pipeline_stage2_pa_ambiguity_short_circuits_steps_3_through_5_then_resolves_pass2 if {
	gray_item := object.union(_std_item("PA-GRAY"), {
		"involves_third_party_supplier": true,
		"principal_agent": {
			"entity_is_sole_contracting_party": true,
			"third_party_controls_core_fulfillment": true,
			"entity_holds_pre_sale_inventory_risk": false,
			"pass_through_refund_on_cancellation": false,
			"entity_has_pricing_discretion": true,
			"entity_bears_customer_credit_risk": false,
			"entity_can_unilaterally_substitute_supplier": false,
			"proposed_role": null,
			"proposed_relies_on_credit_risk": false,
			"proposed_uses_indicator_counting_only": false,
		},
	})
	inp_pass1 := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"promised_items": [gray_item],
		"contract_costs": {
			"incremental_acquisition_cost_usd": 12000,
			"would_be_incurred_without_contract": false,
			"amortization_period_months": 12,
			"has_anticipated_renewals": true,
			"renewal_commission_commensurate": false,
			"proposed_cost_treatment": null,
		},
	})})
	# Pass 1 halts at Stage 2; downstream Steps 3-5 and ASC 340-40 renewal handoff are suppressed!
	pipeline.pipeline_status == "PENDING_JUDGMENT" with input as inp_pass1 with data.company_policy as _base_policy
	handoffs := pipeline.active_judgment_handoffs with input as inp_pass1 with data.company_policy as _base_policy
	count(handoffs) == 1
	every h in handoffs {
		h.gate == "principal_agent_items"
	}
	pipeline.stage_trace.step3_price.executed == false with input as inp_pass1 with data.company_policy as _base_policy
	pipeline.stage_trace.step4_allocation.executed == false with input as inp_pass1 with data.company_policy as _base_policy
	pipeline.stage_trace.asc340_40_costs.executed == false with input as inp_pass1 with data.company_policy as _base_policy

	# Pass 2 resolves both P-vs-A and ASC 340-40 -> RESOLVED_END_TO_END
	inp_pass2 := object.union(inp_pass1, {"resolved_judgments": {
		"principal_agent_items": {"PA-GRAY": {
			"verdict": "PRINCIPAL_GROSS",
			"verified_gates_passed": true,
		}},
		"asc340_40_costs": {
			"verdict": "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
			"verified_gates_passed": true,
		},
	}})
	pipeline.pipeline_status == "RESOLVED_END_TO_END" with input as inp_pass2 with data.company_policy as _base_policy
	count(pipeline.active_judgment_handoffs) == 0 with input as inp_pass2 with data.company_policy as _base_policy
}
