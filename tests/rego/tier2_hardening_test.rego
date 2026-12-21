package usgaap.asc606.tier2_hardening_test

import rego.v1

import data.usgaap.asc606.overlays.asc340_40_costs as costs
import data.usgaap.asc606.overlays.principal_vs_agent as pa
import data.usgaap.asc606.overlays.warranties_and_rights as wr
import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.predicates.existing_formula
import data.usgaap.asc606.step1_contract
import data.usgaap.asc606.step2_obligations
import data.usgaap.asc606.step5_recognition

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_policy := {
	"asc340_40": {
		"elect_short_term_commission_expedient": true,
		"max_expedient_months": 12,
		"commensurate_max_spread_pct": 0.01,
		"non_commensurate_min_spread_pct": 0.03,
		"policy_directives": {
			"force_expense_all_commissions_regardless_of_term": false,
		},
	},
	"asc606": {
		"step1_contract": {
			"substantive_termination_penalty_min_pct": 15.0,
		},
		"material_right_trivial_max_pct": 0.02,
		"material_right_clear_min_pct": 0.10,
	},
}

_clean_step1_input := {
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
				"customer_credit_tier": "INVESTMENT_GRADE",
				"upfront_deposit_or_collateral_covers_exposure": false,
				"prior_writeoffs_or_bankruptcy_indicator": false,
				"explicit_or_implicit_price_concession_history": false,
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
	"computed": {
		"total_contract_price_usd": 100000,
		"nonrefundable_cash_received_usd": 0,
		"termination_penalty_usd": 0,
		"termination_penalty_pct_of_remaining": 0,
	},
	"resolved_judgments": {},
}

_base_distinct_item := {
	"item_id": "ITEM-1",
	"obligation_id": "ITEM-1",
	"item_category": "SERVICE",
	"sold_standalone_in_catalog": true,
	"customer_can_benefit_with_readily_available_resources": "YES",
	"requires_significant_integration_service": "NO",
	"significantly_modifies_or_customizes_existing_items": "NO",
	"highly_interdependent_or_interrelated": "NO",
	"part_of_single_series_under_25_14b": "NO",
}

_base_pit_item := {
	"item_id": "HW-1",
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

# ---------------------------------------------------------------------------
# 1. common.tri_state helper tests
# ---------------------------------------------------------------------------

test_common_tri_state_normalizes_booleans_strings_and_null if {
	common.tri_state(true) == "YES"
	common.tri_state(false) == "NO"
	common.tri_state("YES") == "YES"
	common.tri_state("NO") == "NO"
	common.tri_state("UNCLEAR") == "UNCLEAR"
	common.tri_state(null) == "UNCLEAR"
	common.is_yes(true)
	common.is_no("NO")
	common.is_unclear("UNCLEAR")
}

# ---------------------------------------------------------------------------
# 2. Step 1 Tri-State Rights & Payment Terms (Never Fall Through on UNCLEAR)
# ---------------------------------------------------------------------------

test_step1_rights_or_payment_unclear_emits_handoff_and_respects_pass2_lock if {
	# Clean YES / YES resolves deterministically
	step1_contract.effective_status == "CONTRACT_EXISTS" with input as _clean_step1_input with data.company_policy as _policy

	# UNCLEAR rights -> AMBIGUOUS_NEEDS_JUDGMENT with ASC 606-10-25-1(b)/(c)
	unclear_rights := object.union(_clean_step1_input, {"facts": {"contract_terms": object.union(_clean_step1_input.facts.contract_terms, {"identifiable_rights_to_goods_or_services": "UNCLEAR"})}})
	step1_contract.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as unclear_rights with data.company_policy as _policy
	step1_contract.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as unclear_rights with data.company_policy as _policy
	handoffs := step1_contract.active_judgment_handoffs with input as unclear_rights with data.company_policy as _policy
	some h in handoffs
	h.gate == "step1_rights_and_payment"
	"ASC 606-10-25-1(b)" in h.pointers
	"ASC 606-10-25-1(c)" in h.pointers

	# Pass-2 verified_gates_passed == true resolves CONTRACT_EXISTS
	resolved := object.union(unclear_rights, {"resolved_judgments": {"step1_rights_and_payment": {"verdict": "IDENTIFIABLE", "verified_gates_passed": true}}})
	step1_contract.effective_status == "CONTRACT_EXISTS" with input as resolved with data.company_policy as _policy

	# Pass-2 verified_gates_passed == false stays AMBIGUOUS_NEEDS_JUDGMENT and logs violation
	rejected := object.union(unclear_rights, {"resolved_judgments": {"step1_rights_and_payment": {"verdict": "IDENTIFIABLE", "verified_gates_passed": false}}})
	step1_contract.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as rejected with data.company_policy as _policy
	viols := step1_contract.policy_violations with input as rejected with data.company_policy as _policy
	some v in viols
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.gate == "step1_rights_and_payment"
}

# ---------------------------------------------------------------------------
# 3. Distinctness 3-Valued Safety (No `not` Fall-Through on Any UNCLEAR Field)
# ---------------------------------------------------------------------------

test_distinctness_all_five_tier2_fields_unclear_route_to_ambiguous if {
	# Baseline all-NO 25-21 indicators -> DISTINCT
	distinctness.classify_item(_base_distinct_item) == "DISTINCT"

	# Each of the 5 upgraded fields set to UNCLEAR must produce AMBIGUOUS (never DISTINCT)
	distinctness.classify_item(object.union(_base_distinct_item, {"part_of_single_series_under_25_14b": "UNCLEAR"})) == "AMBIGUOUS"
	distinctness.classify_item(object.union(_base_distinct_item, {"customer_can_benefit_with_readily_available_resources": "UNCLEAR"})) == "AMBIGUOUS"
	distinctness.classify_item(object.union(_base_distinct_item, {"requires_significant_integration_service": "UNCLEAR"})) == "AMBIGUOUS"
	distinctness.classify_item(object.union(_base_distinct_item, {"significantly_modifies_or_customizes_existing_items": "UNCLEAR"})) == "AMBIGUOUS"
	distinctness.classify_item(object.union(_base_distinct_item, {"highly_interdependent_or_interrelated": "UNCLEAR"})) == "AMBIGUOUS"

	# Series = "YES" with one UNCLEAR 25-21 indicator must ALSO route to AMBIGUOUS
	series_unclear := object.union(_base_distinct_item, {
		"part_of_single_series_under_25_14b": "YES",
		"requires_significant_integration_service": "UNCLEAR",
	})
	distinctness.classify_item(series_unclear) == "AMBIGUOUS"

	# Series = "YES" with all 25-21 = "NO" resolves DISTINCT_PO with orthogonal is_series_25_14b == true
	series_clean := object.union(_base_distinct_item, {"part_of_single_series_under_25_14b": "YES"})
	step2_in := {"facts": {"promised_items": [series_clean]}, "resolved_judgments": {}}
	step2_obligations.item_results["ITEM-1"].raw_status == "DISTINCT_PO" with input as step2_in with data.company_policy as _policy
	step2_obligations.item_results["ITEM-1"].is_series_25_14b == true with input as step2_in with data.company_policy as _policy
	"ITEM-1" in step2_obligations.series_po_ids with input as step2_in with data.company_policy as _policy
}

# ---------------------------------------------------------------------------
# 4. Existing Formula UNCLEAR Never Falls Through to EXISTING_CONTRACT_OPERATION
# ---------------------------------------------------------------------------

test_existing_formula_unclear_scope_emits_handoff_not_existing_operation if {
	base_ef := {
		"facts": {
			"existing_formula": {
				"triggered_by_existing_contract_clause": true,
				"pricing_formula_specified_in_original_contract": true,
				"exercise_adds_uncontemplated_scope_or_terms": "UNCLEAR",
				"clause_type": "PREDEFINED_VOLUME_TIER",
				"requires_mutual_renegotiation": false,
			},
		},
		"resolved_judgments": {},
	}
	existing_formula.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as base_ef
	reasons := existing_formula.ambiguity_reasons with input as base_ef
	some r in reasons
	r.code == "EXISTING_CLAUSE_UNCONTEMPLATED_SCOPE_UNCLEAR"
	"ASC 606-10-25-10" in r.pointers

	# Explicit "NO" resolves deterministically as EXISTING_CONTRACT_OPERATION
	clean_ef := object.union(base_ef, {"facts": {"existing_formula": object.union(base_ef.facts.existing_formula, {"exercise_adds_uncontemplated_scope_or_terms": "NO"})}})
	existing_formula.raw_status == "EXISTING_CONTRACT_OPERATION" with input as clean_ef
}

# ---------------------------------------------------------------------------
# 5. Step 5 Tri-State Over-Time & Acceptance (Never Fall Through to PIT)
# ---------------------------------------------------------------------------

test_step5_unclear_over_time_and_acceptance_emit_handoffs if {
	# Baseline NO across all over-time & acceptance -> POINT_IN_TIME_25_30
	step5_recognition.item_results["HW-1"].raw_status == "POINT_IN_TIME_25_30" with input as {"facts": {"promised_items": [_base_pit_item]}, "resolved_judgments": {}}

	# 25-27(a) UNCLEAR -> OVER_TIME_25_27A_JUDGMENT
	u27a := object.union(_base_pit_item, {"over_time_facts": object.union(_base_pit_item.over_time_facts, {"customer_simultaneously_receives_and_consumes_benefits": "UNCLEAR"})})
	res27a := step5_recognition.item_results["HW-1"] with input as {"facts": {"promised_items": [u27a]}, "resolved_judgments": {}}
	res27a.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h1 in res27a.ambiguity_reasons
	h1.code == "OVER_TIME_25_27A_JUDGMENT"
	"ASC 606-10-25-27(a)" in h1.pointers

	# 25-27(b) UNCLEAR -> OVER_TIME_25_27B_JUDGMENT
	u27b := object.union(_base_pit_item, {"over_time_facts": object.union(_base_pit_item.over_time_facts, {"entity_creates_or_enhances_asset_customer_controls": "UNCLEAR"})})
	res27b := step5_recognition.item_results["HW-1"] with input as {"facts": {"promised_items": [u27b]}, "resolved_judgments": {}}
	res27b.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h2 in res27b.ambiguity_reasons
	h2.code == "OVER_TIME_25_27B_JUDGMENT"
	"ASC 606-10-25-27(b)" in h2.pointers

	# Acceptance UNCLEAR -> CUSTOMER_ACCEPTANCE_UNCLEAR
	uacc := object.union(_base_pit_item, {"point_in_time_facts": object.union(_base_pit_item.point_in_time_facts, {"has_customer_acceptance_clause": "UNCLEAR"})})
	resacc := step5_recognition.item_results["HW-1"] with input as {"facts": {"promised_items": [uacc]}, "resolved_judgments": {}}
	resacc.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h3 in resacc.ambiguity_reasons
	h3.code == "CUSTOMER_ACCEPTANCE_UNCLEAR"
	"ASC 606-10-55-85" in h3.pointers
}

# ---------------------------------------------------------------------------
# 6. Decomposed Principal vs. Agent Operational Primitives
# ---------------------------------------------------------------------------

test_principal_vs_agent_decomposed_operational_primitives if {
	clear_principal := {
		"facts": {"promised_items": [{
			"item_id": "PA-P",
			"involves_third_party_supplier": true,
			"principal_agent": {
				"entity_is_sole_contracting_party": true,
				"third_party_hosts_and_operates_infrastructure": "NO",
				"entity_can_direct_third_party_without_customer_consent": "YES",
				"entity_owns_tier1_sla_remediation": "YES",
				"entity_holds_pre_sale_inventory_risk": true,
				"pass_through_refund_on_cancellation": false,
				"entity_has_pricing_discretion": true,
				"entity_bears_customer_credit_risk": false,
				"entity_can_unilaterally_substitute_supplier": true,
				"proposed_role": null,
				"proposed_relies_on_credit_risk": false,
				"proposed_uses_indicator_counting_only": false,
			},
		}]},
		"resolved_judgments": {},
	}
	pa.item_results["PA-P"].raw_status == "PRINCIPAL_GROSS" with input as clear_principal

	clear_agent := {
		"facts": {"promised_items": [{
			"item_id": "PA-A",
			"involves_third_party_supplier": true,
			"principal_agent": {
				"entity_is_sole_contracting_party": false,
				"third_party_hosts_and_operates_infrastructure": "YES",
				"entity_can_direct_third_party_without_customer_consent": "NO",
				"entity_owns_tier1_sla_remediation": "NO",
				"entity_holds_pre_sale_inventory_risk": false,
				"pass_through_refund_on_cancellation": true,
				"entity_has_pricing_discretion": false,
				"entity_bears_customer_credit_risk": false,
				"entity_can_unilaterally_substitute_supplier": false,
				"proposed_role": null,
				"proposed_relies_on_credit_risk": false,
				"proposed_uses_indicator_counting_only": false,
			},
		}]},
		"resolved_judgments": {},
	}
	pa.item_results["PA-A"].raw_status == "AGENT_NET" with input as clear_agent

	# Mixed operational facts (3rd party hosts YES, entity owns Tier 1 SLA YES) -> Pass-2 handoff
	mixed_ops := {
		"facts": {"promised_items": [{
			"item_id": "PA-M",
			"involves_third_party_supplier": true,
			"principal_agent": {
				"entity_is_sole_contracting_party": true,
				"third_party_hosts_and_operates_infrastructure": "YES",
				"entity_can_direct_third_party_without_customer_consent": "NO",
				"entity_owns_tier1_sla_remediation": "YES",
				"entity_holds_pre_sale_inventory_risk": false,
				"pass_through_refund_on_cancellation": true,
				"entity_has_pricing_discretion": false,
				"entity_bears_customer_credit_risk": false,
				"entity_can_unilaterally_substitute_supplier": false,
				"proposed_role": null,
				"proposed_relies_on_credit_risk": false,
				"proposed_uses_indicator_counting_only": false,
			},
		}]},
		"resolved_judgments": {},
	}
	pa.item_results["PA-M"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as mixed_ops
	handoffs := pa.active_judgment_handoffs with input as mixed_ops
	some h in handoffs
	h.code == "PRINCIPAL_VS_AGENT_CONTROL_JUDGMENT"
}

# ---------------------------------------------------------------------------
# 7. Commission-Rate Spread Bands (ASC 340-40-35-1)
# ---------------------------------------------------------------------------

test_asc340_40_commission_spread_policy_bands if {
	base_cc := {
		"incremental_acquisition_cost_usd": 15000,
		"would_be_incurred_without_contract": false,
		"amortization_period_months": 12,
		"has_anticipated_renewals": true,
		"proposed_cost_treatment": null,
	}

	# Spread 0.005 <= 0.01 -> deterministically COMMENSURATE -> expedient applies
	comm_in := {
		"facts": {"contract_costs": object.union(base_cc, {"initial_commission_rate_pct": 0.06, "renewal_commission_rate_pct": 0.055})},
		"computed": {"commission_rate_spread_pct": 0.005},
		"resolved_judgments": {},
	}
	costs.renewal_commensurability_status == "COMMENSURATE" with input as comm_in with data.company_policy as _policy
	costs.raw_status == "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4" with input as comm_in with data.company_policy as _policy
	count(costs.active_judgment_handoffs) == 0 with input as comm_in with data.company_policy as _policy

	# Spread 0.05 >= 0.03 -> deterministically NON_COMMENSURATE -> renewal life capitalization
	non_comm_in := {
		"facts": {"contract_costs": object.union(base_cc, {"initial_commission_rate_pct": 0.08, "renewal_commission_rate_pct": 0.03})},
		"computed": {"commission_rate_spread_pct": 0.05},
		"resolved_judgments": {},
	}
	costs.renewal_commensurability_status == "NON_COMMENSURATE" with input as non_comm_in with data.company_policy as _policy
	costs.non_commensurate_renewal_flagged == true with input as non_comm_in with data.company_policy as _policy
	costs.raw_status == "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE" with input as non_comm_in with data.company_policy as _policy

	# Spread 0.02 (gray band between 0.01 and 0.03) -> Pass-2 ANTICIPATED_RENEWALS_AMORT_PERIOD handoff
	gray_in := {
		"facts": {"contract_costs": object.union(base_cc, {"initial_commission_rate_pct": 0.08, "renewal_commission_rate_pct": 0.06})},
		"computed": {"commission_rate_spread_pct": 0.02},
		"resolved_judgments": {},
	}
	costs.renewal_commensurability_status == "AMBIGUOUS_GRAY_BAND" with input as gray_in with data.company_policy as _policy
	costs.raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as gray_in with data.company_policy as _policy
	handoffs := costs.active_judgment_handoffs with input as gray_in with data.company_policy as _policy
	some h in handoffs
	h.code == "ANTICIPATED_RENEWALS_AMORT_PERIOD"
}

# ---------------------------------------------------------------------------
# 8. Material-Right Incremental Discount Bands & Warranty UNCLEAR (ASC 606-10-55-42 / 55-30)
# ---------------------------------------------------------------------------

test_material_right_discount_bands_and_warranty_unclear if {
	# Trivial spread 0.01 <= 0.02 -> NO_MATERIAL_RIGHT
	triv_in := {
		"facts": {"promised_items": [{
			"item_id": "OPT-TRIV",
			"item_category": "OPTION_RIGHT",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": null,
				"grants_future_discount_option": true,
				"option_discount_is_incremental_to_similar_customers": null,
				"standard_customer_discount_pct": 0.05,
				"option_discount_pct": 0.06,
			},
		}]},
		"computed": {"incremental_option_discount_pct_by_item": {"OPT-TRIV": 0.01}},
		"resolved_judgments": {},
	}
	wr.item_results["OPT-TRIV"].raw_status == "NO_MATERIAL_RIGHT" with input as triv_in with data.company_policy as _policy

	# Clear spread 0.15 >= 0.10 -> MATERIAL_RIGHT_DISTINCT_PO
	clear_in := {
		"facts": {"promised_items": [{
			"item_id": "OPT-CLR",
			"item_category": "OPTION_RIGHT",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": null,
				"grants_future_discount_option": true,
				"option_discount_is_incremental_to_similar_customers": null,
				"standard_customer_discount_pct": 0.05,
				"option_discount_pct": 0.20,
			},
		}]},
		"computed": {"incremental_option_discount_pct_by_item": {"OPT-CLR": 0.15}},
		"resolved_judgments": {},
	}
	wr.item_results["OPT-CLR"].raw_status == "MATERIAL_RIGHT_DISTINCT_PO" with input as clear_in with data.company_policy as _policy

	# Gray band spread 0.05 (between 0.02 and 0.10) -> MATERIAL_RIGHT_ASSESSMENT handoff
	gray_in := {
		"facts": {"promised_items": [{
			"item_id": "OPT-GRAY",
			"item_category": "OPTION_RIGHT",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": null,
				"grants_future_discount_option": true,
				"option_discount_is_incremental_to_similar_customers": null,
				"standard_customer_discount_pct": 0.05,
				"option_discount_pct": 0.10,
			},
		}]},
		"computed": {"incremental_option_discount_pct_by_item": {"OPT-GRAY": 0.05}},
		"resolved_judgments": {},
	}
	wr.item_results["OPT-GRAY"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as gray_in with data.company_policy as _policy
	mr_handoffs := wr.active_judgment_handoffs with input as gray_in with data.company_policy as _policy
	some mh in mr_handoffs
	mh.code == "MATERIAL_RIGHT_ASSESSMENT"

	# Warranty UNCLEAR -> WARRANTY_NATURE_JUDGMENT (never ASSURANCE_WARRANTY_ASC460)
	war_unclear := {
		"facts": {"promised_items": [{
			"item_id": "WAR-U",
			"item_category": "WARRANTY",
			"warranty_and_option_terms": {
				"customer_can_purchase_warranty_separately": false,
				"warranty_provides_service_beyond_spec_assurance": "UNCLEAR",
				"grants_future_discount_option": false,
				"option_discount_is_incremental_to_similar_customers": null,
			},
		}]},
		"resolved_judgments": {},
	}
	wr.item_results["WAR-U"].raw_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as war_unclear with data.company_policy as _policy
	w_handoffs := wr.active_judgment_handoffs with input as war_unclear with data.company_policy as _policy
	some wh in w_handoffs
	wh.code == "WARRANTY_NATURE_JUDGMENT"
}
