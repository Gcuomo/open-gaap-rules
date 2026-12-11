package usgaap.asc606.step0_step1_step5_test

import rego.v1

import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.step0_scope as s0
import data.usgaap.asc606.step1_contract as s1
import data.usgaap.asc606.step5_recognition as s5

_base_policy := {
	"policy_id": "POL-REV-606-001",
	"policy_version": "1.1.0",
	"ip_provenance": "ORIGINAL_CPA_AUTHORED",
	"asc606": {
		"step1_contract": {
			"substantive_termination_penalty_min_pct": 15.0,
		},
		"contract_modifications": {
			"ssp_tolerance_band_pct": 5.0,
			"selling_cost_adjustment_max_pct": 10.0,
			"materiality_escalation_threshold_usd": 250000,
			"require_written_approval_above_usd": 100000,
			"policy_directives": {
				"force_treatment_for_non_distinct": null,
				"allow_unapproved_mod_recognition": false,
			},
		},
	},
}

_default_ip := {
	"has_significant_standalone_functionality": false,
	"functionality_derived_from_ongoing_entity_activities": false,
	"entity_expected_to_undertake_activities_changing_ip_form_or_functionality": false,
	"customer_ability_to_benefit_depends_on_ongoing_activities": false,
	"license_term_type": "NOT_APPLICABLE",
	"consideration_includes_sales_or_usage_based_royalty": false,
	"ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
}

_default_ot := {
	"customer_simultaneously_receives_and_consumes_benefits": false,
	"another_entity_would_not_need_to_reperform_work": false,
	"entity_creates_or_enhances_asset_customer_controls": false,
	"asset_has_alternative_use_to_entity": "YES",
	"enforceable_right_to_payment_for_performance_completed": false,
	"termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
}

_default_pit := {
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
}

_base_item := {
	"item_id": "ITEM-1",
	"description": "Standard hardware unit",
	"item_category": "GOOD",
	"sold_standalone_in_catalog": true,
	"customer_can_benefit_with_readily_available_resources": true,
	"requires_significant_integration_service": false,
	"significantly_modifies_or_customizes_existing_items": false,
	"highly_interdependent_or_interrelated": false,
	"part_of_single_series_under_25_14b": false,
	"ip_license_terms": _default_ip,
	"over_time_facts": _default_ot,
	"point_in_time_facts": _default_pit,
}

_base_core_input := {
	"case_id": "CASE-CORE-001",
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
				"stated_duration_months": 36,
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
		"promised_items": [_base_item],
		"pricing_terms": {
			"payment_currency": "USD",
			"has_variable_consideration": false,
			"has_significant_financing_terms": false,
			"consideration_payable_to_customer": false,
		},
	},
	"evidence_map": [{
		"fact_path": "/facts/contract_terms/enforceability/approval_form",
		"source_doc_id": "MSA-2026-01",
		"section_or_page": "p. 1",
		"verbatim_quote": "Executed master agreement signed by both parties.",
	}],
	"computed": {
		"total_contract_price_usd": 360000,
		"nonrefundable_cash_received_usd": 0,
		"termination_penalty_usd": 0,
		"termination_penalty_pct_of_remaining": 0,
	},
	"resolved_judgments": {},
}

# ---------------------------------------------------------------------------
# Step 0: Scope Tests
# ---------------------------------------------------------------------------

test_step0_full_in_scope_deterministic if {
	s0.effective_status == "IN_SCOPE_FULL" with input as _base_core_input
	count(s0.active_judgment_handoffs) == 0 with input as _base_core_input
	"ASC 606-10-15-2" in s0.cited_asc_pointers with input as _base_core_input
}

test_step0_lease_only_out_of_scope if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"scope": object.union(_base_core_input.facts.scope, {
		"contains_lease_component_asc842": true,
		"contains_asc606_goods_or_services": false,
	})})})
	s0.effective_status == "OUT_OF_SCOPE" with input as inp
	"LEASE_ASC842" in s0.excluded_components with input as inp
	"ASC 606-10-15-2(a)" in s0.cited_asc_pointers with input as inp
}

test_step0_collaborator_non_customer_out_of_scope if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"scope": object.union(_base_core_input.facts.scope, {
		"contract_counterparty_is_customer": false,
		"contract_counterparty_is_collaborator_sharing_risks": true,
	})})})
	s0.effective_status == "OUT_OF_SCOPE" with input as inp
	"COLLABORATIVE_ARRANGEMENT_NON_CUSTOMER" in s0.excluded_components with input as inp
}

test_step0_partial_scope_bifurcate_deterministic if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"scope": object.union(_base_core_input.facts.scope, {
		"contains_lease_component_asc842": true,
		"contains_asc606_goods_or_services": true,
		"other_standard_specifies_separation_or_initial_measurement": "YES",
	})})})
	s0.effective_status == "PARTIAL_SCOPE_BIFURCATE" with input as inp
	s0.bifurcation_method == "APPLY_OTHER_STANDARD_FIRST_15_4A" with input as inp
	count(s0.active_judgment_handoffs) == 0 with input as inp
}

test_step0_partial_scope_unclear_handoff_and_pass2_override if {
	inp_pass1 := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"scope": object.union(_base_core_input.facts.scope, {
		"contains_lease_component_asc842": true,
		"contains_asc606_goods_or_services": true,
		"other_standard_specifies_separation_or_initial_measurement": "UNCLEAR",
	})})})
	s0.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass1
	handoffs := s0.active_judgment_handoffs with input as inp_pass1
	some h in handoffs
	"ASC 606-10-15-4" in h.pointers

	# Pass-2 accepted when verified_gates_passed == true
	inp_pass2_ok := object.union(inp_pass1, {"resolved_judgments": {"step0_scope": {
		"verdict": "PARTIAL_SCOPE_BIFURCATE",
		"verified_gates_passed": true,
	}}})
	s0.effective_status == "PARTIAL_SCOPE_BIFURCATE" with input as inp_pass2_ok
	count(s0.active_judgment_handoffs) == 0 with input as inp_pass2_ok

	# Pass-2 rejected when verified_gates_passed == false
	inp_pass2_bad := object.union(inp_pass1, {"resolved_judgments": {"step0_scope": {
		"verdict": "PARTIAL_SCOPE_BIFURCATE",
		"verified_gates_passed": false,
	}}})
	s0.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass2_bad
	s0.override_rejected == true with input as inp_pass2_bad
}

# ---------------------------------------------------------------------------
# Step 1: Contract Existence, Duration, Cash Deferral & Short-Circuiting
# ---------------------------------------------------------------------------

test_step1_deterministic_contract_exists_full_term if {
	s1.effective_status == "CONTRACT_EXISTS" with input as _base_core_input with data.company_policy as _base_policy
	s1.enforceable_duration_months == 36 with input as _base_core_input with data.company_policy as _base_policy
	s1.combination_status == "SEPARATE_CONTRACTS" with input as _base_core_input with data.company_policy as _base_policy
	count(s1.active_judgment_handoffs) == 0 with input as _base_core_input with data.company_policy as _base_policy
}

test_step1_unexecuted_draft_defers_cash_25_8 if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {
		"enforceability": {
			"approval_form": "UNEXECUTED_DRAFT_OR_EMAIL",
			"parties_committed_to_perform": false,
			"legal_enforceability_disputed": false,
			"customary_business_practice_history": false,
		},
		"cash_before_contract": {
			"nonrefundable_cash_received": true,
			"entity_has_remaining_obligation_to_transfer": true,
			"contract_terminated_and_nonrefundable": false,
			"consideration_received_substantially_all_and_nonrefundable": false,
		},
	})})})
	s1.effective_status == "CONTRACT_NOT_EXIST" with input as inp with data.company_policy as _base_policy
	s1.enforceable_duration_months == 0 with input as inp with data.company_policy as _base_policy
	s1.cash_accounting_treatment == "DEFER_AS_CONTRACT_LIABILITY_25_8" with input as inp with data.company_policy as _base_policy
	"ASC 606-10-25-8" in s1.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

test_step1_terminated_nonrefundable_cash_recognized_25_7 if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {
		"collectibility": {
			"customer_credit_tier": "DISTRESSED_OR_STARTUP_UNFUNDED",
			"upfront_deposit_or_collateral_covers_exposure": false,
			"prior_writeoffs_or_bankruptcy_indicator": true,
			"explicit_or_implicit_price_concession_history": false,
		},
		"cash_before_contract": {
			"nonrefundable_cash_received": true,
			"entity_has_remaining_obligation_to_transfer": false,
			"contract_terminated_and_nonrefundable": true,
			"consideration_received_substantially_all_and_nonrefundable": false,
		},
	})})})
	s1.effective_status == "CONTRACT_NOT_EXIST" with input as inp with data.company_policy as _base_policy
	s1.cash_accounting_treatment == "RECOGNIZE_NONREFUNDABLE_CASH_25_7" with input as inp with data.company_policy as _base_policy
	"ASC 606-10-25-7" in s1.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

test_step1_short_circuit_suppresses_term_penalty_and_combination_when_step1_fails if {
	inp := object.union(_base_core_input, {
		"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {
			"collectibility": {
				"customer_credit_tier": "DISTRESSED_OR_STARTUP_UNFUNDED",
				"upfront_deposit_or_collateral_covers_exposure": false,
				"prior_writeoffs_or_bankruptcy_indicator": true,
				"explicit_or_implicit_price_concession_history": false,
			},
			"termination_rights": {
				"stated_duration_months": 36,
				"either_party_can_terminate_without_compensation": false,
				"customer_can_terminate_for_convenience": true,
				"termination_penalty_type": "FIXED_FEE",
				"enforceable_notice_period_months": 1,
			},
			"related_contracts": {
				"entered_at_or_near_same_time_with_same_customer": true,
				"negotiated_as_package_single_commercial_objective": false,
				"consideration_interdependent_across_contracts": false,
				"goods_or_services_form_single_po_across_contracts": false,
			},
		})}),
		"computed": object.union(_base_core_input.computed, {"termination_penalty_pct_of_remaining": 5.0}),
	})
	s1.effective_status == "CONTRACT_NOT_EXIST" with input as inp with data.company_policy as _base_policy
	count(s1.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	s1.gate_trace.termination_penalty.executed == false with input as inp with data.company_policy as _base_policy
	s1.gate_trace.contract_combination.executed == false with input as inp with data.company_policy as _base_policy
}

test_step1_termination_for_convenience_no_penalty_caps_duration_25_3 if {
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {"termination_rights": {
		"stated_duration_months": 36,
		"either_party_can_terminate_without_compensation": false,
		"customer_can_terminate_for_convenience": true,
		"termination_penalty_type": "NONE",
		"enforceable_notice_period_months": 1,
	}})})})
	s1.effective_status == "CONTRACT_EXISTS" with input as inp with data.company_policy as _base_policy
	s1.enforceable_duration_months == 1 with input as inp with data.company_policy as _base_policy
	count(s1.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
}

test_step1_termination_penalty_below_policy_triggers_handoff_and_pass2 if {
	inp_pass1 := object.union(_base_core_input, {
		"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {"termination_rights": {
			"stated_duration_months": 36,
			"either_party_can_terminate_without_compensation": false,
			"customer_can_terminate_for_convenience": true,
			"termination_penalty_type": "PERCENTAGE_OF_REMAINING_FEES",
			"enforceable_notice_period_months": 2,
		}})}),
		"computed": object.union(_base_core_input.computed, {"termination_penalty_pct_of_remaining": 5.0}),
	})
	s1.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass1 with data.company_policy as _base_policy
	handoffs := s1.active_judgment_handoffs with input as inp_pass1 with data.company_policy as _base_policy
	some h in handoffs
	h.gate == "step1_termination_penalty"
	"ASC 606-10-25-3" in h.pointers

	# Pass-2 verified override accepted
	inp_ok := object.union(inp_pass1, {"resolved_judgments": {"step1_termination_penalty": {
		"verdict": "NON_SUBSTANTIVE_CAP_TO_NOTICE",
		"verified_gates_passed": true,
	}}})
	s1.effective_status == "CONTRACT_EXISTS" with input as inp_ok with data.company_policy as _base_policy
	s1.enforceable_duration_months == 2 with input as inp_ok with data.company_policy as _base_policy

	# Pass-2 unverified override rejected
	inp_bad := object.union(inp_pass1, {"resolved_judgments": {"step1_termination_penalty": {
		"verdict": "SUBSTANTIVE_PENALTY_FULL_TERM",
		"verified_gates_passed": false,
	}}})
	s1.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad with data.company_policy as _base_policy
	violations := s1.policy_violations with input as inp_bad with data.company_policy as _base_policy
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.gate == "step1_termination_penalty"
}

test_step1_contract_combination_25_17_deterministic_and_handoff if {
	inp_combine := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {"related_contracts": {
		"entered_at_or_near_same_time_with_same_customer": true,
		"negotiated_as_package_single_commercial_objective": true,
		"consideration_interdependent_across_contracts": false,
		"goods_or_services_form_single_po_across_contracts": false,
	}})})})
	s1.effective_status == "CONTRACT_EXISTS" with input as inp_combine with data.company_policy as _base_policy
	s1.combination_status == "COMBINE_CONTRACTS" with input as inp_combine with data.company_policy as _base_policy
	"ASC 606-10-25-17" in s1.cited_asc_pointers with input as inp_combine with data.company_policy as _base_policy

	inp_ambig := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"contract_terms": object.union(_base_core_input.facts.contract_terms, {"related_contracts": {
		"entered_at_or_near_same_time_with_same_customer": true,
		"negotiated_as_package_single_commercial_objective": false,
		"consideration_interdependent_across_contracts": false,
		"goods_or_services_form_single_po_across_contracts": false,
	}})})})
	s1.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_ambig with data.company_policy as _base_policy
	handoffs := s1.active_judgment_handoffs with input as inp_ambig with data.company_policy as _base_policy
	some h in handoffs
	h.gate == "step1_contract_combination"
	"ASC 606-10-25-17" in h.pointers
}

# ---------------------------------------------------------------------------
# Step 5: IP Licensing, Over-Time (incl. 25-27(c) Margin Trap), Point-in-Time
# ---------------------------------------------------------------------------

test_step5_ip_functional_vs_symbolic_and_royalty_exception if {
	functional_ip := object.union(_base_item, {
		"item_id": "IP-FUNC",
		"item_category": "IP_LICENSE",
		"ip_license_terms": object.union(_default_ip, {
			"has_significant_standalone_functionality": true,
			"license_term_type": "PERPETUAL",
		}),
	})
	symbolic_ip := object.union(_base_item, {
		"item_id": "IP-SYMB",
		"item_category": "IP_LICENSE",
		"ip_license_terms": object.union(_default_ip, {
			"has_significant_standalone_functionality": false,
			"customer_ability_to_benefit_depends_on_ongoing_activities": true,
			"license_term_type": "TIME_LIMITED",
		}),
	})
	royalty_ip := object.union(_base_item, {
		"item_id": "IP-ROY",
		"item_category": "IP_LICENSE",
		"ip_license_terms": object.union(_default_ip, {
			"has_significant_standalone_functionality": true,
			"license_term_type": "TIME_LIMITED",
			"consideration_includes_sales_or_usage_based_royalty": true,
			"ip_license_is_predominant_item_for_royalty": "CLEARLY_PREDOMINANT",
		}),
	})
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"promised_items": [functional_ip, symbolic_ip, royalty_ip]})})
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp
	s5.item_results["IP-FUNC"].effective_status == "POINT_IN_TIME_FUNCTIONAL_IP" with input as inp
	s5.item_results["IP-SYMB"].effective_status == "OVER_TIME_SYMBOLIC_IP" with input as inp
	s5.item_results["IP-ROY"].effective_status == "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE" with input as inp
	"ASC 606-10-55-65" in s5.item_results["IP-ROY"].cited_asc_pointers with input as inp
}

test_step5_over_time_25_27_abc_and_cost_only_margin_failure_trap if {
	ot_a := object.union(_base_item, {
		"item_id": "SVC-27A",
		"item_category": "SERVICE",
		"over_time_facts": object.union(_default_ot, {
			"customer_simultaneously_receives_and_consumes_benefits": true,
			"another_entity_would_not_need_to_reperform_work": true,
		}),
	})
	ot_b := object.union(_base_item, {
		"item_id": "BLD-27B",
		"item_category": "SERVICE",
		"over_time_facts": object.union(_default_ot, {"entity_creates_or_enhances_asset_customer_controls": true}),
	})
	ot_c_pass := object.union(_base_item, {
		"item_id": "CUST-27C-OK",
		"item_category": "GOOD",
		"over_time_facts": object.union(_default_ot, {
			"asset_has_alternative_use_to_entity": "NO_CONTRACTUAL_RESTRICTION",
			"enforceable_right_to_payment_for_performance_completed": true,
			"termination_payment_includes_reasonable_profit_margin": "YES_COST_PLUS_REASONABLE_MARGIN",
		}),
	})
	ot_c_cost_only_trap := object.union(_base_item, {
		"item_id": "CUST-27C-COST-ONLY",
		"item_category": "GOOD",
		"over_time_facts": object.union(_default_ot, {
			"asset_has_alternative_use_to_entity": "NO_CONTRACTUAL_RESTRICTION",
			"enforceable_right_to_payment_for_performance_completed": true,
			"termination_payment_includes_reasonable_profit_margin": "NO_COST_ONLY_REIMBURSEMENT",
		}),
	})
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"promised_items": [ot_a, ot_b, ot_c_pass, ot_c_cost_only_trap]})})
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp
	s5.item_results["SVC-27A"].effective_status == "OVER_TIME_25_27A" with input as inp
	s5.item_results["BLD-27B"].effective_status == "OVER_TIME_25_27B" with input as inp
	s5.item_results["CUST-27C-OK"].effective_status == "OVER_TIME_25_27C" with input as inp
	# Cost-only reimbursement fails 25-27(c) / 25-29 and falls back to point-in-time with trap flagged
	s5.item_results["CUST-27C-COST-ONLY"].effective_status == "POINT_IN_TIME_25_30" with input as inp
	"COST_ONLY_NO_REASONABLE_MARGIN_25_29" in s5.item_results["CUST-27C-COST-ONLY"].traps_detected with input as inp
	"ASC 606-10-25-29" in s5.item_results["CUST-27C-COST-ONLY"].cited_asc_pointers with input as inp
}

test_step5_bill_and_hold_and_customer_acceptance_traps if {
	bh_met := object.union(_base_item, {
		"item_id": "BH-OK",
		"point_in_time_facts": object.union(_default_pit, {
			"is_bill_and_hold_arrangement": true,
			"bill_and_hold_substantive_reason_customer_requested": true,
			"bill_and_hold_product_separately_identified": true,
			"bill_and_hold_ready_for_physical_transfer": true,
			"bill_and_hold_entity_cannot_use_or_redirect_product": true,
		}),
	})
	bh_fail := object.union(_base_item, {
		"item_id": "BH-FAIL",
		"point_in_time_facts": object.union(_default_pit, {
			"is_bill_and_hold_arrangement": true,
			"bill_and_hold_substantive_reason_customer_requested": true,
			"bill_and_hold_product_separately_identified": true,
			"bill_and_hold_ready_for_physical_transfer": true,
			"bill_and_hold_entity_cannot_use_or_redirect_product": false,
		}),
	})
	acc_subj := object.union(_base_item, {
		"item_id": "ACC-SUBJ",
		"point_in_time_facts": object.union(_default_pit, {
			"has_customer_acceptance_clause": true,
			"acceptance_criteria_objectively_verifiable_by_entity": "NO_SUBJECTIVE_CUSTOMER_SATISFACTION",
		}),
	})
	acc_obj := object.union(_base_item, {
		"item_id": "ACC-OBJ",
		"point_in_time_facts": object.union(_default_pit, {
			"has_customer_acceptance_clause": true,
			"acceptance_criteria_objectively_verifiable_by_entity": "YES_OBJECTIVE_SPECS",
		}),
	})
	inp := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"promised_items": [bh_met, bh_fail, acc_subj, acc_obj]})})
	s5.item_results["BH-OK"].effective_status == "POINT_IN_TIME_BILL_AND_HOLD_MET" with input as inp
	s5.item_results["BH-FAIL"].effective_status == "DEFER_BILL_AND_HOLD_FAILED" with input as inp
	s5.item_results["ACC-SUBJ"].effective_status == "DEFER_PENDING_CUSTOMER_ACCEPTANCE" with input as inp
	s5.item_results["ACC-OBJ"].effective_status == "POINT_IN_TIME_25_30" with input as inp
}

test_step5_pass2_override_accepted_and_rejected if {
	ambig_royalty := object.union(_base_item, {
		"item_id": "IP-AMB",
		"item_category": "IP_LICENSE",
		"ip_license_terms": object.union(_default_ip, {
			"has_significant_standalone_functionality": true,
			"consideration_includes_sales_or_usage_based_royalty": true,
			"ip_license_is_predominant_item_for_royalty": "UNCLEAR",
		}),
	})
	inp_pass1 := object.union(_base_core_input, {"facts": object.union(_base_core_input.facts, {"promised_items": [ambig_royalty]})})
	s5.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_pass1
	handoffs := s5.active_judgment_handoffs with input as inp_pass1
	some h in handoffs
	h.item_id == "IP-AMB"
	"ASC 606-10-55-65" in h.pointers

	inp_ok := object.union(inp_pass1, {"resolved_judgments": {"step5_items": {"IP-AMB": {
		"verdict": "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE",
		"verified_gates_passed": true,
	}}}})
	s5.effective_status == "ALL_ITEMS_RESOLVED" with input as inp_ok
	s5.item_results["IP-AMB"].effective_status == "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE" with input as inp_ok
	s5.item_results["IP-AMB"].override_applied == true with input as inp_ok

	inp_bad := object.union(inp_pass1, {"resolved_judgments": {"step5_items": {"IP-AMB": {
		"verdict": "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE",
		"verified_gates_passed": false,
	}}}})
	s5.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT" with input as inp_bad
	s5.item_results["IP-AMB"].override_rejected == true with input as inp_bad
	violations := s5.policy_violations with input as inp_bad
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.item_id == "IP-AMB"
}

test_shared_distinctness_classify_item_reused_on_core_promised_item if {
	distinctness.classify_item(_base_item) == "DISTINCT"
	non_dist := object.union(_base_item, {"customer_can_benefit_with_readily_available_resources": false})
	distinctness.classify_item(non_dist) == "NON_DISTINCT"
	ambig := object.union(_base_item, {"requires_significant_integration_service": true})
	distinctness.classify_item(ambig) == "AMBIGUOUS"
}
