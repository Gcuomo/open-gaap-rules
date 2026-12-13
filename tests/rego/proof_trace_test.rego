package usgaap.asc606.proof_trace_test

import rego.v1

import data.usgaap.asc606.pipeline

_base_saas_input := {
	"case_id": "PT-TEST-SAAS",
	"as_of_date": "2026-01-15",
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
		"promised_items": [{
			"item_id": "SAAS-1",
			"description": "12-month SaaS",
			"item_category": "SERVICE",
			"sold_standalone_in_catalog": true,
			"customer_can_benefit_with_readily_available_resources": "YES",
			"requires_significant_integration_service": "NO",
			"significantly_modifies_or_customizes_existing_items": "NO",
			"highly_interdependent_or_interrelated": "NO",
			"part_of_single_series_under_25_14b": "YES",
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
				"customer_simultaneously_receives_and_consumes_benefits": "YES",
				"another_entity_would_not_need_to_reperform_work": "YES",
				"entity_creates_or_enhances_asset_customer_controls": "NO",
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
				"legal_title_transferred": false,
				"physical_possession_transferred": false,
				"significant_risks_and_rewards_transferred": false,
			},
		}],
		"pricing_terms": {
			"payment_currency": "USD",
			"has_variable_consideration": false,
			"has_significant_financing_terms": false,
			"consideration_payable_to_customer": false,
			"fixed_consideration_usd": 120000,
		},
	},
	"evidence_map": [],
	"computed": {
		"total_contract_price_usd": 120000,
		"nonrefundable_cash_received_usd": 0,
		"termination_penalty_usd": 0,
		"termination_penalty_pct_of_remaining": 0,
	},
	"resolved_judgments": {},
}

test_proof_trace_non_ip_contract_explicitly_prunes_ip_pa_and_costs if {
	pt := pipeline.proof_trace with input as _base_saas_input
	pt.root_id == "ASC606-R001"
	pt.pipeline_status == "RESOLVED_END_TO_END"
	count(pt.branches) == 7
	count(pt.gates) == 29
	count(pt.active_handoff_ids) == 0

	# Active core gates evaluated
	pt.gates["ASC606-G001"].status == "EVALUATED"
	pt.gates["ASC606-G016"].status == "EVALUATED"

	# Non-IP contract explicitly prunes IP licensing gate with item_category guard leaf
	pt.gates["ASC606-G017"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC606-G017"].pruned_by_leaf == "ASC606-L0127"

	# Non-third-party contract explicitly prunes Principal vs. Agent with involves_third_party_supplier guard
	pt.gates["ASC606-G022"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC606-G022"].pruned_by_leaf == "ASC606-L0115"

	# No acquisition costs explicitly prunes ASC 340-40 costs with incremental_acquisition_cost_usd guard
	pt.gates["ASC606-G026"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC606-G026"].pruned_by_leaf == "ASC606-L0043"
}

test_proof_trace_out_of_scope_prunes_downstream_branches if {
	oos_input := json.patch(_base_saas_input, [
		{"op": "replace", "path": "/facts/scope/contains_asc606_goods_or_services", "value": false},
		{"op": "replace", "path": "/facts/scope/contains_lease_component_asc842", "value": true},
	])
	pt := pipeline.proof_trace with input as oos_input
	pt.pipeline_status == "OUT_OF_SCOPE"
	pt.branches["ASC606-B001"].status == "EVALUATED"
	pt.branches["ASC606-B002"].status == "EXPLICITLY_PRUNED"
	pt.branches["ASC606-B002"].pruned_by_leaf == "ASC606-L0200"
	pt.branches["ASC606-B006"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC606-G016"].status == "EXPLICITLY_PRUNED"
}

test_proof_trace_blocked_collectibility_emits_exact_handoff_id if {
	blocked_input := json.patch(_base_saas_input, [
		{"op": "replace", "path": "/facts/contract_terms/collectibility/customer_credit_tier", "value": "MIXED_OR_UNVERIFIED"},
	])
	pt := pipeline.proof_trace with input as blocked_input
	pt.pipeline_status == "PENDING_JUDGMENT"
	pt.gates["ASC606-G004"].status == "BLOCKED"
	"ASC606-H008" in pt.gates["ASC606-G004"].emitted_handoffs
	"ASC606-H008" in pt.active_handoff_ids
	pt.branches["ASC606-B003"].status == "EXPLICITLY_PRUNED"
}
