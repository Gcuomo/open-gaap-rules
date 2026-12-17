package usgaap.asc805.main_test

import rego.v1

import data.usgaap.asc805.main

_base_input := {
	"case_id": "TEST-ASC805-BASE",
	"as_of_date": "2026-07-01",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"shared_context": {
		"entity": {"entity_is_pbe": "YES"},
		"transaction": {"entities_under_common_control": "NO"},
		"cohorts": {},
	},
	"facts": {
		"header": {
			"transaction_id": "TXN-805-001",
			"transaction_date_iso": "2026-07-01",
			"policy_effective_asu_2025_03": "YES",
			"elects_short_term_acquired_lease_policy": "NO",
			"has_acquisition_deferred_tax_impact": "YES",
			"triggers_asc810_consolidation_entry": "YES",
			"meets_sec_reg_sx_rule_3_05_significance": "NO",
			"has_measurement_period_adjustment_event": "NO",
		},
		"scope_business": {
			"acquirer_obtains_control_over_target": "YES",
			"entities_under_common_control_transfer": "NO",
			"is_joint_venture_formation_entity": "NO",
			"is_not_for_profit_combination": "NO",
			"substantially_all_gross_fv_in_single_asset": "NO",
			"substantially_all_gross_fv_in_similar_asset_group": "NO",
			"group_mixes_tangible_and_intangible_assets": "NO",
			"group_mixes_different_major_intangible_classes": "NO",
			"group_mixes_financial_and_nonfinancial_assets": "NO",
			"group_assets_have_significantly_different_risk_profiles": "NO",
			"acquired_set_has_inputs": "YES",
			"acquired_set_has_outputs": "YES",
			"has_organized_workforce_performing_critical_process": "YES",
			"has_unique_or_scarce_or_costly_to_replace_process": "NO",
			"has_acquired_contract_continuing_revenue_production": "NO",
			"no_outputs_inputs_convertible_to_outputs_by_workforce": "NO",
		},
		"acquirer": {
			"legal_acquiree_is_vie": "NO",
			"acquirer_is_vie_primary_beneficiary": "NO",
			"transaction_effected_primarily_by_exchanging_equity": "NO",
			"legal_acquiree_former_owners_hold_majority_voting_rights": "NO",
			"legal_acquiree_controls_combined_board_or_senior_mgmt": "NO",
			"legal_acquirer_is_nonoperating_shell_or_spac": "NO",
		},
		"consideration": {
			"has_acquisition_related_transaction_costs": "YES",
			"has_preexisting_relationship_settled_at_close": "NO",
			"has_contingent_consideration_earnout": "NO",
			"earnout_automatically_forfeited_upon_employment_termination": "NO",
			"earnout_settled_in_cash_or_variable_share_quantity": "NO",
			"has_replacement_share_based_awards": "NO",
			"acquirer_obligated_to_replace_acquiree_awards": "NO",
			"replacement_award_has_pre_combination_service_portion": "NO",
			"replacement_award_fv_exceeds_acquiree_award_fv": "NO",
		},
		"recognition": {
			"intangible_arises_from_contractual_or_legal_rights": "YES",
			"intangible_is_capable_of_separation_or_transfer": "YES",
			"candidate_item_is_assembled_workforce": "NO",
			"is_step_acquisition_with_previously_held_equity": "NO",
			"net_identifiable_assets_exceed_consideration_transferred": "NO",
			"mandatory_bargain_purchase_reassessment_completed": "NO",
			"has_acquired_leases": "NO",
			"acquired_lease_role": "NONE",
			"acquired_lease_modified_at_acquisition": "NO",
			"acquired_lease_remaining_term_12m_or_less": "NO",
			"acquired_lease_has_off_market_terms": "NO",
			"has_acquired_customer_revenue_contracts": "NO",
			"elects_asu_2021_08_aggregate_modifications_expedient": "NO",
			"elects_asu_2021_08_acquisition_date_ssp_expedient": "NO",
		},
		"measurement_period": {
			"days_elapsed_since_acquisition_date": 0,
			"adjustment_facts_existed_at_acquisition_date": "NO",
			"information_unavailable_at_acquisition_close": "NO",
			"prior_period_error_in_initial_accounting": "NO",
			"acquiree_elects_standalone_pushdown_accounting": "NO",
		},
		"private_entity": {
			"elects_pcc_intangible_accounting_alternative": "NO",
			"elects_pcc_goodwill_amortization_asc350_20": "NO",
			"has_noncompete_agreements_acquired": "NO",
			"has_non_separable_customer_related_intangibles": "NO",
		},
	},
	"evidence_map": [],
	"computed": {},
	"resolved_judgments": {},
}

test_standard_business_combination_goodwill_baseline if {
	res := main.decision with input as _base_input
	res.pipeline_status == "RESOLVED_END_TO_END"
	res.business_definition_status == "BUSINESS_COMBINATION_IN_SCOPE"
	res.accounting_acquirer_status == "STANDARD_ACQUISITION_LEGAL_ACQUIRER_IS_ACQUIRER"
	res.acquisition_costs_expensed == true
	res.goodwill_or_bargain_status == "RECOGNIZE_GOODWILL_RESIDUAL"
	res.intangible_recognition_outcome == "RECOGNIZE_SEPARATE_IDENTIFIABLE_INTANGIBLE"
	res.hooks.asc740_acquisition_dtl.active == true
	res.hooks.asc810_consolidation.active == true
}

test_screen_test_short_circuits_acquisition_method_to_asc805_50 if {
	inp := object.union(_base_input, {
		"facts": {
			"scope_business": {
				"substantially_all_gross_fv_in_single_asset": "YES",
			},
		},
	})
	res := main.decision with input as inp
	pt := main.proof_trace with input as inp
	res.pipeline_status == "ROUTE_ASSET_ACQUISITION_ASC805_50"
	res.screen_test_outcome == "SCREEN_MET_SINGLE_ASSET"
	pt.gates["ASC805-G003"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC805-G006"].status == "EXPLICITLY_PRUNED"
}

test_vie_equity_exchange_asu2025_03_bypasses_primary_beneficiary_to_reverse_acq if {
	inp := object.union(_base_input, {
		"facts": {
			"header": {"policy_effective_asu_2025_03": "YES"},
			"acquirer": {
				"legal_acquiree_is_vie": "YES",
				"acquirer_is_vie_primary_beneficiary": "YES",
				"transaction_effected_primarily_by_exchanging_equity": "YES",
				"legal_acquiree_former_owners_hold_majority_voting_rights": "YES",
			},
		},
	})
	res := main.decision with input as inp
	res.asu_2025_03_vie_override_applied == true
	res.accounting_acquirer_status == "REVERSE_ACQUISITION_LEGAL_ACQUIREE_IS_ACQUIRER"
}

test_earnout_auto_forfeiture_override_first_and_replacement_awards_handoff if {
	inp := object.union(_base_input, {
		"facts": {
			"consideration": {
				"has_contingent_consideration_earnout": "YES",
				"earnout_automatically_forfeited_upon_employment_termination": "YES",
				"earnout_settled_in_cash_or_variable_share_quantity": "YES",
				"has_replacement_share_based_awards": "YES",
				"acquirer_obligated_to_replace_acquiree_awards": "YES",
				"replacement_award_has_pre_combination_service_portion": "YES",
				"replacement_award_fv_exceeds_acquiree_award_fv": "YES",
			},
		},
	})
	res := main.decision with input as inp
	res.consideration_earnout_status == "EARNOUT_AUTO_FORFEITURE_100PCT_POST_COMBO_COMPENSATION"
	res.replacement_awards_status == "OBLIGATED_SPLIT_CONSIDERATION_AND_ASC718"
	res.hooks.asc718_replacement_awards.active == true
}

test_acquired_leases_revenue_bargain_and_pcc_validation if {
	inp := object.union(_base_input, {
		"entity_type": "NON_PBE",
		"shared_context": {"entity": {"entity_is_pbe": "NO"}},
		"facts": {
			"header": {"has_measurement_period_adjustment_event": "YES"},
			"recognition": {
				"net_identifiable_assets_exceed_consideration_transferred": "YES",
				"mandatory_bargain_purchase_reassessment_completed": "NO",
				"has_acquired_leases": "YES",
				"acquired_lease_role": "LESSEE",
				"acquired_lease_has_off_market_terms": "YES",
				"has_acquired_customer_revenue_contracts": "YES",
				"elects_asu_2021_08_aggregate_modifications_expedient": "YES",
			},
			"measurement_period": {
				"days_elapsed_since_acquisition_date": 180,
				"adjustment_facts_existed_at_acquisition_date": "YES",
				"information_unavailable_at_acquisition_close": "YES",
			},
			"private_entity": {
				"elects_pcc_intangible_accounting_alternative": "YES",
				"elects_pcc_goodwill_amortization_asc350_20": "NO",
			},
		},
	})
	res := main.decision with input as inp
	res.goodwill_or_bargain_status == "BARGAIN_PURCHASE_REASSESSMENT_REQUIRED"
	res.acquired_leases_status == "RETAIN_CLASSIFICATION_REMEASURE_ACQUIRER_IBR"
	res.acquired_lease_off_market_treatment == "FOLD_INTO_ROU_ASSET"
	res.acquired_revenue_status == "MEASURE_CONTRACT_BALANCES_UNDER_ASC606_ASU2021_08"
	res.measurement_period_status == "ADJUST_GOODWILL_IN_PERIOD_IDENTIFIED_NO_RESTATEMENT"
	res.non_pbe_pcc_status == "PCC_INTANGIBLE_REQUIRES_ASC350_GOODWILL_AMORTIZATION_VIOLATION"
	count(res.policy_violations) == 2
}
