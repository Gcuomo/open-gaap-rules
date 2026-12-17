package usgaap.asc350.main_test

import rego.v1

import data.usgaap.asc350.main

_base_input := {
	"case_id": "ASC350-TEST-BASE",
	"as_of_date": "2026-06-30",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"facts": {
		"header": {
			"asset_case_id": "ASSET-001",
			"assessment_date_iso": "2026-06-30",
			"policy_effective_asu_2025_06": "NO",
			"originated_from_business_combination_asc805": "NO",
			"has_intangible_book_tax_basis_difference": "NO",
			"asset_subtopic_candidate": "GOODWILL_350_20",
		},
		"scope": {
			"has_substantive_plan_to_market_software_externally": "NO",
			"software_is_rd_pilot_or_lacks_alternative_future_use": "NO",
			"is_cloud_computing_hosting_arrangement": "NO",
			"is_acquired_or_recognized_goodwill": "NO",
		},
		"goodwill": {
			"annual_goodwill_testing_date_reached": "YES",
			"interim_goodwill_triggering_event_occurred": "NO",
			"elects_qualitative_step0_assessment": "YES",
			"step0_more_likely_than_not_impaired": "NO",
			"reporting_unit_carrying_amount_exceeds_fair_value": "NO",
			"impairment_excess_exceeds_reporting_unit_goodwill_balance": "NO",
			"reporting_unit_has_zero_or_negative_carrying_amount": "NO",
			"prior_goodwill_impairment_reversal_requested": "NO",
			"partial_reporting_unit_disposal_occurred": "NO",
			"reporting_unit_identified_at_operating_segment_or_below": "YES",
		},
		"general_intangibles": {
			"no_foreseeable_limit_on_cash_flow_generation": "NO",
			"renewable_or_extendable_without_substantial_cost_or_mod": "NO",
			"third_party_commitment_to_purchase_at_end_of_life": "NO",
			"active_market_for_residual_value_exists": "NO",
			"consumption_pattern_reliably_determinable": "NO",
			"indefinite_intangible_annual_or_interim_test_triggered": "NO",
			"indefinite_intangible_step0_mltn_impaired": "NO",
			"indefinite_intangible_carrying_exceeds_fair_value": "NO",
			"indefinite_intangible_reversal_requested": "NO",
			"indefinite_intangible_reclassified_to_finite_lived": "NO",
			"finite_intangible_triggers_recoverability_indicator": "NO",
		},
		"internal_use_software": {
			"cca_right_to_take_possession_without_significant_penalty": "NO",
			"cca_feasible_to_run_on_own_or_third_party_hardware": "NO",
			"cca_incurs_implementation_costs": "NO",
			"is_website_development_initiative": "NO",
			"legacy_software_project_stage": "NOT_APPLICABLE",
			"management_authorized_and_committed_to_funding": "NO",
			"probable_project_completed_for_intended_use": "NO",
			"has_novel_or_unproven_functionality_unresolved": "NO",
			"significant_performance_requirements_unidentified_or_revising": "NO",
			"incurs_direct_coding_configuration_or_testing_costs": "NO",
			"incurs_external_third_party_vendor_development_fees": "NO",
			"incurs_automated_data_conversion_software_costs": "NO",
			"incurs_training_manual_conversion_ga_or_maintenance_costs": "NO",
			"software_substantially_complete_and_ready_for_use": "NO",
			"post_go_live_upgrade_adds_additional_functionality": "NO",
			"probable_completion_ceased_mid_project": "NO",
			"software_marketed_externally_after_internal_use_commenced": "NO",
		},
		"crypto_assets": {
			"crypto_meets_intangible_asset_definition": "NO",
			"crypto_confers_no_enforceable_rights_to_underlying_assets": "NO",
			"crypto_resides_on_distributed_ledger_or_blockchain": "NO",
			"crypto_secured_through_cryptography": "NO",
			"crypto_asset_is_fungible": "NO",
			"crypto_not_created_or_issued_by_entity_or_related_party": "NO",
			"crypto_fair_value_changes_tracked_separately_in_net_income": "NO",
		},
		"private_entity": {
			"elects_pcc_goodwill_straight_line_amortization_10yr": "NO",
			"pcc_amortization_period_ten_years_or_less": "YES",
			"elects_pcc_entity_level_impairment_testing": "NO",
			"elects_pcc_triggering_event_only_testing": "NO",
			"elects_asu_2021_03_period_end_trigger_evaluation": "NO",
			"paired_with_asc805_pcc_intangible_alternative": "NO",
		},
	},
	"evidence_map": [],
	"computed": {},
	"resolved_judgments": {},
}

test_goodwill_step0_qualitative_pass if {
	res := main.decision with input as _base_input
	res.pipeline_status == "RESOLVED_END_TO_END"
	res.scope_subtopic_status == "ROUTE_GOODWILL_350_20"
	res.goodwill_trigger_step0_status == "STEP0_QUALITATIVE_PASSED_NO_QUANT_TEST"
	res.goodwill_quantitative_status == "SHORT_CIRCUITED"
	res.non_pbe_goodwill_status == "PBE_NOT_ELIGIBLE"
}

test_goodwill_quantitative_impairment_capped if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/goodwill/elects_qualitative_step0_assessment", "value": "NO"},
		{"op": "replace", "path": "/facts/goodwill/reporting_unit_carrying_amount_exceeds_fair_value", "value": "YES"},
		{"op": "replace", "path": "/facts/goodwill/impairment_excess_exceeds_reporting_unit_goodwill_balance", "value": "YES"},
	])
	res := main.decision with input as inp
	res.goodwill_trigger_step0_status == "PROCEED_TO_QUANTITATIVE_IMPAIRMENT_TEST"
	res.goodwill_quantitative_status == "RECOGNIZE_GOODWILL_IMPAIRMENT_CAPPED_AT_BALANCE"
}

test_goodwill_impairment_reversal_prohibited if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/goodwill/elects_qualitative_step0_assessment", "value": "NO"},
		{"op": "replace", "path": "/facts/goodwill/prior_goodwill_impairment_reversal_requested", "value": "YES"},
	])
	res := main.decision with input as inp
	res.goodwill_quantitative_status == "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION"
	"GOODWILL_IMPAIRMENT_REVERSAL_PROHIBITED" in res.policy_violations
}

test_intangible_indefinite_reclass_to_asc360 if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "GENERAL_INTANGIBLE_350_30"},
		{"op": "replace", "path": "/facts/general_intangibles/no_foreseeable_limit_on_cash_flow_generation", "value": "YES"},
		{"op": "replace", "path": "/facts/general_intangibles/renewable_or_extendable_without_substantial_cost_or_mod", "value": "YES"},
		{"op": "replace", "path": "/facts/general_intangibles/indefinite_intangible_carrying_exceeds_fair_value", "value": "YES"},
		{"op": "replace", "path": "/facts/general_intangibles/indefinite_intangible_reclassified_to_finite_lived", "value": "YES"},
	])
	res := main.decision with input as inp
	res.general_intangible_useful_life_status == "INDEFINITE_LIVED_NO_AMORTIZATION"
	res.general_intangible_impairment_status == "RECLASSIFY_TO_FINITE_LIVED_AND_HANDOFF_ASC360"
	res.pre_reclass_impairment_loss_recognized == true
	res.hooks.asc360_long_lived_impairment.active == true
}

test_ius_asu2025_06_novel_functionality_blocks_capitalization if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "INTERNAL_USE_SOFTWARE_350_40"},
		{"op": "replace", "path": "/facts/header/policy_effective_asu_2025_06", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/management_authorized_and_committed_to_funding", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/probable_project_completed_for_intended_use", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/has_novel_or_unproven_functionality_unresolved", "value": "YES"},
	])
	res := main.decision with input as inp
	res.asu_2025_06_active == true
	res.software_capitalization_gate_status == "EXPENSE_BLOCKED_NOVEL_FUNCTIONALITY_UNCERTAINTY"
}

test_ius_asu2025_06_website_absorbed_into_350_40 if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "WEBSITE_DEVELOPMENT_350_50"},
		{"op": "replace", "path": "/facts/header/policy_effective_asu_2025_06", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/is_website_development_initiative", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/management_authorized_and_committed_to_funding", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/probable_project_completed_for_intended_use", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/incurs_direct_coding_configuration_or_testing_costs", "value": "YES"},
	])
	res := main.decision with input as inp
	res.scope_subtopic_status == "ROUTE_INTERNAL_USE_SOFTWARE_350_40"
	res.software_capitalization_gate_status == "ASU2025_06_CAPITALIZE_WEBSITE_ABSORBED_350_40"
	res.software_cost_eligibility_status == "CAPITALIZE_ELIGIBLE_DEV_COSTS_EXPENSE_INELIGIBLE"
}

test_cca_hosting_service_vs_license if {
	hosting := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "INTERNAL_USE_SOFTWARE_350_40"},
		{"op": "replace", "path": "/facts/scope/is_cloud_computing_hosting_arrangement", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/cca_right_to_take_possession_without_significant_penalty", "value": "NO"},
		{"op": "replace", "path": "/facts/internal_use_software/cca_incurs_implementation_costs", "value": "YES"},
	])
	res_h := main.decision with input as hosting
	res_h.cca_scoping_status == "CCA_HOSTING_SERVICE_DEFER_IMPLEMENTATION_350_40"

	lic := json.patch(hosting, [
		{"op": "replace", "path": "/facts/internal_use_software/cca_right_to_take_possession_without_significant_penalty", "value": "YES"},
		{"op": "replace", "path": "/facts/internal_use_software/cca_feasible_to_run_on_own_or_third_party_hardware", "value": "YES"},
	])
	res_l := main.decision with input as lic
	res_l.cca_scoping_status == "CCA_SOFTWARE_LICENSE_350_40"
}

test_software_carveouts_985_20_and_730 if {
	ext := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "INTERNAL_USE_SOFTWARE_350_40"},
		{"op": "replace", "path": "/facts/scope/has_substantive_plan_to_market_software_externally", "value": "YES"},
	])
	res_ext := main.decision with input as ext
	res_ext.pipeline_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
	res_ext.hooks.asc985_20_external_software.active == true

	rd := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "INTERNAL_USE_SOFTWARE_350_40"},
		{"op": "replace", "path": "/facts/scope/software_is_rd_pilot_or_lacks_alternative_future_use", "value": "YES"},
	])
	res_rd := main.decision with input as rd
	res_rd.pipeline_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
	res_rd.hooks.asc730_rd_software.active == true
}

test_crypto_asc350_60_in_scope_vs_fallback if {
	in_scope := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/asset_subtopic_candidate", "value": "CRYPTO_ASSET_350_60"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_meets_intangible_asset_definition", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_confers_no_enforceable_rights_to_underlying_assets", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_resides_on_distributed_ledger_or_blockchain", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_secured_through_cryptography", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_asset_is_fungible", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_not_created_or_issued_by_entity_or_related_party", "value": "YES"},
		{"op": "replace", "path": "/facts/crypto_assets/crypto_fair_value_changes_tracked_separately_in_net_income", "value": "YES"},
	])
	res_in := main.decision with input as in_scope
	res_in.crypto_scope_status == "IN_SCOPE_ASC350_60_MANDATORY_FVNI"
	res_in.crypto_fvni_separate_presentation_ready == true
	res_in.general_intangible_useful_life_status == "SHORT_CIRCUITED"

	fallback := json.patch(in_scope, [
		{"op": "replace", "path": "/facts/crypto_assets/crypto_asset_is_fungible", "value": "NO"},
	])
	res_fb := main.decision with input as fallback
	res_fb.crypto_scope_status == "FALLBACK_ASC350_30_COST_LESS_IMPAIRMENT"
	res_fb.general_intangible_useful_life_status != "SHORT_CIRCUITED"
}

test_non_pbe_pcc_goodwill_and_asu2021_03 if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/entity_type", "value": "NON_PBE"},
		{"op": "replace", "path": "/facts/header/originated_from_business_combination_asc805", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/elects_pcc_goodwill_straight_line_amortization_10yr", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/pcc_amortization_period_ten_years_or_less", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/elects_pcc_entity_level_impairment_testing", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/elects_pcc_triggering_event_only_testing", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/elects_asu_2021_03_period_end_trigger_evaluation", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/paired_with_asc805_pcc_intangible_alternative", "value": "YES"},
	])
	res := main.decision with input as inp
	res.non_pbe_goodwill_status == "NON_PBE_PCC_GOODWILL_ALTERNATIVES_APPLIED"
	res.hooks.asc805_goodwill_and_pcc_pairing.active == true
	pt := main.proof_trace with input as inp
	pt.root_id == "ASC350-R001"
	"ASC350-H001" in pt.active_handoff_ids
}
