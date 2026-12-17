package usgaap.asc810.main_test

import rego.v1

import data.usgaap.asc810.main

_base_input := {
	"case_id": "ASC810-TEST-BASE",
	"as_of_date": "2026-06-30",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"facts": {
		"header": {
			"consolidation_case_id": "CONS-001",
			"assessment_date_iso": "2026-06-30",
			"entity_legal_form": "CORPORATION",
			"policy_effective_asu_2025_03": "YES",
			"is_initial_consolidation_event": "NO",
			"has_related_party_lease_arrangement_asc842": "NO",
		},
		"scope": {
			"investee_is_legal_entity": "YES",
			"investee_is_employee_benefit_plan": "NO",
			"reporting_entity_is_investment_company_asc946": "NO",
			"investee_is_governmental_entity": "NO",
			"investee_is_money_market_fund": "NO",
			"investee_is_not_for_profit_entity": "NO",
			"qualifies_for_pre_2004_information_unavailable_exception": "NO",
			"investee_meets_asc805_business_definition": "NO",
			"biz_override_entity_participated_significantly_in_design": "NO",
			"biz_override_substantially_all_activities_involve_reporting_entity": "NO",
			"biz_override_entity_provides_over_half_subordinated_support": "NO",
			"biz_override_securitization_asset_backed_or_single_lessee": "NO",
			"elects_non_pbe_common_control_vie_alternative": "NO",
		},
		"vie_qualification": {
			"holds_contractual_or_ownership_variable_interest": "YES",
			"is_decision_maker_or_service_provider": "NO",
			"decision_maker_fee_is_commensurate_and_at_market": "NO",
			"other_interests_including_proportional_cc_related_party_are_insignificant": "NO",
			"equity_investment_at_risk_is_sufficient_for_expected_losses": "YES",
			"equity_group_at_risk_has_power_to_direct_significant_activities": "YES",
			"lp_has_substantive_simple_majority_kickout_or_participating_rights": "NO",
			"equity_group_at_risk_has_obligation_to_absorb_expected_losses": "YES",
			"equity_group_at_risk_has_right_to_receive_expected_residual_returns": "YES",
			"voting_rights_disproportionate_to_economic_obligations_or_returns": "NO",
			"substantially_all_activities_involve_disproportionately_few_voting_party": "NO",
			"holds_equity_method_or_fair_value_investment_if_unconsolidated": "NONE",
		},
		"primary_beneficiary": {
			"has_unilateral_power_over_most_significant_activities": "NO",
			"power_is_shared_requiring_mutual_consent_deadlock": "NO",
			"has_potentially_significant_loss_obligation_or_benefit_right": "NO",
			"related_party_group_under_common_control_meets_pb_collectively": "NO",
			"reporting_entity_most_closely_associated_in_common_control_group": "NO",
			"related_party_de_facto_agent_exists_outside_common_control": "NO",
			"reporting_entity_most_closely_associated_among_de_facto_agents": "NO",
			"specified_assets_are_sole_source_of_payment_for_specified_liabilities_silo": "NO",
			"reporting_entity_is_primary_beneficiary_of_silo": "NO",
		},
		"voting_model": {
			"holds_greater_than_fifty_percent_voting_interest": "YES",
			"noncontrolling_holders_have_substantive_participating_rights": "NO",
			"noncontrolling_holders_have_only_protective_rights": "YES",
			"is_general_partner_of_limited_partnership": "NO",
			"single_limited_partner_holds_over_50pct_substantive_kickout_rights": "NO",
			"single_limited_partner_holds_substantive_participating_rights": "NO",
		},
		"changes_and_deconsolidation": {
			"initial_vie_under_common_control_carryover": "NO",
			"initial_vie_is_a_business_asc805": "NO",
			"initial_vie_business_exchanged_primarily_for_equity_interests": "NO",
			"initial_vie_nonbusiness_fv_differs_from_consideration_and_nci": "NO",
			"parent_ownership_percentage_changed_this_period": "NO",
			"parent_retains_controlling_financial_interest_after_change": "NO",
			"parent_lost_controlling_financial_interest_deconsolidation": "NO",
			"deconsolidation_retains_noncontrolling_equity_interest": "NO",
			"deconsolidation_is_in_scope_of_asc606_customer_contract": "NO",
			"deconsolidation_transfers_nonfinancial_assets_to_noncustomer_asc610_20": "NO",
			"subsidiary_equity_issuance_dilutes_parent_without_control_loss": "NO",
		},
		"private_entity": {
			"common_control_exists_between_reporting_and_legal_entity": "NO",
			"legal_entity_is_not_a_pbe": "NO",
			"common_control_parent_is_not_a_pbe": "NO",
			"reporting_entity_has_direct_or_indirect_voe_controlling_interest": "NO",
			"reporting_entity_is_nfp_or_ebp_excluded_from_pcc_alternative": "NO",
		},
	},
	"evidence_map": [],
	"computed": {},
	"resolved_judgments": {},
}

test_scope_exception_investment_company_asc946 if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/scope/reporting_entity_is_investment_company_asc946", "value": "YES"},
	])
	res := main.decision with input as inp
	res.pipeline_status == "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946"
	res.consolidation_model_applied == "SCOPE_EXCLUDED"
	res.consolidation_required == false
	res.hooks.asc946_investment_company_or_asc842_lease.active == true
}

test_business_scope_exception_short_circuits_vie_to_voe if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/scope/investee_meets_asc805_business_definition", "value": "YES"},
	])
	res := main.decision with input as inp
	res.vie_exception_status == "VIE_EXCEPTION_BUSINESS_SCOPE_ROUTE_VOE"
	res.variable_interest_fee_status == "SHORT_CIRCUITED"
	res.consolidation_model_applied == "VOTING_INTEREST_MODEL"
	res.voting_interest_control_status == "CONSOLIDATE_VOE_CORP_MAJORITY_VOTING"
	res.consolidation_required == true
}

test_decision_maker_fee_exempt_exits_consolidation if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/vie_qualification/is_decision_maker_or_service_provider", "value": "YES"},
		{"op": "replace", "path": "/facts/vie_qualification/decision_maker_fee_is_commensurate_and_at_market", "value": "YES"},
		{"op": "replace", "path": "/facts/vie_qualification/other_interests_including_proportional_cc_related_party_are_insignificant", "value": "YES"},
	])
	res := main.decision with input as inp
	res.variable_interest_fee_status == "DECISION_MAKER_FEE_EXEMPT_NO_VARIABLE_INTEREST"
	res.consolidation_model_applied == "NO_VARIABLE_INTEREST_EXIT"
	res.consolidation_required == false
}

test_vie_insufficient_equity_and_primary_beneficiary if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/vie_qualification/equity_investment_at_risk_is_sufficient_for_expected_losses", "value": "NO"},
		{"op": "replace", "path": "/facts/primary_beneficiary/has_unilateral_power_over_most_significant_activities", "value": "YES"},
		{"op": "replace", "path": "/facts/primary_beneficiary/has_potentially_significant_loss_obligation_or_benefit_right", "value": "YES"},
	])
	res := main.decision with input as inp
	res.vie_qualification_status == "VIE_INSUFFICIENT_EQUITY_AT_RISK"
	res.primary_beneficiary_status == "PRIMARY_BENEFICIARY_CONSOLIDATE_VIE"
	res.consolidation_model_applied == "VIE_MODEL"
	res.consolidation_required == true
}

test_vie_shared_power_deadlock_and_tiebreaker_and_silo if {
	deadlock := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/vie_qualification/equity_investment_at_risk_is_sufficient_for_expected_losses", "value": "NO"},
		{"op": "replace", "path": "/facts/primary_beneficiary/power_is_shared_requiring_mutual_consent_deadlock", "value": "YES"},
		{"op": "replace", "path": "/facts/vie_qualification/holds_equity_method_or_fair_value_investment_if_unconsolidated", "value": "EQUITY_METHOD_ASC323"},
	])
	res_d := main.decision with input as deadlock
	res_d.primary_beneficiary_status == "NO_PRIMARY_BENEFICIARY_SHARED_POWER_DEADLOCK"
	res_d.consolidation_required == false
	res_d.hooks.asc323_or_321_unconsolidated_investment.active == true

	tie := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/vie_qualification/equity_investment_at_risk_is_sufficient_for_expected_losses", "value": "NO"},
		{"op": "replace", "path": "/facts/primary_beneficiary/related_party_group_under_common_control_meets_pb_collectively", "value": "YES"},
		{"op": "replace", "path": "/facts/primary_beneficiary/reporting_entity_most_closely_associated_in_common_control_group", "value": "YES"},
	])
	res_t := main.decision with input as tie
	res_t.related_party_or_silo_status == "CONSOLIDATE_VIE_COMMON_CONTROL_TIEBREAKER"
	res_t.consolidation_required == true

	silo := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/vie_qualification/equity_investment_at_risk_is_sufficient_for_expected_losses", "value": "NO"},
		{"op": "replace", "path": "/facts/primary_beneficiary/specified_assets_are_sole_source_of_payment_for_specified_liabilities_silo", "value": "YES"},
		{"op": "replace", "path": "/facts/primary_beneficiary/reporting_entity_is_primary_beneficiary_of_silo", "value": "YES"},
	])
	res_s := main.decision with input as silo
	res_s.related_party_or_silo_status == "CONSOLIDATE_SILO_DEEMED_SEPARATE_ENTITY"
	res_s.consolidation_required == true
}

test_voe_participating_rights_blocks_and_lp_kickout_consolidates if {
	blocked := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/voting_model/noncontrolling_holders_have_substantive_participating_rights", "value": "YES"},
		{"op": "replace", "path": "/facts/vie_qualification/holds_equity_method_or_fair_value_investment_if_unconsolidated", "value": "EQUITY_METHOD_ASC323"},
	])
	res_b := main.decision with input as blocked
	res_b.voting_interest_control_status == "DO_NOT_CONSOLIDATE_SUBSTANTIVE_PARTICIPATING_RIGHTS"
	res_b.consolidation_required == false
	res_b.hooks.asc323_or_321_unconsolidated_investment.active == true

	lp_kick := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/entity_legal_form", "value": "LIMITED_PARTNERSHIP"},
		{"op": "replace", "path": "/facts/vie_qualification/lp_has_substantive_simple_majority_kickout_or_participating_rights", "value": "YES"},
		{"op": "replace", "path": "/facts/voting_model/single_limited_partner_holds_over_50pct_substantive_kickout_rights", "value": "YES"},
	])
	res_lp := main.decision with input as lp_kick
	res_lp.vie_qualification_status == "VOTING_INTEREST_ENTITY"
	res_lp.voting_interest_control_status == "CONSOLIDATE_VOE_LP_SINGLE_LP_KICKOUT"
	res_lp.consolidation_required == true
}

test_initial_vie_business_asu2025_03_and_ownership_changes_and_deconsolidation if {
	init_biz := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/header/is_initial_consolidation_event", "value": "YES"},
		{"op": "replace", "path": "/facts/vie_qualification/equity_investment_at_risk_is_sufficient_for_expected_losses", "value": "NO"},
		{"op": "replace", "path": "/facts/primary_beneficiary/has_unilateral_power_over_most_significant_activities", "value": "YES"},
		{"op": "replace", "path": "/facts/primary_beneficiary/has_potentially_significant_loss_obligation_or_benefit_right", "value": "YES"},
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/initial_vie_is_a_business_asc805", "value": "YES"},
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/initial_vie_business_exchanged_primarily_for_equity_interests", "value": "YES"},
	])
	res_ib := main.decision with input as init_biz
	res_ib.initial_consolidation_status == "INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805"
	res_ib.hooks.asc805_initial_business_combination.active == true

	apic := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/parent_ownership_percentage_changed_this_period", "value": "YES"},
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/parent_retains_controlling_financial_interest_after_change", "value": "YES"},
	])
	res_a := main.decision with input as apic
	res_a.ownership_change_or_deconsolidation_status == "EQUITY_TRANSACTION_ADJUST_APIC_NO_PNL"

	decon := json.patch(_base_input, [
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/parent_lost_controlling_financial_interest_deconsolidation", "value": "YES"},
		{"op": "replace", "path": "/facts/changes_and_deconsolidation/deconsolidation_transfers_nonfinancial_assets_to_noncustomer_asc610_20", "value": "YES"},
	])
	res_dc := main.decision with input as decon
	res_dc.ownership_change_or_deconsolidation_status == "DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER"
	res_dc.hooks.asc606_or_610_20_deconsolidation.active == true
}

test_non_pbe_common_control_vie_alternative_bypass if {
	inp := json.patch(_base_input, [
		{"op": "replace", "path": "/entity_type", "value": "NON_PBE"},
		{"op": "replace", "path": "/facts/header/has_related_party_lease_arrangement_asc842", "value": "YES"},
		{"op": "replace", "path": "/facts/scope/elects_non_pbe_common_control_vie_alternative", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/common_control_exists_between_reporting_and_legal_entity", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/legal_entity_is_not_a_pbe", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/common_control_parent_is_not_a_pbe", "value": "YES"},
		{"op": "replace", "path": "/facts/private_entity/reporting_entity_has_direct_or_indirect_voe_controlling_interest", "value": "NO"},
		{"op": "replace", "path": "/facts/voting_model/holds_greater_than_fifty_percent_voting_interest", "value": "NO"},
	])
	res := main.decision with input as inp
	res.non_pbe_common_control_vie_status == "NON_PBE_COMMON_CONTROL_VIE_BYPASS_TO_VOE"
	res.variable_interest_fee_status == "SHORT_CIRCUITED"
	res.consolidation_model_applied == "VOTING_INTEREST_MODEL"
	res.consolidation_required == false
	pt := main.proof_trace with input as inp
	pt.root_id == "ASC810-R001"
}
