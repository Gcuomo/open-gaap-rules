package usgaap.asc718.main_test

import rego.v1

import data.usgaap.asc718.main

_base_input := {
	"case_id": "TEST-ASC718-BASE",
	"as_of_date": "2026-06-01",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"shared_context": {
		"entity": {"entity_is_pbe": "YES"},
		"transaction": {"entities_under_common_control": "NO"},
		"cohorts": {},
	},
	"facts": {
		"header": {
			"award_id": "AWD-001",
			"award_instrument_type": "RSU",
			"exchange_for_goods_or_services": "YES",
			"policy_effective_asu_2025_04": "YES",
			"is_replacement_award_in_business_combination": "NO",
			"has_tax_deduction_book_tax_difference": "YES",
			"has_dilutive_share_impact": "YES",
			"has_modification_event": "NO",
		},
		"scope": {
			"settled_in_entity_equity_or_indexed_to_share_value": "YES",
			"is_profits_interest_award": "NO",
			"pi_has_substantive_exit_or_equity_distribution_rights": "NO",
			"pi_payout_tied_solely_to_operating_metrics_or_cash_bonus": "NO",
			"freestanding_asc480_mandatory_redemption_scope": "NO",
			"post_vesting_freestanding_derivative_asc815_scope": "NO",
			"counterparty_type": "EMPLOYEE",
			"customer_award_for_distinct_good_or_service": "NO",
			"counterparty_receives_equity_for_financing_or_dividend": "NO",
		},
		"grant_date": {
			"mutual_understanding_of_key_terms": "YES",
			"board_or_authorized_approval_obtained": "YES",
			"remaining_approval_is_perfunctory_only": "NO",
			"grantee_exposed_to_equity_risk_and_rewards": "YES",
			"service_inception_precedes_grant_date": "NO",
			"grant_date_iso": "2026-06-01",
		},
		"classification": {
			"subject_to_asc480_liability_classification": "NO",
			"grantee_holds_cash_settlement_option": "NO",
			"mandatory_cash_settlement_required": "NO",
			"has_repurchase_put_or_call_feature": "NO",
			"repurchase_before_six_months_mature_shares": "NO",
			"repurchase_at_other_than_fair_value": "NO",
			"contingent_cash_settlement_event_probable": "NO",
			"predominantly_fixed_monetary_amount_known_at_inception": "NO",
			"indexed_to_factor_beyond_service_perf_market": "NO",
			"indexation_qualifies_for_currency_exception": "NO",
			"has_net_share_tax_withholding_feature": "YES",
			"tax_withholding_exceeds_max_statutory_rate": "NO",
		},
		"conditions": {
			"has_service_condition": "YES",
			"has_entity_ops_performance_condition": "NO",
			"has_customer_purchase_performance_condition": "NO",
			"has_market_condition": "NO",
			"has_other_vesting_or_exercisability_condition": "NO",
			"performance_condition_achievement_probable": "NO",
			"vesting_schedule_type": "GRADED",
			"elects_straight_line_attribution_for_graded_service": "YES",
			"elects_account_for_forfeitures_as_incurred": "YES",
		},
		"private_entity": {
			"elects_intrinsic_value_for_liabilities": "NO",
			"elects_calculated_value_volatility": "NO",
			"elects_expected_term_practical_expedient": "NO",
			"elects_409a_reasonable_application_expedient": "NO",
		},
		"valuation_inputs": {
			"exogenous_fair_value_per_unit_usd": 42.5,
			"exogenous_intrinsic_value_per_unit_usd": null,
			"exogenous_valuation_model_used": "MARKET_QUOTE",
		},
	},
	"evidence_map": [],
	"computed": {},
	"resolved_judgments": {},
}

test_employee_rsu_service_equity_baseline if {
	res := main.decision with input as _base_input
	res.pipeline_status == "RESOLVED_END_TO_END"
	res.scope_status == "IN_SCOPE_ASC718"
	res.counterparty_routing == "EMPLOYEE_COMPENSATION"
	res.grant_date_status == "GRANT_DATE_ESTABLISHED"
	res.award_classification == "EQUITY_CLASSIFIED"
	res.measurement_basis == "GRANT_DATE_FAIR_VALUE_FIXED"
	res.vesting_condition_taxonomy == "SERVICE_ONLY"
	res.attribution_method == "GRADED_STRAIGHT_LINE_WITH_VESTED_FLOOR"
	res.forfeiture_policy_outcome == "ACCOUNT_FOR_FORFEITURES_AS_INCURRED"
	res.hooks.asc740_tax.active == true
	res.hooks.asc260_eps.active == true
	res.hooks.asc606_customer_consideration.active == false
	res.hooks.asc805_replacement_award.active == false
}

test_immature_share_repurchase_forces_liability_override if {
	inp := object.union(_base_input, {
		"facts": {
			"classification": {
				"has_repurchase_put_or_call_feature": "YES",
				"repurchase_before_six_months_mature_shares": "YES",
			},
		},
	})
	res := main.decision with input as inp
	res.award_classification == "LIABILITY_CLASSIFIED"
	"IMMATURE_SHARE_REPURCHASE_UNDER_6M" in res.liability_triggers
	res.measurement_basis == "FAIR_VALUE_PERIOD_END_REMEASUREMENT"
}

test_other_condition_forces_liability_override_first if {
	inp := object.union(_base_input, {
		"facts": {
			"conditions": {
				"has_other_vesting_or_exercisability_condition": "YES",
			},
		},
	})
	res := main.decision with input as inp
	res.vesting_condition_taxonomy == "OTHER_CONDITION_LIABILITY_OVERRIDE"
	res.award_classification == "LIABILITY_CLASSIFIED"
	"OTHER_VESTING_OR_EXERCISABILITY_CONDITION_OVERRIDE" in res.liability_triggers
}

test_customer_warrant_asu_2025_04_blocks_forfeiture_as_incurred_and_routes_asc606 if {
	inp := object.union(_base_input, {
		"facts": {
			"header": {
				"award_instrument_type": "WARRANT",
				"policy_effective_asu_2025_04": "YES",
			},
			"scope": {
				"counterparty_type": "CUSTOMER",
				"customer_award_for_distinct_good_or_service": "NO",
			},
			"conditions": {
				"has_service_condition": "YES",
				"has_customer_purchase_performance_condition": "YES",
				"performance_condition_achievement_probable": "YES",
				"elects_account_for_forfeitures_as_incurred": "YES",
			},
		},
	})
	res := main.decision with input as inp
	res.counterparty_routing == "CUSTOMER_ASC606_REVENUE_REDUCTION_NO_VC_CONSTRAINT"
	res.vesting_condition_taxonomy == "PERFORMANCE_CONDITION"
	res.attribution_method == "GRADED_ACCELERATED_TRANCHE_MANDATORY"
	res.forfeiture_policy_outcome == "ESTIMATE_FORFEITURES_MANDATORY_ASU_2025_04"
	res.hooks.asc606_customer_consideration.active == true
	res.hooks.asc606_customer_consideration.variable_consideration_constraint_bypassed == true
	count(res.policy_violations) == 1
	count(res.outbound_handoffs) == 1
}

test_profits_interest_asu_2024_01_asc710_short_circuits_downstream if {
	inp := object.union(_base_input, {
		"facts": {
			"header": {"award_instrument_type": "PROFITS_INTEREST"},
			"scope": {
				"is_profits_interest_award": "YES",
				"pi_has_substantive_exit_or_equity_distribution_rights": "NO",
				"pi_payout_tied_solely_to_operating_metrics_or_cash_bonus": "YES",
			},
		},
	})
	res := main.decision with input as inp
	pt := main.proof_trace with input as inp
	res.pipeline_status == "ROUTED_TO_ASC710_CASH_BONUS"
	res.award_classification == "NOT_APPLICABLE"
	pt.gates["ASC718-G003"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC718-G004"].status == "EXPLICITLY_PRUNED"
}

test_type_iii_modification_and_equity_to_liability_reclassification if {
	inp := object.union(_base_input, {
		"facts": {
			"header": {"has_modification_event": "YES"},
			"modifications": {
				"mod_fair_value_unchanged": "NO",
				"mod_vesting_conditions_unchanged": "NO",
				"mod_classification_unchanged": "NO",
				"pre_mod_vesting_probability": "IMPROBABLE",
				"post_mod_vesting_probability": "PROBABLE",
				"pre_mod_classification": "EQUITY",
				"post_mod_classification": "LIABILITY",
				"incremental_fair_value_usd": 125000,
			},
		},
	})
	res := main.decision with input as inp
	res.modification_outcome.scope_exception_status == "MODIFICATION_ACCOUNTING_REQUIRED"
	res.modification_outcome.modification_type == "TYPE_III_IMPROBABLE_TO_PROBABLE"
	res.modification_outcome.cost_basis_rule == "NEW_MODIFICATION_DATE_FV_REPLACES_ORIGINAL"
	res.modification_outcome.reclassification_outcome == "EQUITY_TO_LIABILITY_RECLASSIFICATION"
}

test_non_pbe_intrinsic_value_vs_pbe_violation if {
	non_pbe_inp := object.union(_base_input, {
		"entity_type": "NON_PBE",
		"shared_context": {"entity": {"entity_is_pbe": "NO"}},
		"facts": {
			"classification": {"mandatory_cash_settlement_required": "YES"},
			"private_entity": {"elects_intrinsic_value_for_liabilities": "YES"},
		},
	})
	np := main.decision with input as non_pbe_inp
	np.award_classification == "LIABILITY_CLASSIFIED"
	np.measurement_basis == "INTRINSIC_VALUE_NON_PBE_ELECTION"
	np.non_pbe_status == "NON_PBE_INTRINSIC_VALUE_LIABILITY_ELECTED"
	count(np.policy_violations) == 0

	pbe_bad := object.union(_base_input, {
		"facts": {
			"private_entity": {"elects_intrinsic_value_for_liabilities": "YES"},
		},
	})
	pb := main.decision with input as pbe_bad
	pb.non_pbe_status == "PBE_EXPEDIENTS_INELIGIBLE_VIOLATION"
	count(pb.policy_violations) == 1
}

test_pass2_verified_override_lock_on_grant_date if {
	unclear_inp := object.union(_base_input, {
		"facts": {
			"grant_date": {"mutual_understanding_of_key_terms": "UNCLEAR"},
		},
	})
	blocked := main.decision with input as unclear_inp
	blocked.pipeline_status == "PENDING_JUDGMENT"
	count(blocked.active_judgment_handoffs) == 1

	unverified := object.union(unclear_inp, {
		"resolved_judgments": {
			"asc718_grant_date": {
				"verdict": "GRANT_DATE_ESTABLISHED",
				"verified_gates_passed": false,
			},
		},
	})
	still_blocked := main.decision with input as unverified
	still_blocked.pipeline_status == "PENDING_JUDGMENT"

	verified := object.union(unclear_inp, {
		"resolved_judgments": {
			"asc718_grant_date": {
				"verdict": "GRANT_DATE_ESTABLISHED",
				"verified_gates_passed": true,
			},
		},
	})
	resolved := main.decision with input as verified
	resolved.pipeline_status == "RESOLVED_END_TO_END"
	resolved.grant_date_status == "GRANT_DATE_ESTABLISHED"
}
