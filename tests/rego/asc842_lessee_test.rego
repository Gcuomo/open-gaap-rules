package usgaap.asc842.pipeline_test

import rego.v1

import data.usgaap.asc842.pipeline

_base_operating_lease := {
	"case_id": "ASC842-TEST-OP-001",
	"as_of_date": "2026-01-01",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"shared_context": {
		"entity": {
			"entity_id": "ENT-PBE-01",
			"entity_is_pbe": "YES",
			"functional_currency": "USD",
			"reporting_basis": "US_GAAP",
			"industry_classification": "GENERAL",
			"company_policy_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
		},
		"transaction": {
			"transaction_id": "TXN-LEASE-001",
			"transaction_date": "2026-01-01",
			"counterparty_is_related_party": "NO",
			"entities_under_common_control": "NO",
			"total_consideration_usd": 600000,
			"contains_noncash_equity_consideration": "NO",
			"involves_identified_physical_asset": "YES",
			"counterparty_entity_id": "LESSOR-EXT-01",
		},
	},
	"facts": {
		"header": {
			"lease_id": "LSE-OFFICE-001",
			"entity_role": "LESSEE",
			"commencement_date": "2026-01-01",
			"asset_under_construction_prior_to_commencement": "NO",
			"is_sale_leaseback_candidate": "NO",
			"is_sublease": "NO",
			"has_modification_or_reassessment": "NO",
		},
		"scope_and_id": {
			"scope_exclusion_intangibles_or_inventory_or_minerals_or_bio": "NO",
			"asset_explicitly_or_implicitly_specified": "YES",
			"supplier_has_alternative_assets_in_pool": "NO",
			"estimated_swap_logistics_cost_usd": null,
			"estimated_supplier_swap_benefit_usd": null,
			"asset_located_at_lessee_premises": "NO",
			"has_right_to_substantially_all_economic_benefits": "YES",
			"has_right_to_direct_use": "YES",
			"written_terms_exist_between_common_control_entities": null,
			"elects_common_control_written_terms_expedient": null,
		},
		"components": {
			"has_separate_land_component": "NO",
			"includes_noncomponent_taxes_or_insurance_15_40a": "YES",
			"noncomponent_annual_amount_usd": 12000,
			"lease_component_standalone_price_usd": null,
			"nonlease_component_standalone_price_usd": null,
			"total_contract_consideration_usd": 600000,
			"elects_combine_nonlease_components_this_deal": "NO",
			"distinct_underlying_asset_class_verified": "YES",
		},
		"term_and_rate": {
			"noncancelable_term_months": 60,
			"renewal_option_months": 0,
			"renewal_option_reasonably_certain": "NO",
			"termination_option_months": null,
			"termination_option_reasonably_certain": "NO",
			"purchase_option_exists": "NO",
			"purchase_option_reasonably_certain": "NO",
			"unamortized_leasehold_improvement_usd_at_option_date": null,
			"estimated_relocation_and_downtime_cost_usd": null,
			"termination_penalty_usd": null,
			"exercises_previously_excluded_renewal_option": null,
			"renewal_driven_by_unforeseen_market_shock": null,
			"periodic_fixed_payment_usd": 10000,
			"in_substance_fixed_payment_usd": 0,
			"index_or_rate_variable_payment_usd": 0,
			"usage_based_variable_payment_present": "NO",
			"probable_rvg_payout_usd": 0,
			"purchase_option_exercise_price_usd": null,
			"payment_timing": "ARREARS",
			"payments_per_year": 12,
			"elects_short_term_lease_exemption": "NO",
			"rate_implicit_in_lease_readily_determinable": "NO",
			"implicit_rate_pct": null,
			"collateralized_ibr_pct": 0.06,
			"treasury_risk_free_rate_pct": null,
			"elects_risk_free_discount_rate_this_deal": "NO",
		},
		"classification": {
			"transfers_ownership_by_end_of_term": "NO",
			"underlying_asset_fair_value_usd": 2000000,
			"remaining_economic_life_months": 360,
			"total_economic_life_months": 480,
			"estimated_reconfiguration_cost_usd": 25000,
			"asset_fair_value_at_end_of_term_usd": 1800000,
		},
		"measurement": {
			"prepaid_lease_payments_usd": 10000,
			"lease_incentives_received_usd": 5000,
			"initial_direct_costs_usd": 3000,
			"has_common_control_leasehold_improvements": "NO",
			"remaining_useful_life_to_common_control_group_months": null,
			"leasehold_improvement_cost_usd": null,
		},
	},
	"evidence_map": [],
	"computed": {
		"effective_lease_term_months": 60,
		"selected_discount_rate_pct": 0.06,
		"pv_lease_payments_usd": 517255.61,
		"pv_to_fair_value_ratio": 0.2586,
		"term_to_economic_life_ratio": 0.1667,
		"remaining_life_at_commencement_ratio": 0.75,
		"reconfiguration_to_end_fv_ratio": 0.0139,
		"initial_lease_liability_usd": 517255.61,
		"initial_rou_asset_usd": 525255.61,
	},
	"resolved_judgments": {},
}

test_operating_lease_clean_and_proof_trace_prunes_wave2 if {
	d := pipeline.decision with input as _base_operating_lease
	pt := pipeline.proof_trace with input as _base_operating_lease
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.lease_classification == "OPERATING_LEASE"
	d.selected_discount_rate_source == "COLLATERALIZED_IBR"
	d.initial_lease_liability_usd == 517255.61
	d.initial_rou_asset_usd == 525255.61
	count(d.policy_violations) == 0
	count(d.active_judgment_handoffs) == 0
	d.balance_metadata_tags.rou_asset.fx_monetary_class == "NON_MONETARY"
	d.balance_metadata_tags.lease_liability.fx_monetary_class == "MONETARY"
	pt.branches["ASC842-B006"].status == "EXPLICITLY_PRUNED"
	pt.branches["ASC842-B007"].status == "EXPLICITLY_PRUNED"
}

test_finance_lease_ownership_transfer_25_2a if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"classification": object.union(_base_operating_lease.facts.classification, {
				"transfers_ownership_by_end_of_term": "YES",
			}),
		}),
	})
	d := pipeline.decision with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.lease_classification == "FINANCE_LEASE"
	"25-2(a)_OWNERSHIP_TRANSFER" in d.triggered_finance_criteria
}

test_finance_lease_75pct_economic_life_25_2c if {
	inp := object.union(_base_operating_lease, {
		"computed": object.union(_base_operating_lease.computed, {
			"term_to_economic_life_ratio": 0.80,
			"remaining_life_at_commencement_ratio": 0.60,
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification == "FINANCE_LEASE"
	"25-2(c)_MAJOR_PART_ECONOMIC_LIFE" in d.triggered_finance_criteria
	not d.near_end_exemption_applies
}

test_finance_lease_90pct_fair_value_25_2d if {
	inp := object.union(_base_operating_lease, {
		"computed": object.union(_base_operating_lease.computed, {
			"pv_to_fair_value_ratio": 0.92,
			"remaining_life_at_commencement_ratio": 0.60,
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification == "FINANCE_LEASE"
	"25-2(d)_SUBSTANTIALLY_ALL_FAIR_VALUE" in d.triggered_finance_criteria
}

test_finance_lease_specialized_asset_no_alt_use_25_2e if {
	inp := object.union(_base_operating_lease, {
		"computed": object.union(_base_operating_lease.computed, {
			"reconfiguration_to_end_fv_ratio": 1.25,
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification == "FINANCE_LEASE"
	"25-2(e)_SPECIALIZED_NO_ALTERNATIVE_USE" in d.triggered_finance_criteria
}

test_near_end_of_economic_life_25pct_exempts_c_and_d if {
	inp := object.union(_base_operating_lease, {
		"computed": object.union(_base_operating_lease.computed, {
			"term_to_economic_life_ratio": 0.85,
			"pv_to_fair_value_ratio": 0.95,
			"remaining_life_at_commencement_ratio": 0.20,
		}),
	})
	d := pipeline.decision with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.near_end_exemption_applies == true
	d.lease_classification == "OPERATING_LEASE"
	count(d.triggered_finance_criteria) == 0
}

test_short_term_lease_expedient_prunes_classification if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"noncancelable_term_months": 12,
				"elects_short_term_lease_exemption": "YES",
			}),
		}),
		"computed": object.union(_base_operating_lease.computed, {
			"effective_lease_term_months": 12,
		}),
	})
	d := pipeline.decision with input as inp
	pt := pipeline.proof_trace with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.lease_classification == "SHORT_TERM_EXEMPT"
	d.initial_lease_liability_usd == 0
	d.initial_rou_asset_usd == 0
	pt.branches["ASC842-B004"].status == "EXPLICITLY_PRUNED"
	pt.gates["ASC842-G004"].status == "EXPLICITLY_PRUNED"
}

test_short_term_lease_requires_explicit_no_not_null_purchase_option if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"noncancelable_term_months": 12,
				"elects_short_term_lease_exemption": "YES",
				"purchase_option_exists": null,
				"purchase_option_reasonably_certain": null,
			}),
		}),
		"computed": object.union(_base_operating_lease.computed, {
			"effective_lease_term_months": 12,
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification != "SHORT_TERM_EXEMPT"
	some v in d.policy_violations
	v.violation_code == "INELIGIBLE_SHORT_TERM_LEASE_EXEMPTION"
}

test_purchase_option_exists_unclear_blocks_short_term_exempt if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"noncancelable_term_months": 12,
				"elects_short_term_lease_exemption": "YES",
				"purchase_option_exists": "UNCLEAR",
				"purchase_option_reasonably_certain": "NO",
			}),
		}),
		"computed": object.union(_base_operating_lease.computed, {
			"effective_lease_term_months": 12,
		}),
	})
	d := pipeline.decision with input as inp
	d.stage_statuses.step2_term_and_rate == "AMBIGUOUS_NEEDS_JUDGMENT"
	d.lease_classification != "SHORT_TERM_EXEMPT"
	some h in d.active_judgment_handoffs
	h.node_id == "ASC842-H003"
}

test_no_lease_when_supplier_substitution_is_substantive if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"scope_and_id": object.union(_base_operating_lease.facts.scope_and_id, {
				"supplier_has_alternative_assets_in_pool": "YES",
				"estimated_swap_logistics_cost_usd": 5000,
				"estimated_supplier_swap_benefit_usd": 45000,
				"asset_located_at_lessee_premises": "NO",
			}),
		}),
	})
	d := pipeline.decision with input as inp
	pt := pipeline.proof_trace with input as inp
	d.pipeline_status == "NO_LEASE"
	pt.branches["ASC842-B002"].status == "EXPLICITLY_PRUNED"
	pt.branches["ASC842-B005"].status == "EXPLICITLY_PRUNED"
}

test_private_company_asu2023_01_and_asu2021_09_risk_free if {
	inp := object.union(_base_operating_lease, {
		"entity_type": "NON_PBE",
		"shared_context": {
			"entity": {
				"entity_id": "ENT-PRIV-01",
				"entity_is_pbe": "NO",
				"functional_currency": "USD",
				"reporting_basis": "US_GAAP",
				"industry_classification": "GENERAL",
				"company_policy_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
			},
			"transaction": {
				"transaction_id": "TXN-CC-001",
				"transaction_date": "2026-01-01",
				"counterparty_is_related_party": "YES",
				"entities_under_common_control": "YES",
				"total_consideration_usd": 600000,
				"contains_noncash_equity_consideration": "NO",
				"involves_identified_physical_asset": "YES",
				"counterparty_entity_id": "SISTER-CO-01",
			},
		},
		"facts": object.union(_base_operating_lease.facts, {
			"scope_and_id": object.union(_base_operating_lease.facts.scope_and_id, {
				"written_terms_exist_between_common_control_entities": "YES",
				"elects_common_control_written_terms_expedient": "YES",
			}),
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"treasury_risk_free_rate_pct": 0.0425,
				"elects_risk_free_discount_rate_this_deal": "YES",
			}),
			"measurement": object.union(_base_operating_lease.facts.measurement, {
				"has_common_control_leasehold_improvements": "YES",
				"remaining_useful_life_to_common_control_group_months": 120,
				"leasehold_improvement_cost_usd": 150000,
			}),
		}),
	})
	d := pipeline.decision with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.common_control_written_terms_expedient_applied == true
	d.selected_discount_rate_source == "RISK_FREE_RATE_ASU_2021_09"
	d.selected_discount_rate_pct == 0.0425
	d.common_control_lhi_amortization.applies == true
	d.common_control_lhi_amortization.amortization_period_months == 120
	d.balance_metadata_tags.common_control_leasehold_improvement.fx_monetary_class == "NON_MONETARY"
	count(d.policy_violations) == 0
}

test_pbe_risk_free_rate_rejected_and_falls_back_to_ibr if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"treasury_risk_free_rate_pct": 0.0425,
				"elects_risk_free_discount_rate_this_deal": "YES",
			}),
		}),
	})
	d := pipeline.decision with input as inp
	d.selected_discount_rate_source == "COLLATERALIZED_IBR"
	some v in d.policy_violations
	v.violation_code == "PROHIBITED_PBE_RISK_FREE_DISCOUNT_RATE"
}

test_pbe_common_control_lhi_still_amortizes_over_group_life if {
	inp := object.union(_base_operating_lease, {
		"shared_context": object.union(_base_operating_lease.shared_context, {
			"transaction": object.union(_base_operating_lease.shared_context.transaction, {
				"counterparty_is_related_party": "YES",
				"entities_under_common_control": "YES",
			}),
		}),
		"facts": object.union(_base_operating_lease.facts, {
			"measurement": object.union(_base_operating_lease.facts.measurement, {
				"has_common_control_leasehold_improvements": "YES",
				"remaining_useful_life_to_common_control_group_months": 96,
				"leasehold_improvement_cost_usd": 80000,
			}),
		}),
	})
	d := pipeline.decision with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.common_control_lhi_amortization.applies == true
	d.common_control_lhi_amortization.amortization_period_months == 96
	"ASC 842-20-35-12A" in d.cited_asc_pointers
	count(d.policy_violations) == 0
}

test_wave2_lessor_and_bts_now_execute_live_overlays if {
	inp := object.union(_base_operating_lease, {
		"facts": object.union(_base_operating_lease.facts, {
			"header": object.union(_base_operating_lease.facts.header, {
				"entity_role": "LESSOR",
				"asset_under_construction_prior_to_commencement": "NO",
			}),
			"lessor": {
				"lessee_and_rvg_collectibility_probable": "YES",
				"has_predominantly_variable_payments_not_index_rate": "NO",
			},
		}),
	})
	d := pipeline.decision with input as inp
	d.pipeline_status == "RESOLVED_END_TO_END"
	d.entity_role == "LESSOR"
	d.lease_classification == "OPERATING_LEASE"
	d.balance_metadata_tags.underlying_leased_asset.fx_monetary_class == "NON_MONETARY"
}

test_pass2_verified_lock_enforced_on_ambiguous_renewal_option if {
	base_no_comp := object.remove(_base_operating_lease, ["computed"])
	ambig := object.union(base_no_comp, {
		"facts": object.union(_base_operating_lease.facts, {
			"term_and_rate": object.union(_base_operating_lease.facts.term_and_rate, {
				"renewal_option_months": 36,
				"renewal_option_reasonably_certain": "UNCLEAR",
			}),
		}),
		"computed": object.remove(_base_operating_lease.computed, ["effective_lease_term_months"]),
	})
	d1 := pipeline.decision with input as ambig
	d1.pipeline_status == "PENDING_JUDGMENT"
	some h in d1.active_judgment_handoffs
	h.gate == "asc842_lease_term"

	unverified := object.union(ambig, {
		"resolved_judgments": {
			"asc842_lease_term": {
				"verdict": "INCLUDE_RENEWAL_OPTION",
				"verified_gates_passed": false,
			},
		},
	})
	d2 := pipeline.decision with input as unverified
	d2.pipeline_status == "PENDING_JUDGMENT"

	verified := object.union(ambig, {
		"resolved_judgments": {
			"asc842_lease_term": {
				"verdict": "INCLUDE_RENEWAL_OPTION",
				"verified_gates_passed": true,
				"memo_id": "MEMO-842-TERM-01",
			},
		},
	})
	d3 := pipeline.decision with input as verified
	d3.pipeline_status == "RESOLVED_END_TO_END"
	d3.effective_lease_term_months == 96
}
