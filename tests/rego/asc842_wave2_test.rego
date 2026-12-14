package usgaap.asc842.wave2_test

import rego.v1

import data.usgaap.asc842.pipeline

_base_lessor_lease := {
	"case_id": "ASC842-W2-TEST-001",
	"as_of_date": "2026-04-01",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"shared_context": {
		"entity": {
			"entity_id": "ENT-LESSOR-01",
			"entity_is_pbe": "YES",
			"functional_currency": "USD",
			"reporting_basis": "US_GAAP",
			"industry_classification": "INDUSTRIAL_MANUFACTURING",
			"company_policy_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
		},
		"transaction": {
			"transaction_id": "TXN-W2-001",
			"transaction_date": "2026-04-01",
			"counterparty_is_related_party": "NO",
			"entities_under_common_control": "NO",
			"total_consideration_usd": 500000,
			"contains_noncash_equity_consideration": "NO",
			"involves_identified_physical_asset": "YES",
			"counterparty_entity_id": "CUST-LESSEE-01",
		},
	},
	"facts": {
		"header": {
			"lease_id": "LSE-W2-001",
			"entity_role": "LESSOR",
			"commencement_date": "2026-04-01",
			"asset_under_construction_prior_to_commencement": "NO",
			"is_sale_leaseback_candidate": "NO",
			"is_sublease": "NO",
			"has_modification_or_reassessment": "NO",
		},
		"scope_and_id": {
			"scope_exclusion_intangibles_or_inventory_or_minerals_or_bio": "NO",
			"asset_explicitly_or_implicitly_specified": "YES",
			"supplier_has_alternative_assets_in_pool": "NO",
			"asset_located_at_lessee_premises": "YES",
			"has_right_to_substantially_all_economic_benefits": "YES",
			"has_right_to_direct_use": "YES",
		},
		"components": {
			"has_separate_land_component": "NO",
			"includes_noncomponent_taxes_or_insurance_15_40a": "NO",
		},
		"term_and_rate": {
			"noncancelable_term_months": 60,
			"renewal_option_months": 0,
			"renewal_option_reasonably_certain": "NO",
			"termination_option_reasonably_certain": "NO",
			"purchase_option_exists": "NO",
			"purchase_option_reasonably_certain": "NO",
			"periodic_fixed_payment_usd": 8000,
			"payment_timing": "ARREARS",
			"payments_per_year": 12,
			"elects_short_term_lease_exemption": "NO",
			"rate_implicit_in_lease_readily_determinable": "YES",
			"implicit_rate_pct": 0.06,
		},
		"classification": {
			"transfers_ownership_by_end_of_term": "NO",
			"underlying_asset_fair_value_usd": 460000,
			"remaining_economic_life_months": 120,
			"total_economic_life_months": 120,
		},
		"measurement": {
			"prepaid_lease_payments_usd": 0,
			"lease_incentives_received_usd": 0,
			"initial_direct_costs_usd": 0,
			"has_common_control_leasehold_improvements": "NO",
		},
		"lessor": {
			"lessee_and_rvg_collectibility_probable": "YES",
			"has_predominantly_variable_payments_not_index_rate": "NO",
			"underlying_asset_carrying_amount_usd": 400000,
		},
	},
	"evidence_map": [],
	"computed": {
		"effective_lease_term_months": 60,
		"selected_discount_rate_pct": 0.06,
		"pv_lease_payments_usd": 413804.49,
		"pv_to_fair_value_ratio": 0.8996,
		"lessor_pv_with_third_party_rvg_to_fv_ratio": 0.8996,
		"term_to_economic_life_ratio": 0.50,
		"remaining_life_at_commencement_ratio": 1.0,
		"lessor_net_investment_in_lease_usd": 430000,
		"lessor_day1_selling_profit_loss_usd": 30000,
		"would_recognize_day1_selling_loss": false,
	},
	"resolved_judgments": {},
}

test_lessor_sales_type_direct_financing_and_operating if {
	# Operating when <90% and no 25-2 criteria
	d_op := pipeline.decision with input as _base_lessor_lease
	d_op.lease_classification == "OPERATING_LEASE"
	d_op.balance_metadata_tags.underlying_leased_asset.fx_monetary_class == "NON_MONETARY"

	# Direct Financing when 3rd-party RVG pushes PV >= 90% & collectibility probable
	df_inp := object.union(_base_lessor_lease, {
		"computed": object.union(_base_lessor_lease.computed, {
			"lessor_pv_with_third_party_rvg_to_fv_ratio": 0.94,
		}),
	})
	d_df := pipeline.decision with input as df_inp
	d_df.lease_classification == "DIRECT_FINANCING_LEASE"
	d_df.balance_metadata_tags.net_investment_in_lease.fx_monetary_class == "MONETARY"

	# Sales-Type when ownership transfers (25-2(a))
	st_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"classification": object.union(_base_lessor_lease.facts.classification, {
				"transfers_ownership_by_end_of_term": "YES",
			}),
		}),
	})
	d_st := pipeline.decision with input as st_inp
	d_st.lease_classification == "SALES_TYPE_LEASE"
	d_st.lessor_net_investment_in_lease_usd == 430000
}

test_lessor_asu_2021_05_day1_selling_loss_override if {
	inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"classification": object.union(_base_lessor_lease.facts.classification, {
				"transfers_ownership_by_end_of_term": "YES",
			}),
			"lessor": object.union(_base_lessor_lease.facts.lessor, {
				"has_predominantly_variable_payments_not_index_rate": "YES",
			}),
		}),
		"computed": object.union(_base_lessor_lease.computed, {
			"lessor_day1_selling_profit_loss_usd": -85000,
			"would_recognize_day1_selling_loss": true,
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification == "OPERATING_LEASE"
	d.asu_2021_05_override_applied == true
	"ASU 2021-05" in d.cited_asc_pointers
	"ASC 842-10-25-3A" in d.cited_asc_pointers
}

test_lessor_sales_type_nonprobable_collectibility_deposit_liability if {
	inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"classification": object.union(_base_lessor_lease.facts.classification, {
				"transfers_ownership_by_end_of_term": "YES",
			}),
			"lessor": object.union(_base_lessor_lease.facts.lessor, {
				"lessee_and_rvg_collectibility_probable": "NO",
			}),
		}),
	})
	d := pipeline.decision with input as inp
	d.lease_classification == "SALES_TYPE_LEASE"
	d.lessor_deposit_liability_required == true
	d.stage_statuses.step4_measurement == "DEPOSIT_LIABILITY_842_30_25_3"
	"ASC 842-30-25-3" in d.cited_asc_pointers
}

test_lessor_15_38_and_15_42a_emit_typed_outbound_handoff_envelopes if {
	ssp_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"components": object.union(_base_lessor_lease.facts.components, {
				"total_contract_consideration_usd": 500000,
			}),
			"lessor": object.union(_base_lessor_lease.facts.lessor, {
				"lessor_component_ssp_schedule": [
					{"component_id": "EQ-1", "component_type": "LEASE", "standalone_selling_price_usd": 450000},
					{"component_id": "MNT-1", "component_type": "NON_LEASE_ASC606", "standalone_selling_price_usd": 150000},
				],
			}),
		}),
	})
	d_ssp := pipeline.decision with input as ssp_inp
	d_ssp.pipeline_status == "AWAITING_FEDERATED_HANDOFF"
	count(d_ssp.outbound_handoffs) == 1
	d_ssp.outbound_handoffs[0].callee_port == "allocate_lessor_components_ssp"
	d_ssp.outbound_handoffs[0].authority_pointer == "ASC 842-10-15-38"

	comb_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"lessor": object.union(_base_lessor_lease.facts.lessor, {
				"elects_lessor_combine_operating_components": "YES",
				"nonlease_component_in_asc606_scope": "YES",
				"timing_and_pattern_of_transfer_match": "YES",
				"nonlease_component_is_predominant": "YES",
			}),
		}),
	})
	d_comb := pipeline.decision with input as comb_inp
	d_comb.pipeline_status == "AWAITING_FEDERATED_HANDOFF"
	d_comb.outbound_handoffs[0].callee_port == "route_combined_operating_predominance"
	d_comb.outbound_handoffs[0].authority_pointer == "ASC 842-10-15-42A"
}

test_b006_modifications_separate_contract_and_partial_termination if {
	sep_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"header": object.union(_base_lessor_lease.facts.header, {
				"entity_role": "LESSEE",
				"has_modification_or_reassessment": "YES",
			}),
			"modification": {
				"grants_additional_right_of_use": "YES",
				"price_increase_commensurate_with_standalone_price": "YES",
				"reduces_lease_scope_or_term": "NO",
				"lease_term_or_option_reassessment_triggered": "NO",
			},
		}),
	})
	d_sep := pipeline.decision with input as sep_inp
	d_sep.modification_outcome.effective_status == "SEPARATE_CONTRACT_842_10_25_8"

	pt_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"header": object.union(_base_lessor_lease.facts.header, {
				"entity_role": "LESSEE",
				"has_modification_or_reassessment": "YES",
			}),
			"modification": {
				"grants_additional_right_of_use": "NO",
				"price_increase_commensurate_with_standalone_price": "NO",
				"reduces_lease_scope_or_term": "YES",
				"scope_reduction_ratio_pct": 0.40,
				"lease_term_or_option_reassessment_triggered": "NO",
			},
		}),
		"computed": object.union(_base_lessor_lease.computed, {
			"partial_termination_rou_reduction_usd": 120000,
			"partial_termination_gain_loss_usd": 15000,
		}),
	})
	d_pt := pipeline.decision with input as pt_inp
	d_pt.modification_outcome.effective_status == "PARTIAL_TERMINATION_GAIN_LOSS"
	d_pt.modification_outcome.partial_termination_gain_loss_usd == 15000
}

test_b007_bts_five_triggers_env_indemnity_safe_harbor_and_h023_h024 if {
	# 1. Safe harbor 842-40-55-7 environmental indemnity alone + flash title -> NO control
	safe_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"header": object.union(_base_lessor_lease.facts.header, {
				"entity_role": "LESSEE",
				"asset_under_construction_prior_to_commencement": "YES",
			}),
			"build_to_suit": {
				"construction_phase_status": "IN_CONSTRUCTION",
				"lessee_legally_owns_land_and_improvements": "YES",
				"is_momentary_flash_title_only": "YES",
				"lessee_provides_preexisting_env_indemnity_only": "YES",
				"has_other_unusual_construction_control_rights": "NO",
				"lessee_incurred_construction_costs_usd": 0,
			},
		}),
	})
	d_safe := pipeline.decision with input as safe_inp
	d_safe.bts_outcome.lessee_controls_during_construction == "NO"
	d_safe.bts_outcome.effective_status == "NON_CONTROL_STANDARD_LEASE_ON_COMMENCEMENT"
	"ASC 842-40-55-7" in d_safe.cited_asc_pointers

	# 2. 842-40-55-5(e) ground sublease < 90% improvements life -> Phase 1 CIP + Financing
	bts_e := object.union(safe_inp, {
		"facts": object.union(safe_inp.facts, {
			"build_to_suit": {
				"construction_phase_status": "IN_CONSTRUCTION",
				"lessee_ground_lease_term_incl_renewals_months": 360,
				"pre_build_land_sublease_term_incl_renewals_months": 180,
				"improvements_economic_life_months": 360,
			},
		}),
	})
	d_e := pipeline.decision with input as bts_e
	d_e.pipeline_status == "RESOLVED_END_TO_END"
	d_e.bts_outcome.lessee_controls_during_construction == "YES"
	d_e.bts_outcome.effective_status == "PHASE1_CIP_ASC360_AND_FINANCING_OBLIGATION"
	"55-5(e)_GROUND_SUBLEASE_LESS_THAN_SUB_ALL_LIFE" in d_e.bts_outcome.triggered_bts_criteria
	d_e.balance_metadata_tags.cip_asset.fx_monetary_class == "NON_MONETARY"
	d_e.balance_metadata_tags.bts_financing_obligation.fx_monetary_class == "MONETARY"

	# 3. Non-exhaustive catch-all -> pinned ASC842-H023
	h023_inp := object.union(safe_inp, {
		"facts": object.union(safe_inp.facts, {
			"build_to_suit": {
				"construction_phase_status": "IN_CONSTRUCTION",
				"has_other_unusual_construction_control_rights": "YES",
			},
		}),
	})
	d_h23 := pipeline.decision with input as h023_inp
	d_h23.pipeline_status == "PENDING_JUDGMENT"
	some h1 in d_h23.active_judgment_handoffs
	h1.node_id == "ASC842-H023"

	# 4. 842-40-55-4 lessee-incurred costs with UNCLEAR ownership -> pinned ASC842-H024
	h024_inp := object.union(safe_inp, {
		"facts": object.union(safe_inp.facts, {
			"build_to_suit": {
				"construction_phase_status": "IN_CONSTRUCTION",
				"has_other_unusual_construction_control_rights": "NO",
				"lessee_incurred_construction_costs_usd": 250000,
				"lessee_owns_resulting_improvements": "UNCLEAR",
			},
		}),
	})
	d_h24 := pipeline.decision with input as h024_inp
	d_h24.pipeline_status == "PENDING_JUDGMENT"
	some h2 in d_h24.active_judgment_handoffs
	h2.node_id == "ASC842-H024"
}

test_b007_slb_failed_sale_blockers_and_sublease_underlying_asset if {
	# Real-estate repurchase option ALWAYS fails 842-40-25-3 marketplace availability -> FAILED_SALE_FINANCING
	slb_re := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"header": object.union(_base_lessor_lease.facts.header, {
				"entity_role": "LESSEE",
				"is_sale_leaseback_candidate": "YES",
			}),
			"sale_leaseback": {
				"sale_price_usd": 1000000,
				"asset_fair_value_at_sale_usd": 1000000,
				"has_repurchase_option": "YES",
				"repurchase_option_is_at_fair_value_at_exercise": "YES",
				"alternative_assets_readily_available_in_marketplace": "YES",
				"is_real_estate_underlying_asset": "YES",
			},
		}),
	})
	d_slb := pipeline.decision with input as slb_re
	d_slb.pipeline_status == "RESOLVED_END_TO_END"
	d_slb.sale_leaseback_outcome.effective_status == "FAILED_SALE_FINANCING"
	"SUBSTANTIVE_REPURCHASE_OPTION_842_40_25_3" in d_slb.sale_leaseback_outcome.failed_sale_reasons

	# Sublease classified by reference to underlying asset (842-10-25-1)
	sub_inp := object.union(_base_lessor_lease, {
		"facts": object.union(_base_lessor_lease.facts, {
			"header": object.union(_base_lessor_lease.facts.header, {
				"entity_role": "LESSOR",
				"is_sublease": "YES",
			}),
			"sublease": {
				"head_lease_is_extinguished": "NO",
				"head_lease_was_short_term_exempt": "NO",
				"sublease_underlying_asset_fair_value_usd": 500000,
				"sublease_underlying_asset_remaining_life_months": 120,
			},
		}),
	})
	d_sub := pipeline.decision with input as sub_inp
	d_sub.sublease_outcome.effective_status == "SEPARATE_SUBLEASE_CLASSIFIED_ON_UNDERLYING_ASSET"
	d_sub.sublease_outcome.classification_reference_basis == "UNDERLYING_ASSET"
	d_sub.sublease_outcome.head_lease_accounting_retained == true
}
