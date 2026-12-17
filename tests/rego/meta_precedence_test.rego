package usgaap.meta.precedence_test

import rego.v1

import data.usgaap.meta.precedence

test_tier1_common_control_overrides_asc805_10 if {
	res := precedence.decision with input as {
		"shared_context": {
			"entity": {"entity_is_pbe": "NO"},
			"transaction": {"entities_under_common_control": "YES"},
		},
		"event": {"is_acquisition_or_transfer": true, "acquired_set_is_business": "YES"},
		"claiming_topics": ["ASC_805_10", "ASC_805_50"],
	}
	res.tier == 1
	res.status == "RESOLVED"
	res.primary_topic == "ASC_805_50"
	res.rule_code == "TIER1_COMMON_CONTROL_CARRYOVER"
	res.pbe_private_company_elections_eligible == true
}

test_tier1_business_combination_vs_asset_acquisition if {
	bc := precedence.decision with input as {
		"shared_context": {"entity": {"entity_is_pbe": "YES"}, "transaction": {"entities_under_common_control": "NO"}},
		"event": {"is_acquisition_or_transfer": true, "acquired_set_is_business": "YES"},
		"claiming_topics": ["ASC_805_10", "ASC_805_50"],
	}
	bc.primary_topic == "ASC_805_10"
	bc.pbe_private_company_elections_eligible == false

	aa := precedence.decision with input as {
		"shared_context": {"entity": {"entity_is_pbe": "YES"}, "transaction": {"entities_under_common_control": "NO"}},
		"event": {"is_acquisition_or_transfer": true, "acquired_set_is_business": "NO"},
		"claiming_topics": ["ASC_805_10", "ASC_805_50"],
	}
	aa.primary_topic == "ASC_805_50"
	aa.rule_code == "TIER1_ASSET_ACQUISITION"
}

test_tier2_asu_2021_08_and_statutory_exceptions if {
	rev := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "ACQUIRED_CONTRACT_ASSET_OR_LIABILITY"},
		"claiming_topics": ["ASC_805_20", "ASC_606"],
	}
	rev.tier == 2
	rev.status == "RESOLVED_WITH_HANDOFF"
	rev.handoff_type == "SUBROUTINE_DELEGATION"
	rev.callee_topic == "ASC_606"
	"ASU 2021-08" in rev.authority_pointers

	tax := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "ACQUIRED_DEFERRED_TAX"},
		"claiming_topics": ["ASC_805_20", "ASC_740"],
	}
	tax.callee_topic == "ASC_740"

	award := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "REPLACEMENT_SHARE_BASED_AWARD"},
		"claiming_topics": ["ASC_805_20", "ASC_718"],
	}
	award.callee_topic == "ASC_718"

	lease := precedence.decision with input as {
		"event": {},
		"claiming_topics": ["ASC_606", "ASC_842"],
	}
	lease.primary_topic == "ASC_842"
	lease.handoff_type == "CARVE_OUT_RESIDUAL"
}

test_tier3_bifurcation_ssp_delegation_and_debt_equity_waterfall if {
	carve := precedence.decision with input as {
		"event": {"measure_first_other_standard": "ASC_460"},
		"claiming_topics": ["ASC_606", "ASC_460"],
	}
	carve.tier == 3
	carve.handoff_type == "CARVE_OUT_RESIDUAL"
	carve.primary_topic == "ASC_460"
	carve.callee_topic == "ASC_606"

	ssp := precedence.decision with input as {
		"event": {"requires_ssp_allocation_subroutine": true},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	ssp.tier == 3
	ssp.handoff_type == "SUBROUTINE_DELEGATION"
	ssp.callee_topic == "ASC_606"
	ssp.callee_port == "step4_allocation.decision"

	wf := precedence.decision with input as {
		"event": {"is_freestanding_financial_instrument": true},
		"claiming_topics": ["ASC_480", "ASC_815_40", "ASC_470", "ASC_505"],
	}
	wf.tier == 3
	wf.primary_topic == "ASC_480"
}

test_tier4_asu_2025_07_temporal_lifecycle_and_cecl_handoff if {
	pre := precedence.decision with input as {
		"shared_context": {"transaction": {"contains_noncash_equity_consideration": "YES"}},
		"event": {"unconditional_right": "NO"},
		"claiming_topics": ["ASC_606", "ASC_815"],
	}
	pre.tier == 4
	pre.status == "RESOLVED"
	pre.primary_topic == "ASC_606"
	"ASU 2025-07" in pre.authority_pointers

	post := precedence.decision with input as {
		"shared_context": {"transaction": {"contains_noncash_equity_consideration": "YES"}},
		"event": {"unconditional_right": "YES", "post_vesting_target_topic": "ASC_321"},
		"claiming_topics": ["ASC_606", "ASC_321"],
	}
	post.tier == 4
	post.status == "RESOLVED_WITH_HANDOFF"
	post.handoff_type == "TEMPORAL_LIFECYCLE_HANDOFF"
	post.callee_topic == "ASC_321"

	cecl := precedence.decision with input as {
		"event": {"unconditional_right": "YES"},
		"claiming_topics": ["ASC_606", "ASC_326"],
	}
	cecl.tier == 4
	cecl.handoff_type == "TEMPORAL_LIFECYCLE_HANDOFF"
	cecl.callee_topic == "ASC_326"
}

test_safety_valve_meta_h001_on_unresolved_multi_topic_collision if {
	res := precedence.decision with input as {
		"event": {},
		"claiming_topics": ["ASC_350", "ASC_730"],
	}
	res.status == "COLLISION_UNRESOLVED"
	res.handoff_id == "META-H001"
	res.rule_code == "SCOPE_COLLISION_JUDGMENT"
}

test_live_asc842_to_asc606_wave2_ports_and_predominance_meta_h001 if {
	# 1. Lessor 15-38 SSP delegation port
	ssp := precedence.decision with input as {
		"event": {"federated_port": "allocate_lessor_components_ssp"},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	ssp.status == "RESOLVED_WITH_HANDOFF"
	ssp.handoff_type == "SUBROUTINE_DELEGATION"
	ssp.callee_topic == "ASC_606"
	ssp.callee_port == "step4_allocation.decision"
	"ASC 842-10-15-38" in ssp.authority_pointers

	# 2. Lessor 15-42A/42B predominance -> YES (ASC 606), NO (ASC 842), UNCLEAR (META-H001)
	p_yes := precedence.decision with input as {
		"event": {
			"federated_port": "route_combined_operating_predominance",
			"nonlease_component_is_predominant": "YES",
		},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	p_yes.primary_topic == "ASC_606"
	p_yes.handoff_type == "UNIT_OF_ACCOUNT_COMBINATION"

	p_no := precedence.decision with input as {
		"event": {
			"federated_port": "route_combined_operating_predominance",
			"nonlease_component_is_predominant": "NO",
		},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	p_no.status == "RESOLVED"
	p_no.primary_topic == "ASC_842"

	p_unclear := precedence.decision with input as {
		"event": {
			"federated_port": "route_combined_operating_predominance",
			"nonlease_component_is_predominant": "UNCLEAR",
		},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	p_unclear.status == "COLLISION_UNRESOLVED"
	p_unclear.handoff_id == "META-H001"

	# 3. Sale-Leaseback 842-40-25-1 control transfer delegation
	slb := precedence.decision with input as {
		"event": {"federated_port": "evaluate_sale_leaseback_control"},
		"claiming_topics": ["ASC_842", "ASC_606"],
	}
	slb.status == "RESOLVED_WITH_HANDOFF"
	slb.handoff_type == "SUBROUTINE_DELEGATION"
	slb.callee_topic == "ASC_606"
	slb.callee_port == "pipeline.decision"
	"ASC 842-40-25-1" in slb.authority_pointers
}

test_asc718_standalone_dual_customer_and_asc805_replacement_routes if {
	# 1. Standalone ASC 718 routing via equity/share-indexed goods or services predicate
	standalone := precedence.decision with input as {
		"event": {"involves_equity_or_share_indexed_for_goods_or_services": true},
		"claiming_topics": ["ASC_718"],
	}
	standalone.tier == 2
	standalone.status == "RESOLVED"
	standalone.primary_topic == "ASC_718"
	standalone.handoff_type == null
	standalone.rule_code == "TIER2_ASC718_SHARE_BASED_PAYMENT_SCOPE"
	"ASC 718-10-15-3" in standalone.authority_pointers

	# 2. Bidirectional dual-topic customer warrant: ASC 718 measurement -> ASC 606 revenue reduction
	cust_from_718 := precedence.decision with input as {
		"event": {
			"involves_equity_or_share_indexed_for_goods_or_services": true,
			"is_share_based_award_to_customer": true,
		},
		"claiming_topics": ["ASC_718", "ASC_606"],
	}
	cust_from_718.tier == 2
	cust_from_718.status == "RESOLVED_WITH_HANDOFF"
	cust_from_718.primary_topic == "ASC_718"
	cust_from_718.callee_topic == "ASC_606"
	cust_from_718.callee_port == "customer_consideration_reduction.decision"
	cust_from_718.handoff_type == "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION"
	"ASU 2025-04" in cust_from_718.authority_pointers

	# 3. Reverse direction: ASC 606 delegates customer share-based award measurement to ASC 718
	cust_from_606 := precedence.decision with input as {
		"event": {"federated_port": "measure_customer_share_based_award"},
		"claiming_topics": ["ASC_606", "ASC_718"],
	}
	cust_from_606.tier == 2
	cust_from_606.status == "RESOLVED_WITH_HANDOFF"
	cust_from_606.primary_topic == "ASC_606"
	cust_from_606.callee_topic == "ASC_718"
	cust_from_606.callee_port == "main.decision"
	cust_from_606.handoff_type == "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION"

	# 4. Live M&A replacement award handoff (ASC 718 -> ASC 805)
	ma_handoff := precedence.decision with input as {
		"event": {"is_replacement_award_in_business_combination": true},
		"claiming_topics": ["ASC_718", "ASC_805"],
	}
	ma_handoff.tier == 2
	ma_handoff.status == "RESOLVED_WITH_HANDOFF"
	ma_handoff.primary_topic == "ASC_718"
	ma_handoff.callee_topic == "ASC_805"
	ma_handoff.callee_port == "main.decision"
	ma_handoff.handoff_type == "SUBROUTINE_DELEGATION"
}

test_asc805_standalone_carveouts_and_live_three_topic_handoffs if {
	# 1. Standalone ASC 805 business combination
	bc := precedence.decision with input as {
		"shared_context": {"transaction": {"entities_under_common_control": "NO"}},
		"event": {"is_acquisition_or_transfer": true, "acquired_set_is_business": "YES"},
		"claiming_topics": ["ASC_805"],
	}
	bc.tier == 1
	bc.status == "RESOLVED"
	bc.primary_topic == "ASC_805"
	bc.rule_code == "TIER1_BUSINESS_COMBINATION"

	# 2. Asset acquisition carve-out -> ASC 805-50
	asset_acq := precedence.decision with input as {
		"shared_context": {"transaction": {"entities_under_common_control": "NO"}},
		"event": {"is_acquisition_or_transfer": true, "acquired_set_is_business": "NO"},
		"claiming_topics": ["ASC_805", "ASC_805_50"],
	}
	asset_acq.tier == 1
	asset_acq.primary_topic == "ASC_805_50"
	asset_acq.rule_code == "TIER1_ASSET_ACQUISITION"

	# 3. JV formation carve-out -> ASC 805-60 (ASU 2023-05)
	jv := precedence.decision with input as {
		"event": {"is_joint_venture_formation": true},
		"claiming_topics": ["ASC_805", "ASC_805_60"],
	}
	jv.tier == 1
	jv.primary_topic == "ASC_805_60"
	"ASU 2023-05" in jv.authority_pointers

	# 4. Live ASC 805 -> ASC 718 replacement share-based awards
	rep := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "REPLACEMENT_SHARE_BASED_AWARD"},
		"claiming_topics": ["ASC_805", "ASC_718"],
	}
	rep.tier == 2
	rep.status == "RESOLVED_WITH_HANDOFF"
	rep.callee_topic == "ASC_718"
	rep.callee_port == "main.decision"
	rep.handoff_type == "SUBROUTINE_DELEGATION"

	# 5. Live ASC 805 -> ASC 842 acquired leases exception
	leases := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "ACQUIRED_LEASE"},
		"claiming_topics": ["ASC_805", "ASC_842"],
	}
	leases.tier == 2
	leases.status == "RESOLVED_WITH_HANDOFF"
	leases.primary_topic == "ASC_805"
	leases.callee_topic == "ASC_842"
	leases.callee_port == "pipeline.decision"
	leases.rule_code == "TIER2_ASC805_YIELDS_TO_ASC842_ACQUIRED_LEASES"

	# 6. Live ASC 805 -> ASC 606 acquired revenue contracts (ASU 2021-08)
	rev := precedence.decision with input as {
		"event": {"is_acquisition_or_transfer": true, "acquired_item_class": "ACQUIRED_CONTRACT_ASSET_OR_LIABILITY"},
		"claiming_topics": ["ASC_805", "ASC_606"],
	}
	rev.tier == 2
	rev.status == "RESOLVED_WITH_HANDOFF"
	rev.callee_topic == "ASC_606"
	rev.callee_port == "pipeline.decision"
	"ASU 2021-08" in rev.authority_pointers
}

test_asc810_standalone_bidirectional_asc805_and_deconsolidation_routes if {
	# 1. Standalone ASC 810 consolidation / VIE / VOE / ownership change routing
	standalone := precedence.decision with input as {
		"event": {"is_consolidation_or_vie_or_deconsolidation": true},
		"claiming_topics": ["ASC_810"],
	}
	standalone.tier == 2
	standalone.status == "RESOLVED"
	standalone.primary_topic == "ASC_810"
	standalone.rule_code == "TIER2_ASC810_CONSOLIDATION_SCOPE"

	# 2. Live ASC 805 -> ASC 810 control prerequisite handoff
	from_805 := precedence.decision with input as {
		"event": {
			"is_acquisition_or_transfer": true,
			"acquired_item_class": "CONSOLIDATION_CONTROL_PREREQUISITE",
		},
		"claiming_topics": ["ASC_805", "ASC_810"],
	}
	from_805.tier == 2
	from_805.status == "RESOLVED_WITH_HANDOFF"
	from_805.primary_topic == "ASC_805"
	from_805.callee_topic == "ASC_810"
	from_805.callee_port == "main.decision"

	# 3. Live ASC 810 -> ASC 805 initial VIE business consolidation & ASU 2025-03 handoff
	to_805 := precedence.decision with input as {
		"event": {"is_initial_vie_business_consolidation": true},
		"claiming_topics": ["ASC_810", "ASC_805"],
	}
	to_805.tier == 2
	to_805.status == "RESOLVED_WITH_HANDOFF"
	to_805.primary_topic == "ASC_810"
	to_805.callee_topic == "ASC_805"
	to_805.callee_port == "main.decision"
	"ASU 2025-03" in to_805.authority_pointers

	# 4. Live ASC 810 -> ASC 606 deconsolidation customer-contract carve-out
	to_606 := precedence.decision with input as {
		"event": {"deconsolidation_in_scope_of_asc606": true},
		"claiming_topics": ["ASC_810", "ASC_606"],
	}
	to_606.callee_topic == "ASC_606"
	to_606.callee_port == "pipeline.decision"

	# 5. Reserved stubs: ASC 610-20, ASC 323, ASC 321, ASC 946
	to_610 := precedence.decision with input as {
		"event": {"deconsolidation_in_scope_of_asc610_20": true},
		"claiming_topics": ["ASC_810", "ASC_610_20"],
	}
	to_610.callee_topic == "ASC_610_20"

	to_323 := precedence.decision with input as {
		"event": {"federated_port": "equity_method.decision"},
		"claiming_topics": ["ASC_810", "ASC_323"],
	}
	to_323.callee_topic == "ASC_323"

	to_321 := precedence.decision with input as {
		"event": {"federated_port": "equity_security.decision"},
		"claiming_topics": ["ASC_810", "ASC_321"],
	}
	to_321.callee_topic == "ASC_321"

	to_946 := precedence.decision with input as {
		"event": {"federated_port": "investment_company_scope.decision"},
		"claiming_topics": ["ASC_810", "ASC_946"],
	}
	to_946.callee_topic == "ASC_946"
}
