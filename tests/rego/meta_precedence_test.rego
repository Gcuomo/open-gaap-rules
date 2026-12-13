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
