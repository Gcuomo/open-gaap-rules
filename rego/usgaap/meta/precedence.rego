package usgaap.meta.precedence

import rego.v1

# ---------------------------------------------------------------------------
# 4-Tier Statutory Collision Router for Federated U.S. GAAP Engines (Wave B)
# Bare bibliographic pointers only (METADATA_POINTER_ONLY); zero prose.
# ---------------------------------------------------------------------------

_shared_entity := object.get(object.get(input, "shared_context", {}), "entity", {})

_shared_txn := object.get(object.get(input, "shared_context", {}), "transaction", {})

_event := object.get(input, "event", {})

_claims := {t | some t in object.get(input, "claiming_topics", [])}

_entity_is_pbe := object.get(_shared_entity, "entity_is_pbe", "YES")

pbe_private_company_elections_eligible := true if {
	_entity_is_pbe == "NO"
} else := false

# ---------------------------------------------------------------------------
# Tier 1: Event & Entity Boundary (Common Control vs. Acquisition)
# ---------------------------------------------------------------------------

_tier1_resolution := {
	"tier": 1,
	"status": "RESOLVED",
	"primary_topic": "ASC_805_50",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 805-50-15-6", "ASC 805-50-30-5"],
	"rule_code": "TIER1_COMMON_CONTROL_CARRYOVER",
} if {
	object.get(_shared_txn, "entities_under_common_control", "NO") == "YES"
	object.get(_event, "is_acquisition_or_transfer", false) == true
} else := {
	"tier": 1,
	"status": "RESOLVED",
	"primary_topic": "ASC_805_60",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASU 2023-05", "ASC 805-60-15-2"],
	"rule_code": "TIER1_JV_FORMATION_ASU2023_05",
} if {
	object.get(_event, "is_joint_venture_formation", false) == true
} else := {
	"tier": 1,
	"status": "RESOLVED",
	"primary_topic": "ASC_805",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 805-10-15-4", "ASC 805-10-55-4"],
	"rule_code": "TIER1_BUSINESS_COMBINATION",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_set_is_business", "NO") == "YES"
	"ASC_805" in _claims
	not "ASC_805_10" in _claims
	not _is_tier2_805_exception
} else := {
	"tier": 1,
	"status": "RESOLVED",
	"primary_topic": "ASC_805_10",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 805-10-15-4", "ASC 805-10-55-4"],
	"rule_code": "TIER1_BUSINESS_COMBINATION",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_set_is_business", "NO") == "YES"
	not _is_tier2_805_exception
} else := {
	"tier": 1,
	"status": "RESOLVED",
	"primary_topic": "ASC_805_50",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 805-50-30-1"],
	"rule_code": "TIER1_ASSET_ACQUISITION",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_set_is_business", "NO") == "NO"
	not _is_tier2_805_exception
}

_is_tier2_805_exception if {
	object.get(_event, "acquired_item_class", "") in {
		"ACQUIRED_CONTRACT_ASSET_OR_LIABILITY",
		"ACQUIRED_DEFERRED_TAX",
		"REPLACEMENT_SHARE_BASED_AWARD",
		"ACQUIRED_LEASE",
		"CONSOLIDATION_CONTROL_PREREQUISITE",
	}
}

_is_tier2_805_exception if {
	object.get(_event, "federated_port", "") == "evaluate_acquired_lease_asc842"
}

_is_ssp_delegation_request if {
	object.get(_event, "requires_ssp_allocation_subroutine", false) == true
}

_is_ssp_delegation_request if {
	object.get(_event, "federated_port", "") == "allocate_lessor_components_ssp"
}

_is_asc805_replacement_hook if {
	object.get(_event, "federated_port", "") == "replacement_award.decision"
}

_is_asc805_replacement_hook if {
	object.get(_event, "is_replacement_award_in_business_combination", false) == true
}

_is_customer_share_based_award if {
	object.get(_event, "federated_port", "") == "customer_consideration_reduction.decision"
}

_is_customer_share_based_award if {
	object.get(_event, "is_share_based_award_to_customer", false) == true
}

_is_customer_share_based_award if {
	"ASC_718" in _claims
	"ASC_606" in _claims
	object.get(_event, "federated_port", "") != "measure_customer_share_based_award"
}

_is_standalone_asc718_award if {
	object.get(_event, "involves_equity_or_share_indexed_for_goods_or_services", false) == true
	not _is_customer_share_based_award
	not _is_asc805_replacement_hook
	not _is_tier2_805_exception
}

_is_asc805_to_asc810_control_prereq if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_item_class", "") == "CONSOLIDATION_CONTROL_PREREQUISITE"
}

_is_asc805_to_asc810_control_prereq if {
	object.get(_event, "federated_port", "") == "consolidation_control.decision"
}

_is_asc810_to_asc805_initial_vie if {
	object.get(_event, "is_initial_vie_business_consolidation", false) == true
}

_is_asc810_to_asc805_initial_vie if {
	object.get(_event, "federated_port", "") == "initial_vie_business_consolidation.decision"
}

_is_asc810_decon_to_asc606 if {
	object.get(_event, "deconsolidation_in_scope_of_asc606", false) == true
}

_is_asc810_decon_to_asc606 if {
	object.get(_event, "federated_port", "") == "deconsolidation_customer_contract.decision"
}

_is_asc810_decon_to_asc610_20 if {
	object.get(_event, "deconsolidation_in_scope_of_asc610_20", false) == true
}

_is_asc810_decon_to_asc610_20 if {
	object.get(_event, "federated_port", "") == "nonfinancial_transfer.decision"
}

_is_asc810_to_asc323 if {
	object.get(_event, "federated_port", "") == "equity_method.decision"
}

_is_asc810_to_asc321 if {
	object.get(_event, "federated_port", "") == "equity_security.decision"
}

_is_asc810_to_asc946 if {
	object.get(_event, "federated_port", "") == "investment_company_scope.decision"
}

_is_standalone_asc810_event if {
	object.get(_event, "is_consolidation_or_vie_or_deconsolidation", false) == true
	not _is_asc805_to_asc810_control_prereq
	not _is_asc810_to_asc805_initial_vie
	not _is_asc810_decon_to_asc606
	not _is_asc810_decon_to_asc610_20
	not _is_asc810_to_asc323
	not _is_asc810_to_asc321
	not _is_asc810_to_asc946
	not _is_tier2_805_exception
}

# ---------------------------------------------------------------------------
# Tier 2: Statutory Exception Registry
# ---------------------------------------------------------------------------

_tier2_resolution := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805_20",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_606",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASU 2021-08", "ASC 805-20-30-28"],
	"rule_code": "TIER2_ASU_2021_08_ACQUIRED_REVENUE_CONTRACT",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_item_class", "") == "ACQUIRED_CONTRACT_ASSET_OR_LIABILITY"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805_20",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_740",
	"callee_port": "deferred_tax.decision",
	"authority_pointers": ["ASC 805-20-25-20", "ASC 740-10-25-3"],
	"rule_code": "TIER2_ASC805_YIELDS_TO_ASC740",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_item_class", "") == "ACQUIRED_DEFERRED_TAX"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_842",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 805-20-25-28A", "ASC 805-20-30-24", "ASC 842-10-55-11"],
	"rule_code": "TIER2_ASC805_YIELDS_TO_ASC842_ACQUIRED_LEASES",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_item_class", "") == "ACQUIRED_LEASE"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_842",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 805-20-25-28A", "ASC 805-20-30-24", "ASC 842-10-55-11"],
	"rule_code": "TIER2_ASC805_YIELDS_TO_ASC842_ACQUIRED_LEASES",
} if {
	object.get(_event, "federated_port", "") == "evaluate_acquired_lease_asc842"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805_20",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_718",
	"callee_port": "main.decision",
	"authority_pointers": ["ASC 805-20-30-21", "ASC 805-30-30-9", "ASC 718-10-30-2"],
	"rule_code": "TIER2_ASC805_YIELDS_TO_ASC718",
} if {
	object.get(_event, "is_acquisition_or_transfer", false) == true
	object.get(_event, "acquired_item_class", "") == "REPLACEMENT_SHARE_BASED_AWARD"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_718",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_805",
	"callee_port": "main.decision",
	"authority_pointers": ["ASC 805-30-30-9", "ASC 718-10-30-2"],
	"rule_code": "TIER2_ASC718_DELEGATES_REPLACEMENT_AWARD_TO_ASC805",
} if {
	_is_asc805_replacement_hook
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_606",
	"handoff_type": "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION",
	"callee_topic": "ASC_718",
	"callee_port": "main.decision",
	"authority_pointers": ["ASC 606-10-32-25", "ASC 718-10-15-3", "ASU 2025-04"],
	"rule_code": "TIER2_ASC606_DELEGATES_CUSTOMER_AWARD_MEASUREMENT_TO_ASC718",
} if {
	object.get(_event, "federated_port", "") == "measure_customer_share_based_award"
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_718",
	"handoff_type": "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION",
	"callee_topic": "ASC_606",
	"callee_port": "customer_consideration_reduction.decision",
	"authority_pointers": ["ASC 718-10-15-3", "ASC 606-10-32-25", "ASU 2025-04"],
	"rule_code": "TIER2_ASC718_ASC606_CUSTOMER_SHARE_BASED_CONSIDERATION",
} if {
	_is_customer_share_based_award
} else := {
	"tier": 2,
	"status": "RESOLVED",
	"primary_topic": "ASC_718",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 718-10-15-3"],
	"rule_code": "TIER2_ASC718_SHARE_BASED_PAYMENT_SCOPE",
} if {
	_is_standalone_asc718_award
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_805",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_810",
	"callee_port": "main.decision",
	"authority_pointers": ["ASC 805-10-15-4", "ASC 810-10-15-8", "ASC 810-10-25-38A"],
	"rule_code": "TIER2_ASC805_DELEGATES_CONTROL_PREREQUISITE_TO_ASC810",
} if {
	_is_asc805_to_asc810_control_prereq
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_805",
	"callee_port": "main.decision",
	"authority_pointers": ["ASC 810-10-30-1", "ASC 805-10-15-4", "ASU 2025-03"],
	"rule_code": "TIER2_ASC810_DELEGATES_INITIAL_VIE_BUSINESS_TO_ASC805",
} if {
	_is_asc810_to_asc805_initial_vie
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_606",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 810-10-40-4", "ASC 606-10-15-2"],
	"rule_code": "TIER2_ASC810_DECONSOLIDATION_CARVES_OUT_ASC606",
} if {
	_is_asc810_decon_to_asc606
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_610_20",
	"callee_port": "nonfinancial_transfer.decision",
	"authority_pointers": ["ASC 810-10-40-4", "ASC 610-20-15-2"],
	"rule_code": "TIER2_ASC810_DECONSOLIDATION_CARVES_OUT_ASC610_20",
} if {
	_is_asc810_decon_to_asc610_20
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_323",
	"callee_port": "equity_method.decision",
	"authority_pointers": ["ASC 810-10-15-8", "ASC 323-10-15-6"],
	"rule_code": "TIER2_ASC810_UNCONSOLIDATED_FALLBACK_ASC323",
} if {
	_is_asc810_to_asc323
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_321",
	"callee_port": "equity_security.decision",
	"authority_pointers": ["ASC 810-10-15-8", "ASC 321-10-15-5"],
	"rule_code": "TIER2_ASC810_UNCONSOLIDATED_FALLBACK_ASC321",
} if {
	_is_asc810_to_asc321
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_810",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_946",
	"callee_port": "investment_company_scope.decision",
	"authority_pointers": ["ASC 810-10-15-12", "ASC 946-810-45-2"],
	"rule_code": "TIER2_ASC810_INVESTMENT_COMPANY_CARVEOUT_ASC946",
} if {
	_is_asc810_to_asc946
} else := {
	"tier": 2,
	"status": "RESOLVED",
	"primary_topic": "ASC_810",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 810-10-15-10", "ASC 810-10-15-14", "ASC 810-10-25-38A"],
	"rule_code": "TIER2_ASC810_CONSOLIDATION_SCOPE",
} if {
	_is_standalone_asc810_event
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_842",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_842",
	"callee_port": "lease_scope.decision",
	"authority_pointers": ["ASC 606-10-15-2(a)", "ASC 842-10-15-3"],
	"rule_code": "TIER2_ASC606_CARVES_OUT_ASC842",
} if {
	"ASC_606" in _claims
	"ASC_842" in _claims
	object.get(_event, "requires_ssp_allocation_subroutine", false) == false
	object.get(_event, "federated_port", "") == ""
	object.get(_event, "measure_first_other_standard", "") == ""
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_944",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_944",
	"callee_port": "insurance_scope.decision",
	"authority_pointers": ["ASC 606-10-15-2(b)"],
	"rule_code": "TIER2_ASC606_CARVES_OUT_ASC944",
} if {
	"ASC_606" in _claims
	"ASC_944" in _claims
} else := {
	"tier": 2,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_460",
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_460",
	"callee_port": "guarantee_scope.decision",
	"authority_pointers": ["ASC 606-10-15-2(d)"],
	"rule_code": "TIER2_ASC606_CARVES_OUT_ASC460",
} if {
	"ASC_606" in _claims
	"ASC_460" in _claims
	object.get(_event, "measure_first_other_standard", "") == ""
}

# ---------------------------------------------------------------------------
# Tier 3: Bifurcation & Priority Waterfall
# ---------------------------------------------------------------------------

_tier3_resolution := {
	"tier": 3,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": object.get(_event, "measure_first_other_standard", "ASC_460"),
	"handoff_type": "CARVE_OUT_RESIDUAL",
	"callee_topic": "ASC_606",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 606-10-15-4(a)"],
	"rule_code": "TIER3_MEASURE_FIRST_RESIDUAL_TO_ASC606",
} if {
	"ASC_606" in _claims
	object.get(_event, "measure_first_other_standard", "") in {"ASC_460", "ASC_815"}
} else := {
	"tier": 3,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_842",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_606",
	"callee_port": "step4_allocation.decision",
	"authority_pointers": ["ASC 842-10-15-38", "ASC 606-10-32-28"],
	"rule_code": "TIER3_ASC842_DELEGATES_SSP_TO_ASC606_STEP4",
} if {
	"ASC_842" in _claims
	_is_ssp_delegation_request
} else := {
	"tier": 3,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_606",
	"handoff_type": "UNIT_OF_ACCOUNT_COMBINATION",
	"callee_topic": "ASC_606",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 842-10-15-42A", "ASC 842-10-15-42B"],
	"rule_code": "TIER3_ASC842_15_42B_PREDOMINANT_NONLEASE_TO_ASC606",
} if {
	"ASC_842" in _claims
	object.get(_event, "federated_port", "") == "route_combined_operating_predominance"
	object.get(_event, "nonlease_component_is_predominant", "UNCLEAR") == "YES"
} else := {
	"tier": 3,
	"status": "RESOLVED",
	"primary_topic": "ASC_842",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 842-10-15-42A", "ASC 842-10-15-42B"],
	"rule_code": "TIER3_ASC842_15_42A_PREDOMINANT_LEASE_IN_ASC842",
} if {
	"ASC_842" in _claims
	object.get(_event, "federated_port", "") == "route_combined_operating_predominance"
	object.get(_event, "nonlease_component_is_predominant", "UNCLEAR") == "NO"
} else := {
	"tier": 3,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_842",
	"handoff_type": "SUBROUTINE_DELEGATION",
	"callee_topic": "ASC_606",
	"callee_port": "pipeline.decision",
	"authority_pointers": ["ASC 842-40-25-1", "ASC 606-10-25-1", "ASC 606-10-25-30"],
	"rule_code": "TIER3_ASC842_SLB_DELEGATES_SALE_CONTROL_TO_ASC606",
} if {
	"ASC_842" in _claims
	object.get(_event, "federated_port", "") == "evaluate_sale_leaseback_control"
} else := {
	"tier": 3,
	"status": "RESOLVED",
	"primary_topic": "ASC_480",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 480-10-15-3"],
	"rule_code": "TIER3_DEBT_EQUITY_WATERFALL_ASC480",
} if {
	object.get(_event, "is_freestanding_financial_instrument", false) == true
	"ASC_480" in _claims
} else := {
	"tier": 3,
	"status": "RESOLVED",
	"primary_topic": "ASC_815_40",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 815-40-15-7"],
	"rule_code": "TIER3_DEBT_EQUITY_WATERFALL_ASC815_40",
} if {
	object.get(_event, "is_freestanding_financial_instrument", false) == true
	"ASC_815_40" in _claims
} else := {
	"tier": 3,
	"status": "RESOLVED",
	"primary_topic": "ASC_470",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 470-20-15-2"],
	"rule_code": "TIER3_DEBT_EQUITY_WATERFALL_ASC470",
} if {
	object.get(_event, "is_freestanding_financial_instrument", false) == true
	"ASC_470" in _claims
} else := {
	"tier": 3,
	"status": "RESOLVED",
	"primary_topic": "ASC_505",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 505-10-25-1"],
	"rule_code": "TIER3_DEBT_EQUITY_WATERFALL_ASC505",
} if {
	object.get(_event, "is_freestanding_financial_instrument", false) == true
	"ASC_505" in _claims
}

# ---------------------------------------------------------------------------
# Tier 4: Temporal Lifecycle Gate (ASU 2025-07 & ASC 326 CECL Handoff)
# ---------------------------------------------------------------------------

_tier4_resolution := {
	"tier": 4,
	"status": "RESOLVED",
	"primary_topic": "ASC_606",
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASU 2025-07", "ASC 606-10-32-21"],
	"rule_code": "TIER4_ASU_2025_07_ASC606_INITIAL_JURISDICTION",
} if {
	object.get(_shared_txn, "contains_noncash_equity_consideration", "NO") == "YES"
	object.get(_event, "unconditional_right", "NO") != "YES"
} else := {
	"tier": 4,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_606",
	"handoff_type": "TEMPORAL_LIFECYCLE_HANDOFF",
	"callee_topic": object.get(_event, "post_vesting_target_topic", "ASC_815"),
	"callee_port": "subsequent_measurement.decision",
	"authority_pointers": ["ASU 2025-07", "ASC 815-10-15-74", "ASC 321-10-15-5"],
	"rule_code": "TIER4_ASU_2025_07_LIFECYCLE_HANDOFF_POST_UNCONDITIONAL",
} if {
	object.get(_shared_txn, "contains_noncash_equity_consideration", "NO") == "YES"
	object.get(_event, "unconditional_right", "NO") == "YES"
} else := {
	"tier": 4,
	"status": "RESOLVED_WITH_HANDOFF",
	"primary_topic": "ASC_606",
	"handoff_type": "TEMPORAL_LIFECYCLE_HANDOFF",
	"callee_topic": "ASC_326",
	"callee_port": "cecl_impairment.decision",
	"authority_pointers": ["ASC 606-10-45-4", "ASC 326-20-15-2"],
	"rule_code": "TIER4_UNCONDITIONAL_RECEIVABLE_TO_ASC326",
} if {
	"ASC_606" in _claims
	"ASC_326" in _claims
	object.get(_event, "unconditional_right", "NO") == "YES"
}

# ---------------------------------------------------------------------------
# Master Precedence Resolution + META-H001 Safety Valve
# ---------------------------------------------------------------------------

_sorted_claims := sort([c | some c in _claims])

_resolved := _tier1_resolution if {
	_tier1_resolution
} else := _tier2_resolution if {
	_tier2_resolution
} else := _tier3_resolution if {
	_tier3_resolution
} else := _tier4_resolution if {
	_tier4_resolution
} else := {
	"tier": 0,
	"status": "RESOLVED",
	"primary_topic": _sorted_claims[0],
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": [],
	"rule_code": "SINGLE_TOPIC_NO_COLLISION",
} if {
	count(_sorted_claims) == 1
} else := {
	"tier": null,
	"status": "COLLISION_UNRESOLVED",
	"primary_topic": null,
	"handoff_type": null,
	"callee_topic": null,
	"callee_port": null,
	"authority_pointers": ["ASC 105-10-05-2"],
	"rule_code": "SCOPE_COLLISION_JUDGMENT",
}

_handoff_id := "META-H001" if {
	_resolved.status == "COLLISION_UNRESOLVED"
} else := null

decision := {
	"status": _resolved.status,
	"tier": _resolved.tier,
	"rule_code": _resolved.rule_code,
	"primary_topic": _resolved.primary_topic,
	"handoff_type": _resolved.handoff_type,
	"callee_topic": _resolved.callee_topic,
	"callee_port": _resolved.callee_port,
	"handoff_id": _handoff_id,
	"authority_pointers": _resolved.authority_pointers,
	"claiming_topics": _sorted_claims,
	"entity_is_pbe": _entity_is_pbe,
	"pbe_private_company_elections_eligible": pbe_private_company_elections_eligible,
}
