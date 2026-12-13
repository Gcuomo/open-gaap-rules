package usgaap.asc842.overlays.build_to_suit

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Branch B007 (ASC842-G007): Build-to-Suit Construction Control Overlay
# Bare pointers only: ASC 842-40-55-1..55-7, ASC 360-10-30-1
# Safe harbors: momentary flash title does NOT trigger 55-5(c); pre-existing env indemnity (55-7) alone is a non-trigger.

_bts := object.get(input.facts, "build_to_suit", {})
_cl := input.facts.classification

_sub_all_life_min := to_number(data.company_policy.asc842.substantially_all_life_min_pct)

# Effective ratios (preferring Python Decimal computed fields)
_bts_reconfig_ratio := input.computed.bts_reconfiguration_ratio if {
	is_number(input.computed.bts_reconfiguration_ratio)
} else := _cl.estimated_reconfiguration_cost_usd / _bts.completed_asset_fair_value_usd if {
	is_number(_cl.estimated_reconfiguration_cost_usd)
	is_number(_bts.completed_asset_fair_value_usd)
	_bts.completed_asset_fair_value_usd > 0
}

_land_lease_ratio := input.computed.bts_land_lease_to_improvements_life_ratio if {
	is_number(input.computed.bts_land_lease_to_improvements_life_ratio)
} else := _bts.pre_build_land_lease_term_incl_renewals_months / _bts.improvements_economic_life_months if {
	is_number(_bts.pre_build_land_lease_term_incl_renewals_months)
	is_number(_bts.improvements_economic_life_months)
	_bts.improvements_economic_life_months > 0
}

_sublease_land_ratio := input.computed.bts_land_lease_to_improvements_life_ratio if {
	is_number(input.computed.bts_land_lease_to_improvements_life_ratio)
	is_number(_bts.pre_build_land_sublease_term_incl_renewals_months)
} else := _bts.pre_build_land_sublease_term_incl_renewals_months / _bts.improvements_economic_life_months if {
	is_number(_bts.pre_build_land_sublease_term_incl_renewals_months)
	is_number(_bts.improvements_economic_life_months)
	_bts.improvements_economic_life_months > 0
}

# Five ASC 842-40-55-5(a)-(e) deterministic control triggers
_trigger_55_5a if {
	common.is_yes(object.get(_bts, "lessee_can_obtain_partial_asset_during_construction", null))
}

_trigger_55_5b if {
	common.is_yes(object.get(_bts, "lessor_enforceable_right_to_payment_during_build", null))
	common.is_yes(object.get(_bts, "contract_prohibits_redirection", null))
}

_trigger_55_5b if {
	common.is_yes(object.get(_bts, "lessor_enforceable_right_to_payment_during_build", null))
	_bts_reconfig_ratio >= 1
}

_trigger_55_5c if {
	not common.is_yes(object.get(_bts, "is_momentary_flash_title_only", null))
	common.is_yes(object.get(_bts, "lessee_legally_owns_land_and_improvements", null))
}

_trigger_55_5c if {
	not common.is_yes(object.get(_bts, "is_momentary_flash_title_only", null))
	common.is_yes(object.get(_bts, "lessee_legally_owns_non_real_estate_build", null))
}

_trigger_55_5d if {
	common.is_yes(object.get(_bts, "lessee_owns_underlying_land", null))
	is_number(_bts.pre_build_land_lease_term_incl_renewals_months)
	_land_lease_ratio < _sub_all_life_min
}

_trigger_55_5e if {
	is_number(_bts.lessee_ground_lease_term_incl_renewals_months)
	_bts.lessee_ground_lease_term_incl_renewals_months > 0
	is_number(_bts.pre_build_land_sublease_term_incl_renewals_months)
	_sublease_land_ratio < _sub_all_life_min
}

triggered_bts_criteria contains "55-5(a)_PARTIAL_ASSET_OBTAINABLE" if {
	_trigger_55_5a
}

triggered_bts_criteria contains "55-5(b)_ENFORCEABLE_PAYMENT_NO_ALT_USE" if {
	_trigger_55_5b
}

triggered_bts_criteria contains "55-5(c)_LEGAL_TITLE_NON_FLASH" if {
	_trigger_55_5c
}

triggered_bts_criteria contains "55-5(d)_OWNED_LAND_LESS_THAN_SUB_ALL_LIFE" if {
	_trigger_55_5d
}

triggered_bts_criteria contains "55-5(e)_GROUND_SUBLEASE_LESS_THAN_SUB_ALL_LIFE" if {
	_trigger_55_5e
}

# Pass-2 overrides for pinned handoffs ASC842-H023 and ASC842-H024
_rj_catchall := input.resolved_judgments.asc842_bts_catchall

_valid_catchall_override if {
	_rj_catchall.verified_gates_passed == true
	_rj_catchall.verdict in {
		"LESSEE_CONTROLS_DURING_CONSTRUCTION",
		"LESSEE_DOES_NOT_CONTROL_DURING_CONSTRUCTION",
	}
}

_rj_55_4 := input.resolved_judgments.asc842_bts_55_4_costs

_valid_55_4_override if {
	_rj_55_4.verified_gates_passed == true
	_rj_55_4.verdict in {
		"ASC360_LEASEHOLD_IMPROVEMENT",
		"ASC842_PREPAID_RENT_OR_INCENTIVE",
	}
}

# Control determination (safe harbor 55-7 env indemnity alone never triggers control)
lessee_controls_during_construction := "YES" if {
	count(triggered_bts_criteria) > 0
} else := "YES" if {
	common.is_yes(object.get(_bts, "has_other_unusual_construction_control_rights", null))
	_valid_catchall_override
	_rj_catchall.verdict == "LESSEE_CONTROLS_DURING_CONSTRUCTION"
} else := "NO" if {
	common.is_yes(object.get(_bts, "has_other_unusual_construction_control_rights", null))
	_valid_catchall_override
	_rj_catchall.verdict == "LESSEE_DOES_NOT_CONTROL_DURING_CONSTRUCTION"
} else := "UNCLEAR" if {
	common.is_yes(object.get(_bts, "has_other_unusual_construction_control_rights", null))
} else := "NO"

_has_lessee_incurred_costs if {
	is_number(_bts.lessee_incurred_construction_costs_usd)
	_bts.lessee_incurred_construction_costs_usd > 0
}

# Effective status across Phase 1 (CIP/Financing), Phase 2 (SLB Handoff), or Non-Control (55-4)
effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	lessee_controls_during_construction == "UNCLEAR"
} else := "PHASE1_CIP_ASC360_AND_FINANCING_OBLIGATION" if {
	lessee_controls_during_construction == "YES"
	object.get(_bts, "construction_phase_status", "IN_CONSTRUCTION") == "IN_CONSTRUCTION"
} else := "PHASE2_TEMPORAL_HANDOFF_TO_SALE_LEASEBACK" if {
	lessee_controls_during_construction == "YES"
	object.get(_bts, "construction_phase_status", "IN_CONSTRUCTION") == "COMPLETED_AT_COMMENCEMENT"
} else := "NON_CONTROL_ASC360_LEASEHOLD_IMPROVEMENT" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	common.is_yes(object.get(_bts, "lessee_owns_resulting_improvements", null))
} else := "NON_CONTROL_ASC842_PREPAID_RENT_OR_INCENTIVE" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	common.is_no(object.get(_bts, "lessee_owns_resulting_improvements", null))
} else := "NON_CONTROL_ASC360_LEASEHOLD_IMPROVEMENT" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	_valid_55_4_override
	_rj_55_4.verdict == "ASC360_LEASEHOLD_IMPROVEMENT"
} else := "NON_CONTROL_ASC842_PREPAID_RENT_OR_INCENTIVE" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	_valid_55_4_override
	_rj_55_4.verdict == "ASC842_PREPAID_RENT_OR_INCENTIVE"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	common.is_unclear(object.get(_bts, "lessee_owns_resulting_improvements", "UNCLEAR"))
} else := "NON_CONTROL_STANDARD_LEASE_ON_COMMENCEMENT"

# Pinned Handoffs: ASC842-H023 (catch-all) and ASC842-H024 (842-40-55-4 cost routing)
active_judgment_handoffs contains h if {
	lessee_controls_during_construction == "UNCLEAR"
	h := {
		"gate": "asc842_bts_catchall",
		"node_id": "ASC842-H023",
		"reasons": ["BTS_NON_EXHAUSTIVE_UNUSUAL_CONTROL_RIGHTS_55_5"],
		"asc_pointers": ["ASC 842-40-55-1", "ASC 842-40-55-5", "ASC 842-40-55-6"],
	}
}

active_judgment_handoffs contains h if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_bts_55_4_costs",
		"node_id": "ASC842-H024",
		"reasons": ["BTS_LESSEE_INCURRED_COSTS_OWNERSHIP_UNCLEAR_55_4"],
		"asc_pointers": ["ASC 842-40-55-4", "ASC 360-10-30-1"],
	}
}

policy_violations := set()

# Phase 1 Balance Metadata Tags (CIP Asset + BTS Financing Obligation)
balance_metadata_tags := {
	"cip_asset": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "BTS_CIP_BOOK_ASSET",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
	"bts_financing_obligation": {
		"fx_monetary_class": "MONETARY",
		"tax_basis_rule_tag": "BTS_FINANCING_LIAB",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	effective_status == "PHASE1_CIP_ASC360_AND_FINANCING_OBLIGATION"
} else := {}

cited_asc_pointers contains "ASC 842-40-55-1"
cited_asc_pointers contains "ASC 842-40-55-5"

cited_asc_pointers contains "ASC 842-40-55-5(a)" if {
	_trigger_55_5a
}

cited_asc_pointers contains "ASC 842-40-55-5(b)" if {
	_trigger_55_5b
}

cited_asc_pointers contains "ASC 842-40-55-5(c)" if {
	_trigger_55_5c
}

cited_asc_pointers contains "ASC 842-40-55-5(d)" if {
	_trigger_55_5d
}

cited_asc_pointers contains "ASC 842-40-55-5(e)" if {
	_trigger_55_5e
}

cited_asc_pointers contains "ASC 842-40-55-7" if {
	common.is_yes(object.get(_bts, "lessee_provides_preexisting_env_indemnity_only", null))
}

cited_asc_pointers contains "ASC 842-40-55-4" if {
	lessee_controls_during_construction == "NO"
	_has_lessee_incurred_costs
}

cited_asc_pointers contains "ASC 360-10-30-1" if {
	effective_status in {"PHASE1_CIP_ASC360_AND_FINANCING_OBLIGATION", "NON_CONTROL_ASC360_LEASEHOLD_IMPROVEMENT"}
}

_emitted_handoff_set := {h.node_id | some h in active_judgment_handoffs}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC842-G007": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": sort([hid | some hid in _emitted_handoff_set]),
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
