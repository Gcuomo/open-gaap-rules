package usgaap.asc810.changes_and_deconsolidation

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 5 (ASC810-B005): Initial Consolidation (G008) & Ownership Changes / Deconsolidation (G009)
# Bare pointers: ASC 810-10-30-1, ASC 810-10-30-4, ASC 810-10-40-4, ASC 810-10-40-5, ASC 810-10-45-23, ASC 805-10-15-4, ASC 805-50-30-5, ASU 2025-03, ASC 606-10-15-2, ASC 610-20-15-2

_h := input.facts.header
_cd := input.facts.changes_and_deconsolidation

# ---------------------------------------------------------------------------
# Gate G008: Initial Consolidation & ASC 805 / ASU 2025-03 Handoff
# ---------------------------------------------------------------------------

g008_effective_status := "NOT_INITIAL_CONSOLIDATION_EVENT" if {
	common.is_no(_h.is_initial_consolidation_event)
} else := "INITIAL_VIE_COMMON_CONTROL_CARRYOVER_ASC805_50" if {
	common.is_yes(_cd.initial_vie_under_common_control_carryover)
} else := "INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805" if {
	common.is_yes(_cd.initial_vie_is_a_business_asc805)
	common.is_yes(_h.policy_effective_asu_2025_03)
	common.is_yes(_cd.initial_vie_business_exchanged_primarily_for_equity_interests)
} else := "INITIAL_VIE_BUSINESS_ACQUISITION_METHOD_ASC805" if {
	common.is_yes(_cd.initial_vie_is_a_business_asc805)
} else := "INITIAL_VIE_NONBUSINESS_NO_GOODWILL_GAIN_LOSS" if {
	common.is_yes(_cd.initial_vie_nonbusiness_fv_differs_from_consideration_and_nci)
} else := "INITIAL_VIE_NONBUSINESS_NO_GOODWILL_NO_GAIN_LOSS"

asc805_handoff_required := true if {
	g008_effective_status in {
		"INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805",
		"INITIAL_VIE_BUSINESS_ACQUISITION_METHOD_ASC805",
	}
} else := false

asc805_50_handoff_required := true if {
	g008_effective_status == "INITIAL_VIE_COMMON_CONTROL_CARRYOVER_ASC805_50"
} else := false

# ---------------------------------------------------------------------------
# Gate G009: Ownership Changes (APIC Equity Transaction) & Deconsolidation
# ---------------------------------------------------------------------------

_ownership_change_present if {
	common.is_yes(_cd.parent_ownership_percentage_changed_this_period)
}

_ownership_change_present if {
	common.is_yes(_cd.subsidiary_equity_issuance_dilutes_parent_without_control_loss)
}

g009_effective_status := "DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT" if {
	common.is_yes(_cd.parent_lost_controlling_financial_interest_deconsolidation)
	common.is_yes(_cd.deconsolidation_is_in_scope_of_asc606_customer_contract)
} else := "DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER" if {
	common.is_yes(_cd.parent_lost_controlling_financial_interest_deconsolidation)
	common.is_yes(_cd.deconsolidation_transfers_nonfinancial_assets_to_noncustomer_asc610_20)
} else := "DECONSOLIDATE_REMEASURE_RETAINED_FV_PNL" if {
	common.is_yes(_cd.parent_lost_controlling_financial_interest_deconsolidation)
} else := "EQUITY_TRANSACTION_ADJUST_APIC_NO_PNL" if {
	_ownership_change_present
	common.is_yes(_cd.parent_retains_controlling_financial_interest_after_change)
} else := "NO_OWNERSHIP_CHANGE_OR_DECONSOLIDATION"

deconsolidation_retained_interest_remeasured := true if {
	g009_effective_status == "DECONSOLIDATE_REMEASURE_RETAINED_FV_PNL"
	common.is_yes(_cd.deconsolidation_retains_noncontrolling_equity_interest)
} else := false

asc606_or_610_20_handoff_required := true if {
	g009_effective_status in {
		"DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT",
		"DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER",
	}
} else := false

_decon_callee_topic := "ASC_606" if {
	g009_effective_status == "DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT"
} else := "ASC_610_20"

_decon_callee_port := "pipeline.decision" if {
	g009_effective_status == "DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT"
} else := "nonfinancial_transfer.decision"

outbound_handoffs contains env if {
	asc805_handoff_required
	env := {
		"handoff_id": "ASC810-H001",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_810",
		"callee_topic": "ASC_805",
		"callee_port": "main.decision",
		"authority_pointers": ["ASC 810-10-30-1", "ASC 805-10-15-4", "ASU 2025-03"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"initial_consolidation_status": g008_effective_status,
			"asu_2025_03_equity_exchange_override": g008_effective_status == "INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805",
		},
	}
}

outbound_handoffs contains env if {
	asc805_50_handoff_required
	env := {
		"handoff_id": "ASC810-H002",
		"handoff_type": "CARVE_OUT_TO_ASC805_50",
		"caller_topic": "ASC_810",
		"callee_topic": "ASC_805_50",
		"callee_port": "common_control_carryover.decision",
		"authority_pointers": ["ASC 810-10-30-1", "ASC 805-50-30-5"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"basis": "CARRYOVER_BASIS",
		},
	}
}

outbound_handoffs contains env if {
	asc606_or_610_20_handoff_required
	env := {
		"handoff_id": "ASC810-H003",
		"handoff_type": "CARVE_OUT_RESIDUAL",
		"caller_topic": "ASC_810",
		"callee_topic": _decon_callee_topic,
		"callee_port": _decon_callee_port,
		"authority_pointers": ["ASC 810-10-40-4", "ASC 606-10-15-2", "ASC 610-20-15-2"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"deconsolidation_status": g009_effective_status,
		},
	}
}

cited_asc_pointers contains "ASC 810-10-30-1" if {
	g008_effective_status != "NOT_INITIAL_CONSOLIDATION_EVENT"
}

cited_asc_pointers contains "ASC 810-10-30-4" if {
	g008_effective_status in {
		"INITIAL_VIE_NONBUSINESS_NO_GOODWILL_GAIN_LOSS",
		"INITIAL_VIE_NONBUSINESS_NO_GOODWILL_NO_GAIN_LOSS",
	}
}

cited_asc_pointers contains "ASC 805-10-15-4" if {
	asc805_handoff_required
}

cited_asc_pointers contains "ASU 2025-03" if {
	g008_effective_status == "INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805"
}

cited_asc_pointers contains "ASC 805-50-30-5" if {
	asc805_50_handoff_required
}

cited_asc_pointers contains "ASC 810-10-45-23" if {
	g009_effective_status == "EQUITY_TRANSACTION_ADJUST_APIC_NO_PNL"
}

cited_asc_pointers contains "ASC 810-10-40-4" if {
	g009_effective_status in {
		"DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT",
		"DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER",
		"DECONSOLIDATE_REMEASURE_RETAINED_FV_PNL",
	}
}

cited_asc_pointers contains "ASC 810-10-40-5" if {
	g009_effective_status == "DECONSOLIDATE_REMEASURE_RETAINED_FV_PNL"
}

cited_asc_pointers contains "ASC 610-20-15-2" if {
	g009_effective_status == "DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER"
}

cited_asc_pointers contains "ASC 606-10-15-2" if {
	g009_effective_status == "DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT"
}

policy_violations := set()
active_judgment_handoffs := set()

_g008_emitted := ["ASC810-H001"] if {
	asc805_handoff_required
} else := ["ASC810-H002"] if {
	asc805_50_handoff_required
} else := []

_g009_emitted := ["ASC810-H003"] if {
	asc606_or_610_20_handoff_required
} else := []

proof_trace := {
	"ASC810-G008": {
		"status": "EVALUATED",
		"effective_status": g008_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g008_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC810-G009": {
		"status": "EVALUATED",
		"effective_status": g009_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g009_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
