package usgaap.asc805.recognition_exceptions

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 4 (ASC805-B004): Intangibles & Goodwill (G006), Acquired Leases (G007), Acquired Revenue Contracts (G008)
# Bare pointers: ASC 805-20-25-1, ASC 805-20-25-10, ASC 805-20-25-28A, ASC 805-20-25-28B, ASC 805-20-30-24, ASC 805-20-30-25, ASC 805-20-30-28, ASC 805-20-55-6, ASC 805-30-25-2, ASC 805-30-25-4, ASC 805-10-25-10, ASU 2021-08, ASC 842-10-55-11, ASC 606-10-25-1

_h := input.facts.header
_r := input.facts.recognition

# ---------------------------------------------------------------------------
# Gate G006: Identifiable Intangibles, Goodwill, Step Acquisition & Bargain Purchase
# ---------------------------------------------------------------------------

intangible_recognition_outcome := "EXCLUDED_ASSEMBLED_WORKFORCE_TO_GOODWILL" if {
	common.is_yes(_r.candidate_item_is_assembled_workforce)
} else := "RECOGNIZE_SEPARATE_IDENTIFIABLE_INTANGIBLE" if {
	common.is_yes(_r.intangible_arises_from_contractual_or_legal_rights)
} else := "RECOGNIZE_SEPARATE_IDENTIFIABLE_INTANGIBLE" if {
	common.is_yes(_r.intangible_is_capable_of_separation_or_transfer)
} else := "SUBSUMED_INTO_GOODWILL"

default step_acquisition_remeasurement_required := false

step_acquisition_remeasurement_required if {
	common.is_yes(_r.is_step_acquisition_with_previously_held_equity)
}

g006_raw_status := "BARGAIN_PURCHASE_REASSESSMENT_REQUIRED" if {
	common.is_yes(_r.net_identifiable_assets_exceed_consideration_transferred)
	common.is_no(_r.mandatory_bargain_purchase_reassessment_completed)
} else := "RECOGNIZE_BARGAIN_PURCHASE_GAIN_AFTER_REASSESSMENT" if {
	common.is_yes(_r.net_identifiable_assets_exceed_consideration_transferred)
	common.is_yes(_r.mandatory_bargain_purchase_reassessment_completed)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.is_yes(_r.net_identifiable_assets_exceed_consideration_transferred)
	common.is_unclear(_r.mandatory_bargain_purchase_reassessment_completed)
} else := "RECOGNIZE_GOODWILL_RESIDUAL"

_g006_rj := input.resolved_judgments.asc805_downstream_and_ppa_judgment

_g006_has_valid_override if {
	_g006_rj.verified_gates_passed == true
	_g006_rj.verdict in {
		"RECOGNIZE_GOODWILL_RESIDUAL",
		"RECOGNIZE_BARGAIN_PURCHASE_GAIN_AFTER_REASSESSMENT",
		"BARGAIN_PURCHASE_REASSESSMENT_REQUIRED",
	}
}

g006_effective_status := _g006_rj.verdict if {
	g006_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g006_has_valid_override
} else := g006_raw_status

# ---------------------------------------------------------------------------
# Gate G007: Acquired Leases (ASC 842 Recognition & Measurement Exception)
# ---------------------------------------------------------------------------

g007_effective_status := "NO_ACQUIRED_LEASES" if {
	common.is_no(_r.has_acquired_leases)
} else := "MODIFIED_LEASE_REASSESS_UNDER_ASC842" if {
	common.is_yes(_r.has_acquired_leases)
	common.is_yes(_r.acquired_lease_modified_at_acquisition)
} else := "SHORT_TERM_LEASE_EXEMPTION_APPLIED" if {
	common.is_yes(_r.has_acquired_leases)
	_r.acquired_lease_role == "LESSEE"
	common.is_yes(_r.acquired_lease_remaining_term_12m_or_less)
	common.is_yes(_h.elects_short_term_acquired_lease_policy)
} else := "RETAIN_CLASSIFICATION_REMEASURE_ACQUIRER_IBR"

acquired_lease_off_market_treatment := "FOLD_INTO_ROU_ASSET" if {
	g007_effective_status == "RETAIN_CLASSIFICATION_REMEASURE_ACQUIRER_IBR"
	_r.acquired_lease_role == "LESSEE"
	common.is_yes(_r.acquired_lease_has_off_market_terms)
} else := "SEPARATE_INTANGIBLE_ASSET_OR_LIABILITY_LESSOR" if {
	g007_effective_status == "RETAIN_CLASSIFICATION_REMEASURE_ACQUIRER_IBR"
	_r.acquired_lease_role == "LESSOR"
	common.is_yes(_r.acquired_lease_has_off_market_terms)
} else := "NOT_APPLICABLE"

default asc842_handoff_required := false

asc842_handoff_required if {
	g007_effective_status != "NO_ACQUIRED_LEASES"
}

_lease_modified_bool := true if {
	common.is_yes(_r.acquired_lease_modified_at_acquisition)
} else := false

_lease_off_market_bool := true if {
	common.is_yes(_r.acquired_lease_has_off_market_terms)
} else := false

outbound_handoffs contains env if {
	asc842_handoff_required
	env := {
		"handoff_id": "ASC805-H002",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_805",
		"callee_topic": "ASC_842",
		"callee_port": "pipeline.decision",
		"authority_pointers": ["ASC 805-20-25-28A", "ASC 805-20-30-24", "ASC 842-10-55-11"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"acquired_lease_role": _r.acquired_lease_role,
			"lease_treatment": g007_effective_status,
			"modified_at_acquisition": _lease_modified_bool,
			"off_market_terms_present": _lease_off_market_bool,
			"off_market_treatment": acquired_lease_off_market_treatment,
		},
	}
}

# ---------------------------------------------------------------------------
# Gate G008: Acquired Revenue Contracts (ASU 2021-08 / ASC 606 Exception)
# ---------------------------------------------------------------------------

g008_effective_status := "NO_ACQUIRED_REVENUE_CONTRACTS" if {
	common.is_no(_r.has_acquired_customer_revenue_contracts)
} else := "MEASURE_CONTRACT_BALANCES_UNDER_ASC606_ASU2021_08"

default asc606_handoff_required := false

asc606_handoff_required if {
	g008_effective_status == "MEASURE_CONTRACT_BALANCES_UNDER_ASC606_ASU2021_08"
}

asu_2021_08_expedients_elected contains "AGGREGATE_PRE_ACQUISITION_MODIFICATIONS" if {
	asc606_handoff_required
	common.is_yes(_r.elects_asu_2021_08_aggregate_modifications_expedient)
}

asu_2021_08_expedients_elected contains "ACQUISITION_DATE_SSP_ALLOCATION" if {
	asc606_handoff_required
	common.is_yes(_r.elects_asu_2021_08_acquisition_date_ssp_expedient)
}

outbound_handoffs contains env if {
	asc606_handoff_required
	env := {
		"handoff_id": "ASC805-H003",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_805",
		"callee_topic": "ASC_606",
		"callee_port": "pipeline.decision",
		"authority_pointers": ["ASU 2021-08", "ASC 805-20-30-28", "ASC 606-10-25-1"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"measurement_basis": "ASC606_CARRYOVER_CONTRACT_ACCOUNTING",
			"customer_relationship_intangibles_basis": "ACQUISITION_DATE_FAIR_VALUE",
			"practical_expedients": sort([e | some e in asu_2021_08_expedients_elected]),
		},
	}
}

policy_violations contains v if {
	g006_effective_status == "BARGAIN_PURCHASE_REASSESSMENT_REQUIRED"
	v := {
		"code": "BARGAIN_PURCHASE_GAIN_BLOCKED_PENDING_MANDATORY_REASSESSMENT",
		"gate": "ASC805-G006",
		"asc_pointers": ["ASC 805-30-25-4"],
	}
}

ambiguity_reasons contains "BARGAIN_PURCHASE_REASSESSMENT_STATUS_UNCLEAR" if {
	g006_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc805_downstream_and_ppa_judgment",
		"node_id": "ASC805-H005",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 805-30-25-2", "ASC 805-30-25-4"],
	}
}

cited_asc_pointers contains "ASC 805-20-25-1"
cited_asc_pointers contains "ASC 805-20-25-10"

cited_asc_pointers contains "ASC 805-20-55-6" if {
	common.is_yes(_r.candidate_item_is_assembled_workforce)
}

cited_asc_pointers contains "ASC 805-10-25-10" if {
	step_acquisition_remeasurement_required
}

cited_asc_pointers contains "ASC 805-30-25-2" if {
	g006_effective_status in {
		"RECOGNIZE_BARGAIN_PURCHASE_GAIN_AFTER_REASSESSMENT",
		"BARGAIN_PURCHASE_REASSESSMENT_REQUIRED",
	}
}

cited_asc_pointers contains "ASC 805-30-25-4" if {
	common.is_yes(_r.net_identifiable_assets_exceed_consideration_transferred)
}

cited_asc_pointers contains "ASC 805-20-25-28A" if {
	asc842_handoff_required
}

cited_asc_pointers contains "ASC 805-20-25-28B" if {
	g007_effective_status == "SHORT_TERM_LEASE_EXEMPTION_APPLIED"
}

cited_asc_pointers contains "ASC 805-20-30-24" if {
	asc842_handoff_required
	_r.acquired_lease_role == "LESSEE"
}

cited_asc_pointers contains "ASC 805-20-30-25" if {
	asc842_handoff_required
	_r.acquired_lease_role == "LESSOR"
}

cited_asc_pointers contains "ASC 805-20-30-28" if {
	asc606_handoff_required
}

cited_asc_pointers contains "ASU 2021-08" if {
	asc606_handoff_required
}

_g006_emitted := ["ASC805-H005"] if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_g006_trace_status := "BLOCKED" if {
	g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_g007_emitted := ["ASC805-H002"] if {
	asc842_handoff_required
} else := []

_g008_emitted := ["ASC805-H003"] if {
	asc606_handoff_required
} else := []

proof_trace := {
	"ASC805-G006": {
		"status": _g006_trace_status,
		"effective_status": g006_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g006_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC805-G007": {
		"status": "EVALUATED",
		"effective_status": g007_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g007_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC805-G008": {
		"status": "EVALUATED",
		"effective_status": g008_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g008_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
