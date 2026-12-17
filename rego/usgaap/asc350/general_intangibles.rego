package usgaap.asc350.general_intangibles

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 3 (ASC350-B003): General Intangibles Useful Life (G004) & Impairment/Reclass (G005)
# Bare pointers: ASC 350-30-35-1, ASC 350-30-35-3, ASC 350-30-35-6, ASC 350-30-35-8, ASC 350-30-35-14, ASC 350-30-35-18, ASC 350-30-35-20, ASC 360-10-35-17

_h := input.facts.header
_gi := input.facts.general_intangibles

# ---------------------------------------------------------------------------
# Gate G004: Useful Life, Renewal Costs & Residual Value Classification
# ---------------------------------------------------------------------------

g004_effective_status := "INDEFINITE_LIVED_NO_AMORTIZATION" if {
	common.is_yes(_gi.no_foreseeable_limit_on_cash_flow_generation)
	common.is_yes(_gi.renewable_or_extendable_without_substantial_cost_or_mod)
} else := "FINITE_LIVED_AMORTIZE_PATTERN" if {
	common.is_yes(_gi.consumption_pattern_reliably_determinable)
} else := "FINITE_LIVED_AMORTIZE_STRAIGHT_LINE"

residual_value_basis := "NONZERO_RESIDUAL_PERMITTED" if {
	common.is_yes(_gi.third_party_commitment_to_purchase_at_end_of_life)
} else := "NONZERO_RESIDUAL_PERMITTED" if {
	common.is_yes(_gi.active_market_for_residual_value_exists)
} else := "DEFAULT_ZERO_RESIDUAL"

# ---------------------------------------------------------------------------
# Gate G005: Indefinite-Lived Impairment, Reversal Prohibition & Finite Reclass
# ---------------------------------------------------------------------------

g005_effective_status := "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION" if {
	common.is_yes(_gi.indefinite_intangible_reversal_requested)
} else := "RECLASSIFY_TO_FINITE_LIVED_AND_HANDOFF_ASC360" if {
	common.is_yes(_gi.indefinite_intangible_reclassified_to_finite_lived)
} else := "IMPAIRMENT_LOSS_NO_REVERSAL" if {
	common.is_yes(_gi.indefinite_intangible_carrying_exceeds_fair_value)
} else := "FINITE_INTANGIBLE_HANDOFF_ASC360" if {
	common.is_yes(_gi.finite_intangible_triggers_recoverability_indicator)
} else := "NO_IMPAIRMENT_IDENTIFIED"

pre_reclass_impairment_loss_recognized := true if {
	g005_effective_status == "RECLASSIFY_TO_FINITE_LIVED_AND_HANDOFF_ASC360"
	common.is_yes(_gi.indefinite_intangible_carrying_exceeds_fair_value)
} else := false

asc360_handoff_required := true if {
	g005_effective_status in {
		"RECLASSIFY_TO_FINITE_LIVED_AND_HANDOFF_ASC360",
		"FINITE_INTANGIBLE_HANDOFF_ASC360",
	}
} else := false

outbound_handoffs contains env if {
	asc360_handoff_required
	env := {
		"handoff_id": "ASC350-H002",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_360",
		"callee_port": "long_lived_asset_impairment.decision",
		"authority_pointers": ["ASC 350-30-35-14", "ASC 350-30-35-17", "ASC 360-10-35-17"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"trigger_status": g005_effective_status,
			"pre_reclass_impairment_recognized": pre_reclass_impairment_loss_recognized,
		},
	}
}

policy_violations contains "INDEFINITE_INTANGIBLE_IMPAIRMENT_REVERSAL_PROHIBITED" if {
	g005_effective_status == "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION"
}

cited_asc_pointers contains "ASC 350-30-35-1"
cited_asc_pointers contains "ASC 350-30-35-3"
cited_asc_pointers contains "ASC 350-30-35-8"

cited_asc_pointers contains "ASC 350-30-35-6" if {
	g004_effective_status in {
		"FINITE_LIVED_AMORTIZE_PATTERN",
		"FINITE_LIVED_AMORTIZE_STRAIGHT_LINE",
	}
}

cited_asc_pointers contains "ASC 350-30-35-18" if {
	g005_effective_status in {
		"RECLASSIFY_TO_FINITE_LIVED_AND_HANDOFF_ASC360",
		"IMPAIRMENT_LOSS_NO_REVERSAL",
	}
}

cited_asc_pointers contains "ASC 350-30-35-20" if {
	g005_effective_status == "IMPAIRMENT_REVERSAL_PROHIBITED_VIOLATION"
}

cited_asc_pointers contains "ASC 350-30-35-14" if {
	asc360_handoff_required
}

cited_asc_pointers contains "ASC 360-10-35-17" if {
	asc360_handoff_required
}

active_judgment_handoffs := set()

_g005_emitted := ["ASC350-H002"] if {
	asc360_handoff_required
} else := []

proof_trace := {
	"ASC350-G004": {
		"status": "EVALUATED",
		"effective_status": g004_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC350-G005": {
		"status": "EVALUATED",
		"effective_status": g005_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g005_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
