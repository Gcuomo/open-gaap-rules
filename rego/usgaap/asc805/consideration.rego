package usgaap.asc805.consideration

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 3 (ASC805-B003): Separate Transactions & Earnouts (G004) + Replacement Awards (G005)
# Enforces OVERRIDE_FIRST automatic-forfeiture-on-termination bright line for contingent consideration.
# Bare pointers: ASC 805-10-25-20, ASC 805-10-25-23, ASC 805-10-55-24, ASC 805-10-55-25, ASC 805-30-25-5, ASC 805-30-30-9, ASC 805-30-30-10, ASC 718-10-30-2

_h := input.facts.header
_c := input.facts.consideration

# ---------------------------------------------------------------------------
# Gate G004: Separate Transactions & Contingent Consideration (OVERRIDE_FIRST)
# ---------------------------------------------------------------------------

default acquisition_costs_expensed := false

acquisition_costs_expensed if {
	common.is_yes(_c.has_acquisition_related_transaction_costs)
}

default preexisting_relationship_settled_separately := false

preexisting_relationship_settled_separately if {
	common.is_yes(_c.has_preexisting_relationship_settled_at_close)
}

# OVERRIDE_FIRST bright line: automatic forfeiture upon employment termination forces 100% post-combo comp
g004_effective_status := "EARNOUT_AUTO_FORFEITURE_100PCT_POST_COMBO_COMPENSATION" if {
	common.is_yes(_c.has_contingent_consideration_earnout)
	common.is_yes(_c.earnout_automatically_forfeited_upon_employment_termination)
} else := "CONTINGENT_CONSIDERATION_LIABILITY" if {
	common.is_yes(_c.has_contingent_consideration_earnout)
	common.is_yes(_c.earnout_settled_in_cash_or_variable_share_quantity)
} else := "CONTINGENT_CONSIDERATION_EQUITY" if {
	common.is_yes(_c.has_contingent_consideration_earnout)
} else := "STANDARD_CONSIDERATION_NO_EARNOUT"

# ---------------------------------------------------------------------------
# Gate G005: Replacement Share-Based Awards (ASC 805 -> ASC 718)
# ---------------------------------------------------------------------------

g005_raw_status := "NO_REPLACEMENT_AWARDS" if {
	common.is_no(_c.has_replacement_share_based_awards)
} else := "VOLUNTARY_100PCT_POST_COMBO_ASC718" if {
	common.is_yes(_c.has_replacement_share_based_awards)
	common.is_no(_c.acquirer_obligated_to_replace_acquiree_awards)
} else := "OBLIGATED_SPLIT_CONSIDERATION_AND_ASC718" if {
	common.is_yes(_c.has_replacement_share_based_awards)
	common.is_yes(_c.acquirer_obligated_to_replace_acquiree_awards)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_g005_rj := input.resolved_judgments.asc805_to_asc718_replacement_awards

_g005_has_valid_override if {
	_g005_rj.verified_gates_passed == true
	_g005_rj.verdict in {
		"OBLIGATED_SPLIT_CONSIDERATION_AND_ASC718",
		"VOLUNTARY_100PCT_POST_COMBO_ASC718",
		"NO_REPLACEMENT_AWARDS",
	}
}

g005_effective_status := _g005_rj.verdict if {
	g005_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g005_has_valid_override
} else := g005_raw_status

default asc718_handoff_required := false

asc718_handoff_required if {
	g005_effective_status in {
		"OBLIGATED_SPLIT_CONSIDERATION_AND_ASC718",
		"VOLUNTARY_100PCT_POST_COMBO_ASC718",
	}
}

asc718_handoff_required if {
	g004_effective_status == "EARNOUT_AUTO_FORFEITURE_100PCT_POST_COMBO_COMPENSATION"
}

_earnout_comp_override := true if {
	g004_effective_status == "EARNOUT_AUTO_FORFEITURE_100PCT_POST_COMBO_COMPENSATION"
} else := false

_has_pre_combo_service := true if {
	common.is_yes(_c.replacement_award_has_pre_combination_service_portion)
} else := false

_excess_fv_post_combo := true if {
	common.is_yes(_c.replacement_award_fv_exceeds_acquiree_award_fv)
} else := false

outbound_handoffs contains env if {
	asc718_handoff_required
	env := {
		"handoff_id": "ASC805-H001",
		"handoff_type": "SUBROUTINE_DELEGATION",
		"caller_topic": "ASC_805",
		"callee_topic": "ASC_718",
		"callee_port": "main.decision",
		"authority_pointers": ["ASC 805-30-30-9", "ASC 805-30-30-10", "ASC 718-10-30-2"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"replacement_award_outcome": g005_effective_status,
			"earnout_comp_override": _earnout_comp_override,
			"has_pre_combination_service_portion": _has_pre_combo_service,
			"excess_fv_to_post_combo_comp": _excess_fv_post_combo,
		},
	}
}

ambiguity_reasons contains "REPLACEMENT_AWARD_OBLIGATION_UNCLEAR" if {
	g005_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	g005_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc805_to_asc718_replacement_awards",
		"node_id": "ASC805-H001",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 805-30-30-9", "ASC 805-30-30-10"],
	}
}

cited_asc_pointers contains "ASC 805-10-25-20"
cited_asc_pointers contains "ASC 805-10-25-23" if {
	acquisition_costs_expensed
}

cited_asc_pointers contains "ASC 805-10-55-24" if {
	common.is_yes(_c.has_contingent_consideration_earnout)
}

cited_asc_pointers contains "ASC 805-10-55-25" if {
	g004_effective_status == "EARNOUT_AUTO_FORFEITURE_100PCT_POST_COMBO_COMPENSATION"
}

cited_asc_pointers contains "ASC 805-30-25-5" if {
	g004_effective_status in {"CONTINGENT_CONSIDERATION_LIABILITY", "CONTINGENT_CONSIDERATION_EQUITY"}
}

cited_asc_pointers contains "ASC 805-30-30-9" if {
	g005_effective_status != "NO_REPLACEMENT_AWARDS"
}

cited_asc_pointers contains "ASC 805-30-30-10" if {
	g005_effective_status == "VOLUNTARY_100PCT_POST_COMBO_ASC718"
}

cited_asc_pointers contains "ASC 718-10-30-2" if {
	asc718_handoff_required
}

policy_violations := set()

_g005_emitted := ["ASC805-H001"] if {
	asc718_handoff_required
} else := ["ASC805-H001"] if {
	g005_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_g005_trace_status := "BLOCKED" if {
	g005_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC805-G004": {
		"status": "EVALUATED",
		"effective_status": g004_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC805-G005": {
		"status": _g005_trace_status,
		"effective_status": g005_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g005_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
