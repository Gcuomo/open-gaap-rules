package usgaap.asc718.modifications

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 5 (ASC718-B005): Modification Scope Exception (G008) & Type I-IV Matrix (G009)
# Bare pointers: ASC 718-20-35-3, ASC 718-20-35-4, ASC 718-20-55-108, ASC 718-20-55-116, ASC 718-20-55-117, ASC 718-20-55-118, ASC 718-20-55-119

_h := input.facts.header
_m := object.get(input.facts, "modifications", {})

default mod_active := false

mod_active if {
	common.is_yes(_h.has_modification_event)
}

# ---------------------------------------------------------------------------
# Gate G008: Modification Scope Exception (3-Part Unchanged Test)
# ---------------------------------------------------------------------------

g008_effective_status := "NO_MODIFICATION_EVENT" if {
	not mod_active
} else := "NO_MODIFICATION_ACCOUNTING" if {
	common.is_yes(object.get(_m, "mod_fair_value_unchanged", "NO"))
	common.is_yes(object.get(_m, "mod_vesting_conditions_unchanged", "NO"))
	common.is_yes(object.get(_m, "mod_classification_unchanged", "NO"))
} else := "MODIFICATION_ACCOUNTING_REQUIRED"

# ---------------------------------------------------------------------------
# Gate G009: Type I-IV Modification & Reclassification Matrix
# ---------------------------------------------------------------------------

_pre_prob := object.get(_m, "pre_mod_vesting_probability", "UNCLEAR")
_post_prob := object.get(_m, "post_mod_vesting_probability", "UNCLEAR")
_pre_cls := object.get(_m, "pre_mod_classification", "EQUITY")
_post_cls := object.get(_m, "post_mod_classification", "EQUITY")

reclassification_outcome := "EQUITY_TO_LIABILITY_RECLASSIFICATION" if {
	g008_effective_status == "MODIFICATION_ACCOUNTING_REQUIRED"
	_pre_cls == "EQUITY"
	_post_cls == "LIABILITY"
} else := "LIABILITY_TO_EQUITY_RECLASSIFICATION" if {
	g008_effective_status == "MODIFICATION_ACCOUNTING_REQUIRED"
	_pre_cls == "LIABILITY"
	_post_cls == "EQUITY"
} else := "CLASSIFICATION_UNCHANGED"

g009_raw_status := "NO_MODIFICATION_ACCOUNTING" if {
	g008_effective_status != "MODIFICATION_ACCOUNTING_REQUIRED"
} else := "TYPE_I_PROBABLE_TO_PROBABLE" if {
	_pre_prob == "PROBABLE"
	_post_prob == "PROBABLE"
} else := "TYPE_II_PROBABLE_TO_IMPROBABLE" if {
	_pre_prob == "PROBABLE"
	_post_prob == "IMPROBABLE"
} else := "TYPE_III_IMPROBABLE_TO_PROBABLE" if {
	_pre_prob == "IMPROBABLE"
	_post_prob == "PROBABLE"
} else := "TYPE_IV_IMPROBABLE_TO_IMPROBABLE" if {
	_pre_prob == "IMPROBABLE"
	_post_prob == "IMPROBABLE"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_g009_rj := input.resolved_judgments.asc718_modifications

_g009_has_valid_override if {
	_g009_rj.verified_gates_passed == true
	_g009_rj.verdict in {
		"TYPE_I_PROBABLE_TO_PROBABLE",
		"TYPE_II_PROBABLE_TO_IMPROBABLE",
		"TYPE_III_IMPROBABLE_TO_PROBABLE",
		"TYPE_IV_IMPROBABLE_TO_IMPROBABLE",
	}
}

g009_effective_status := _g009_rj.verdict if {
	g009_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_g009_has_valid_override
} else := g009_raw_status

cost_basis_rule := "ORIGINAL_GRANT_DATE_FV_PLUS_INCREMENTAL_FV" if {
	g009_effective_status == "TYPE_I_PROBABLE_TO_PROBABLE"
} else := "ORIGINAL_GRANT_DATE_FV_FLOOR_PLUS_INCREMENTAL_IF_MODIFIED_VESTS" if {
	g009_effective_status == "TYPE_II_PROBABLE_TO_IMPROBABLE"
} else := "NEW_MODIFICATION_DATE_FV_REPLACES_ORIGINAL" if {
	g009_effective_status == "TYPE_III_IMPROBABLE_TO_PROBABLE"
} else := "NO_COST_UNLESS_MODIFIED_AWARD_VESTS_AT_MOD_DATE_FV" if {
	g009_effective_status == "TYPE_IV_IMPROBABLE_TO_IMPROBABLE"
} else := "NO_MODIFICATION_ACCOUNTING"

ambiguity_reasons contains "MODIFICATION_PROBABILITY_PAIR_UNCLEAR" if {
	g009_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	mod_active
	g009_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc718_modifications",
		"node_id": "ASC718-H005",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 718-20-35-3", "ASC 718-20-55-116"],
	}
}

cited_asc_pointers contains "ASC 718-20-35-3" if {
	mod_active
}

cited_asc_pointers contains "ASC 718-20-35-4" if {
	mod_active
	reclassification_outcome != "CLASSIFICATION_UNCHANGED"
}

cited_asc_pointers contains "ASC 718-20-55-116" if {
	g009_effective_status == "TYPE_I_PROBABLE_TO_PROBABLE"
}

cited_asc_pointers contains "ASC 718-20-55-117" if {
	g009_effective_status == "TYPE_II_PROBABLE_TO_IMPROBABLE"
}

cited_asc_pointers contains "ASC 718-20-55-118" if {
	g009_effective_status == "TYPE_III_IMPROBABLE_TO_PROBABLE"
}

cited_asc_pointers contains "ASC 718-20-55-119" if {
	g009_effective_status == "TYPE_IV_IMPROBABLE_TO_IMPROBABLE"
}

policy_violations := set()

_g009_emitted := ["ASC718-H005"] if {
	g009_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_g009_trace_status := "BLOCKED" if {
	g009_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

decision := {
	"scope_exception_status": g008_effective_status,
	"modification_type": g009_effective_status,
	"cost_basis_rule": cost_basis_rule,
	"reclassification_outcome": reclassification_outcome,
	"incremental_fair_value_usd": object.get(_m, "incremental_fair_value_usd", null),
}

proof_trace := {
	"ASC718-G008": {
		"status": "EVALUATED",
		"effective_status": g008_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC718-G009": {
		"status": _g009_trace_status,
		"effective_status": g009_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g009_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
