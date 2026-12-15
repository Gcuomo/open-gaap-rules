package usgaap.asc718.main

import rego.v1

import data.usgaap.asc718.classification
import data.usgaap.asc718.common
import data.usgaap.asc718.conditions
import data.usgaap.asc718.grant_date
import data.usgaap.asc718.modifications
import data.usgaap.asc718.private_entity
import data.usgaap.asc718.scope

# ---------------------------------------------------------------------------
# ASC 718 Share-Based Payment Master Pipeline (v0.1 — 6 Branches, 10 Gates)
# Strictly topic-isolated: zero cross-topic Rego imports.
# Strictly deterministic: zero Black-Scholes, lattice, Monte Carlo, or 409A math.
# ---------------------------------------------------------------------------

_h := input.facts.header

# Sequential Stage Activation (Short-Circuiting)
default stage_b001_executed := true

default stage_b002_executed := false

stage_b002_executed if {
	scope.g001_effective_status == "IN_SCOPE_ASC718"
}

default stage_b003_executed := false

stage_b003_executed if {
	stage_b002_executed
	grant_date.effective_status in {
		"GRANT_DATE_ESTABLISHED",
		"PRE_GRANT_SERVICE_INCEPTION_REMEASURE",
	}
}

default stage_b004_executed := false

stage_b004_executed if {
	stage_b003_executed
	classification.branch_classification in {
		"EQUITY_CLASSIFIED",
		"LIABILITY_CLASSIFIED",
	}
}

default stage_b005_executed := false

stage_b005_executed if {
	stage_b002_executed
	modifications.mod_active
}

default stage_b006_executed := false

stage_b006_executed if {
	stage_b003_executed
}

# Overall Award Classification with OVERRIDE_FIRST precedence across G004, G005, and G006 ("other" condition)
award_classification := "LIABILITY_CLASSIFIED" if {
	stage_b003_executed
	classification.branch_classification == "LIABILITY_CLASSIFIED"
} else := "LIABILITY_CLASSIFIED" if {
	stage_b004_executed
	conditions.forces_liability_override
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	stage_b003_executed
	classification.branch_classification == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EQUITY_CLASSIFIED" if {
	stage_b003_executed
} else := "NOT_APPLICABLE"

combined_liability_triggers := _base_triggers | _other_trigger

_base_triggers := classification.all_liability_triggers if {
	stage_b003_executed
} else := set()

_other_trigger := {"OTHER_VESTING_OR_EXERCISABILITY_CONDITION_OVERRIDE"} if {
	stage_b004_executed
	conditions.forces_liability_override
} else := set()

# Outbound Cross-Topic Handoffs
outbound_handoffs contains env if {
	some env in scope.outbound_handoffs
}

# Active Judgment Handoffs (Short-Circuited)
active_judgment_handoffs contains h if {
	some h in scope.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b002_executed
	some h in grant_date.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b003_executed
	some h in classification.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b004_executed
	some h in conditions.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b005_executed
	some h in modifications.active_judgment_handoffs
}

# Policy Violations
policy_violations contains v if {
	stage_b004_executed
	some v in conditions.policy_violations
}

policy_violations contains v if {
	stage_b006_executed
	some v in private_entity.policy_violations
}

# Cited Bare ASC Pointers (Executed Stages Only)
cited_asc_pointers contains p if {
	some p in scope.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b002_executed
	some p in grant_date.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b003_executed
	some p in classification.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b004_executed
	some p in conditions.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b005_executed
	some p in modifications.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b006_executed
	some p in private_entity.cited_asc_pointers
}

# Pipeline Status
pipeline_status := "PENDING_JUDGMENT" if {
	count(active_judgment_handoffs) > 0
} else := "ROUTED_TO_ASC710_CASH_BONUS" if {
	scope.g001_effective_status == "ROUTE_TO_ASC710_CASH_BONUS"
} else := "ROUTED_TO_ASC480" if {
	scope.g001_effective_status == "ROUTE_TO_ASC480"
} else := "ROUTED_TO_ASC815" if {
	scope.g001_effective_status == "ROUTE_TO_ASC815"
} else := "OUT_OF_SCOPE" if {
	scope.g001_effective_status == "OUT_OF_SCOPE"
} else := "NO_GRANT_DATE_NO_RECOGNITION" if {
	stage_b002_executed
	grant_date.effective_status == "NO_GRANT_DATE_NO_RECOGNITION"
} else := "RESOLVED_END_TO_END"

# Downstream Cross-Topic Hooks
hooks := {
	"asc606_customer_consideration": {
		"active": _hook_asc606_active,
		"asu_2025_04_applied": scope.asu_2025_04_active,
		"variable_consideration_constraint_bypassed": scope.asc606_vc_constraint_bypassed,
		"presentation": _hook_asc606_presentation,
	},
	"asc805_replacement_award": {
		"active": _hook_asc805_active,
		"status": _hook_asc805_status,
	},
	"asc740_tax": {
		"active": _hook_asc740_active,
	},
	"asc260_eps": {
		"active": _hook_asc260_active,
	},
}

default _hook_asc606_active := false

_hook_asc606_active if {
	stage_b002_executed
	scope.customer_asc606_revenue_reduction
}

_hook_asc606_presentation := "REVENUE_REDUCTION_NO_VC_CONSTRAINT" if {
	_hook_asc606_active
	scope.asc606_vc_constraint_bypassed
} else := "REVENUE_REDUCTION" if {
	_hook_asc606_active
} else := "NOT_APPLICABLE"

default _hook_asc805_active := false

_hook_asc805_active if {
	stage_b002_executed
	scope.hook_asc805_replacement_award
}

_hook_asc805_status := "RESERVED_HANDOFF_STUB" if {
	_hook_asc805_active
} else := "NOT_APPLICABLE"

default _hook_asc740_active := false

_hook_asc740_active if {
	stage_b002_executed
	common.is_yes(_h.has_tax_deduction_book_tax_difference)
}

default _hook_asc260_active := false

_hook_asc260_active if {
	stage_b002_executed
	common.is_yes(_h.has_dilutive_share_impact)
}

# Measurement Basis Summary (incorporating Non-PBE Intrinsic Value Election)
measurement_basis := "INTRINSIC_VALUE_NON_PBE_ELECTION" if {
	stage_b006_executed
	award_classification == "LIABILITY_CLASSIFIED"
	"INTRINSIC_VALUE_FOR_LIABILITIES" in private_entity.elected_expedients
} else := "FAIR_VALUE_PERIOD_END_REMEASUREMENT" if {
	stage_b003_executed
	award_classification == "LIABILITY_CLASSIFIED"
} else := "FAIR_VALUE_PERIOD_END_REMEASUREMENT_UNTIL_GRANT_DATE" if {
	stage_b002_executed
	grant_date.period_end_remeasurement_required
} else := "GRANT_DATE_FAIR_VALUE_FIXED" if {
	stage_b003_executed
	award_classification == "EQUITY_CLASSIFIED"
} else := "NOT_APPLICABLE"

_stage_status(executed, st) := st if {
	executed
} else := "SHORT_CIRCUITED"

decision := {
	"pipeline_status": pipeline_status,
	"award_id": _h.award_id,
	"award_instrument_type": _h.award_instrument_type,
	"scope_status": scope.g001_effective_status,
	"counterparty_routing": _stage_status(stage_b002_executed, scope.g002_effective_status),
	"grant_date_status": _stage_status(stage_b002_executed, grant_date.effective_status),
	"period_end_remeasurement_required": _decision_remeasure,
	"award_classification": award_classification,
	"liability_triggers": sort([t | some t in combined_liability_triggers]),
	"measurement_basis": measurement_basis,
	"vesting_condition_taxonomy": _stage_status(stage_b004_executed, conditions.g006_effective_status),
	"active_condition_types": _decision_cond_types,
	"attribution_method": _stage_status(stage_b004_executed, conditions.attribution_method),
	"forfeiture_policy_outcome": _stage_status(stage_b004_executed, conditions.forfeiture_policy_outcome),
	"modification_outcome": _decision_mod,
	"non_pbe_status": _stage_status(stage_b006_executed, private_entity.effective_status),
	"elected_non_pbe_expedients": _decision_expedients,
	"exogenous_valuation_boundary": grant_date.exogenous_valuation_boundary,
	"hooks": hooks,
	"outbound_handoffs": [env | some env in outbound_handoffs],
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
}

_decision_remeasure := grant_date.period_end_remeasurement_required if {
	stage_b002_executed
} else := false

_decision_cond_types := sort([t | some t in conditions.active_condition_types]) if {
	stage_b004_executed
} else := []

_decision_mod := modifications.decision if {
	stage_b005_executed
} else := null

_decision_expedients := sort([e | some e in private_entity.elected_expedients]) if {
	stage_b006_executed
} else := []

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC718-B001..B006, G001..G010)
# ---------------------------------------------------------------------------

_branch_status(executed, blocked) := "EXPLICITLY_PRUNED" if {
	not executed
} else := "BLOCKED" if {
	blocked
} else := "EVALUATED"

_pruned_gate(reason) := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": reason,
	"pruned_by_leaf": null,
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_gate_or_pruned(executed, trace_obj) := trace_obj if {
	executed
} else := _pruned_gate("PRUNED_UPSTREAM_SHORT_CIRCUIT")

_pt_branches := {
	"ASC718-B001": {
		"status": _branch_status(stage_b001_executed, scope.g001_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC718-B002": {
		"status": _branch_status(stage_b002_executed, grant_date.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC718-B003": {
		"status": _branch_status(stage_b003_executed, classification.branch_classification == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC718-B004": {
		"status": _branch_status(stage_b004_executed, conditions.g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC718-B005": {
		"status": _branch_status(stage_b005_executed, modifications.g009_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC718-B006": {
		"status": _branch_status(stage_b006_executed, false),
		"pruned_by_leaf": null,
	},
}

_pt_gates := {
	"ASC718-G001": scope.proof_trace["ASC718-G001"],
	"ASC718-G002": _gate_or_pruned(stage_b002_executed, scope.proof_trace["ASC718-G002"]),
	"ASC718-G003": _gate_or_pruned(stage_b002_executed, grant_date.proof_trace["ASC718-G003"]),
	"ASC718-G004": _gate_or_pruned(stage_b003_executed, classification.proof_trace["ASC718-G004"]),
	"ASC718-G005": _gate_or_pruned(stage_b003_executed, classification.proof_trace["ASC718-G005"]),
	"ASC718-G006": _gate_or_pruned(stage_b004_executed, conditions.proof_trace["ASC718-G006"]),
	"ASC718-G007": _gate_or_pruned(stage_b004_executed, conditions.proof_trace["ASC718-G007"]),
	"ASC718-G008": _gate_or_pruned(stage_b005_executed, modifications.proof_trace["ASC718-G008"]),
	"ASC718-G009": _gate_or_pruned(stage_b005_executed, modifications.proof_trace["ASC718-G009"]),
	"ASC718-G010": _gate_or_pruned(stage_b006_executed, private_entity.proof_trace["ASC718-G010"]),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC718-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
