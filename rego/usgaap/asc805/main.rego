package usgaap.asc805.main

import rego.v1

import data.usgaap.asc805.acquirer
import data.usgaap.asc805.common
import data.usgaap.asc805.consideration
import data.usgaap.asc805.measurement_period
import data.usgaap.asc805.private_entity
import data.usgaap.asc805.recognition_exceptions
import data.usgaap.asc805.scope_business

# ---------------------------------------------------------------------------
# ASC 805 Business Combinations Master Pipeline (v0.1 — 6 Branches, 10 Gates)
# Strictly topic-isolated: zero cross-topic Rego imports.
# Strictly deterministic: zero MPEEM, relief-from-royalty, Monte Carlo, Black-Scholes, or PV math.
# ---------------------------------------------------------------------------

_h := input.facts.header

# Sequential Stage Activation (Short-Circuiting)
default stage_b001_g001_executed := true

default stage_b001_g002_executed := false

stage_b001_g002_executed if {
	scope_business.g001_effective_status == "IN_SCOPE_EVALUATE_BUSINESS_DEFINITION"
}

default acquisition_method_active := false

acquisition_method_active if {
	stage_b001_g002_executed
	scope_business.g002_effective_status == "BUSINESS_COMBINATION_IN_SCOPE"
}

stage_b002_executed := acquisition_method_active
stage_b003_executed := acquisition_method_active
stage_b004_executed := acquisition_method_active
stage_b005_executed := acquisition_method_active
stage_b006_executed := acquisition_method_active

# Outbound Cross-Topic Handoffs (H001->ASC718, H002->ASC842, H003->ASC606, H004->ASC805-50, H005->Downstream)
outbound_handoffs contains env if {
	some env in scope_business.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b003_executed
	some env in consideration.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b004_executed
	some env in recognition_exceptions.outbound_handoffs
}

_any_downstream_stub_active if {
	stage_b004_executed
	common.is_yes(_h.has_acquisition_deferred_tax_impact)
}

_any_downstream_stub_active if {
	stage_b004_executed
	common.is_yes(_h.triggers_asc810_consolidation_entry)
}

_any_downstream_stub_active if {
	stage_b006_executed
	private_entity.pcc_goodwill_hook_active
}

_any_downstream_stub_active if {
	stage_b004_executed
	common.is_yes(_h.meets_sec_reg_sx_rule_3_05_significance)
}

_dtl_active := true if {
	stage_b004_executed
	common.is_yes(_h.has_acquisition_deferred_tax_impact)
} else := false

_consolidation_active := true if {
	stage_b004_executed
	common.is_yes(_h.triggers_asc810_consolidation_entry)
} else := false

_pcc_gw_active := true if {
	stage_b006_executed
	private_entity.pcc_goodwill_hook_active
} else := false

_sec_sx_active := true if {
	stage_b004_executed
	common.is_yes(_h.meets_sec_reg_sx_rule_3_05_significance)
} else := false

outbound_handoffs contains env if {
	_any_downstream_stub_active
	env := {
		"handoff_id": "ASC805-H005",
		"handoff_type": "DOWNSTREAM_STUBS",
		"caller_topic": "ASC_805",
		"callee_topic": "DOWNSTREAM_STUBS",
		"callee_port": "downstream_post_combination.hooks",
		"authority_pointers": ["ASC 740-10-25-3", "ASC 810-10-15-8", "ASC 350-20-15-4"],
		"payload": {
			"transaction_id": _h.transaction_id,
			"asc740_acquisition_dtl": _dtl_active,
			"asc810_consolidation": _consolidation_active,
			"asc350_pcc_goodwill": _pcc_gw_active,
			"sec_sx_rule_3_05_note": _sec_sx_active,
		},
	}
}

# Active Judgment Handoffs (Short-Circuited)
active_judgment_handoffs contains h if {
	some h in scope_business.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b003_executed
	some h in consideration.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage_b004_executed
	some h in recognition_exceptions.active_judgment_handoffs
}

# Policy Violations
policy_violations contains v if {
	stage_b004_executed
	some v in recognition_exceptions.policy_violations
}

policy_violations contains v if {
	stage_b006_executed
	some v in private_entity.policy_violations
}

# Cited Bare ASC Pointers (Executed Stages Only)
cited_asc_pointers contains p if {
	some p in scope_business.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b002_executed
	some p in acquirer.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b003_executed
	some p in consideration.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b004_executed
	some p in recognition_exceptions.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b005_executed
	some p in measurement_period.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b006_executed
	some p in private_entity.cited_asc_pointers
}

# Pipeline Status
pipeline_status := "PENDING_JUDGMENT" if {
	count(active_judgment_handoffs) > 0
} else := "CARVE_OUT_COMMON_CONTROL_ASC805_50_CARRYOVER" if {
	scope_business.g001_effective_status == "CARVE_OUT_COMMON_CONTROL_ASC805_50_CARRYOVER"
} else := "CARVE_OUT_JV_FORMATION_ASU2023_05_NEW_BASIS" if {
	scope_business.g001_effective_status == "CARVE_OUT_JV_FORMATION_ASU2023_05_NEW_BASIS"
} else := "CARVE_OUT_NFP_COMBINATION_ASC958_805" if {
	scope_business.g001_effective_status == "CARVE_OUT_NFP_COMBINATION_ASC958_805"
} else := "OUT_OF_SCOPE_NO_CONTROL_ASC810" if {
	scope_business.g001_effective_status == "OUT_OF_SCOPE_NO_CONTROL_ASC810"
} else := "ROUTE_ASSET_ACQUISITION_ASC805_50" if {
	stage_b001_g002_executed
	scope_business.g002_effective_status == "ROUTE_ASSET_ACQUISITION_ASC805_50"
} else := "RESOLVED_END_TO_END"

# Downstream Cross-Topic Hooks
_hook_asc718_active := true if {
	stage_b003_executed
	consideration.asc718_handoff_required
} else := false

_hook_asc842_active := true if {
	stage_b004_executed
	recognition_exceptions.asc842_handoff_required
} else := false

_hook_asc606_active := true if {
	stage_b004_executed
	recognition_exceptions.asc606_handoff_required
} else := false

hooks := {
	"asc718_replacement_awards": {
		"active": _hook_asc718_active,
		"handoff_id": "ASC805-H001",
		"outcome": _stage_status(stage_b003_executed, consideration.g005_effective_status),
	},
	"asc842_acquired_leases": {
		"active": _hook_asc842_active,
		"handoff_id": "ASC805-H002",
		"outcome": _stage_status(stage_b004_executed, recognition_exceptions.g007_effective_status),
	},
	"asc606_acquired_revenue_contracts": {
		"active": _hook_asc606_active,
		"handoff_id": "ASC805-H003",
		"outcome": _stage_status(stage_b004_executed, recognition_exceptions.g008_effective_status),
	},
	"asc740_acquisition_dtl": {
		"active": _dtl_active,
	},
	"asc810_consolidation": {
		"active": _consolidation_active,
	},
	"asc350_pcc_goodwill": {
		"active": _pcc_gw_active,
	},
	"sec_sx_rule_3_05_note": {
		"active": _sec_sx_active,
		"divergence_note": "SEC Reg S-X 11-01(d) business definition can differ from ASU 2017-01 asset acquisition screen.",
	},
}

_stage_status(executed, st) := st if {
	executed
} else := "SHORT_CIRCUITED"

_decision_costs_expensed := consideration.acquisition_costs_expensed if {
	stage_b003_executed
} else := false

_decision_preexisting_settled := consideration.preexisting_relationship_settled_separately if {
	stage_b003_executed
} else := false

_decision_step_remeasure := recognition_exceptions.step_acquisition_remeasurement_required if {
	stage_b004_executed
} else := false

_decision_asu2025_03 := acquirer.asu_2025_03_vie_override_applied if {
	stage_b002_executed
} else := false

_decision_asu2021_08_exp := sort([e | some e in recognition_exceptions.asu_2021_08_expedients_elected]) if {
	stage_b004_executed
} else := []

_decision_pcc_subsumed := sort([c | some c in private_entity.subsumed_into_goodwill_categories]) if {
	stage_b006_executed
} else := []

decision := {
	"pipeline_status": pipeline_status,
	"transaction_id": _h.transaction_id,
	"scope_status": scope_business.g001_effective_status,
	"business_definition_status": _stage_status(stage_b001_g002_executed, scope_business.g002_effective_status),
	"screen_test_outcome": _stage_status(stage_b001_g002_executed, scope_business.screen_test_outcome),
	"accounting_acquirer_status": _stage_status(stage_b002_executed, acquirer.effective_status),
	"asu_2025_03_vie_override_applied": _decision_asu2025_03,
	"consideration_earnout_status": _stage_status(stage_b003_executed, consideration.g004_effective_status),
	"acquisition_costs_expensed": _decision_costs_expensed,
	"preexisting_relationship_settled_separately": _decision_preexisting_settled,
	"replacement_awards_status": _stage_status(stage_b003_executed, consideration.g005_effective_status),
	"goodwill_or_bargain_status": _stage_status(stage_b004_executed, recognition_exceptions.g006_effective_status),
	"intangible_recognition_outcome": _stage_status(stage_b004_executed, recognition_exceptions.intangible_recognition_outcome),
	"step_acquisition_remeasurement_required": _decision_step_remeasure,
	"acquired_leases_status": _stage_status(stage_b004_executed, recognition_exceptions.g007_effective_status),
	"acquired_lease_off_market_treatment": _stage_status(stage_b004_executed, recognition_exceptions.acquired_lease_off_market_treatment),
	"acquired_revenue_status": _stage_status(stage_b004_executed, recognition_exceptions.g008_effective_status),
	"asu_2021_08_expedients_elected": _decision_asu2021_08_exp,
	"measurement_period_status": _stage_status(stage_b005_executed, measurement_period.effective_status),
	"pushdown_accounting_status": _stage_status(stage_b005_executed, measurement_period.pushdown_accounting_status),
	"non_pbe_pcc_status": _stage_status(stage_b006_executed, private_entity.effective_status),
	"pcc_subsumed_into_goodwill_categories": _decision_pcc_subsumed,
	"exogenous_valuation_boundary": common.exogenous_valuation_boundary,
	"hooks": hooks,
	"outbound_handoffs": [env | some env in outbound_handoffs],
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
}

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC805-B001..B006, G001..G010)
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
	"ASC805-B001": {
		"status": _branch_status(stage_b001_g001_executed, scope_business.g002_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC805-B002": {
		"status": _branch_status(stage_b002_executed, false),
		"pruned_by_leaf": null,
	},
	"ASC805-B003": {
		"status": _branch_status(stage_b003_executed, consideration.g005_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC805-B004": {
		"status": _branch_status(stage_b004_executed, recognition_exceptions.g006_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"),
		"pruned_by_leaf": null,
	},
	"ASC805-B005": {
		"status": _branch_status(stage_b005_executed, false),
		"pruned_by_leaf": null,
	},
	"ASC805-B006": {
		"status": _branch_status(stage_b006_executed, false),
		"pruned_by_leaf": null,
	},
}

_pt_gates := {
	"ASC805-G001": scope_business.proof_trace["ASC805-G001"],
	"ASC805-G002": _gate_or_pruned(stage_b001_g002_executed, scope_business.proof_trace["ASC805-G002"]),
	"ASC805-G003": _gate_or_pruned(stage_b002_executed, acquirer.proof_trace["ASC805-G003"]),
	"ASC805-G004": _gate_or_pruned(stage_b003_executed, consideration.proof_trace["ASC805-G004"]),
	"ASC805-G005": _gate_or_pruned(stage_b003_executed, consideration.proof_trace["ASC805-G005"]),
	"ASC805-G006": _gate_or_pruned(stage_b004_executed, recognition_exceptions.proof_trace["ASC805-G006"]),
	"ASC805-G007": _gate_or_pruned(stage_b004_executed, recognition_exceptions.proof_trace["ASC805-G007"]),
	"ASC805-G008": _gate_or_pruned(stage_b004_executed, recognition_exceptions.proof_trace["ASC805-G008"]),
	"ASC805-G009": _gate_or_pruned(stage_b005_executed, measurement_period.proof_trace["ASC805-G009"]),
	"ASC805-G010": _gate_or_pruned(stage_b006_executed, private_entity.proof_trace["ASC805-G010"]),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC805-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
