package usgaap.asc350.main

import rego.v1

import data.usgaap.asc350.common
import data.usgaap.asc350.crypto_assets
import data.usgaap.asc350.general_intangibles
import data.usgaap.asc350.goodwill
import data.usgaap.asc350.internal_use_software
import data.usgaap.asc350.private_entity
import data.usgaap.asc350.scope

# ---------------------------------------------------------------------------
# ASC 350 Intangibles—Goodwill and Other Master Pipeline (v0.1 — 6 Branches, 10 Gates)
# Strictly topic-isolated: zero cross-topic Rego imports.
# Strictly deterministic: zero DCF, relief-from-royalty, MPEEM, or amortization schedule math.
# ---------------------------------------------------------------------------

_h := input.facts.header

# Sequential & Subtopic-Routed Stage Activation
default stage_b001_executed := true

default stage_b002_g002_executed := false

stage_b002_g002_executed if {
	scope.g001_effective_status == "ROUTE_GOODWILL_350_20"
}

default stage_b002_g003_executed := false

stage_b002_g003_executed if {
	stage_b002_g002_executed
	goodwill.g002_effective_status == "PROCEED_TO_QUANTITATIVE_IMPAIRMENT_TEST"
}

default stage_b005_executed := false

stage_b005_executed if {
	scope.g001_effective_status == "ROUTE_CRYPTO_ASSET_350_60"
}

default stage_b003_executed := false

stage_b003_executed if {
	scope.g001_effective_status == "ROUTE_GENERAL_INTANGIBLE_350_30"
}

stage_b003_executed if {
	stage_b005_executed
	crypto_assets.g009_effective_status == "FALLBACK_ASC350_30_COST_LESS_IMPAIRMENT"
}

default stage_b004_executed := false

stage_b004_executed if {
	scope.g001_effective_status == "ROUTE_INTERNAL_USE_SOFTWARE_350_40"
}

default stage_b006_executed := false

stage_b006_executed if {
	scope.g001_effective_status == "ROUTE_GOODWILL_350_20"
}

# Outbound Cross-Topic Handoffs (H001->ASC805, H002->ASC360, H003->ASC985-20, H004->ASC730, H005->ASC740)
outbound_handoffs contains env if {
	some env in scope.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b003_executed
	some env in general_intangibles.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b004_executed
	some env in internal_use_software.outbound_handoffs
}

outbound_handoffs contains env if {
	stage_b006_executed
	some env in private_entity.outbound_handoffs
}

_asc740_tax_basis_active := true if {
	common.is_yes(_h.has_intangible_book_tax_basis_difference)
} else := false

outbound_handoffs contains env if {
	_asc740_tax_basis_active
	env := {
		"handoff_id": "ASC350-H005",
		"handoff_type": "DOWNSTREAM_STUBS",
		"caller_topic": "ASC_350",
		"callee_topic": "ASC_740",
		"callee_port": "intangible_tax_basis.hooks",
		"authority_pointers": ["ASC 740-10-25-3", "ASC 350-20-35-1"],
		"payload": {
			"asset_case_id": _h.asset_case_id,
			"has_intangible_book_tax_basis_difference": true,
		},
	}
}

# Active Judgment Handoffs & Policy Violations
active_judgment_handoffs := set()

policy_violations contains v if {
	stage_b002_g003_executed
	some v in goodwill.policy_violations
}

policy_violations contains v if {
	stage_b003_executed
	some v in general_intangibles.policy_violations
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
	stage_b002_g002_executed
	some p in goodwill.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b003_executed
	some p in general_intangibles.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b004_executed
	some p in internal_use_software.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b005_executed
	some p in crypto_assets.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage_b006_executed
	some p in private_entity.cited_asc_pointers
}

cited_asc_pointers contains "ASC 740-10-25-3" if {
	_asc740_tax_basis_active
}

# Pipeline Status
pipeline_status := "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20" if {
	scope.g001_effective_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
} else := "CARVE_OUT_RD_SOFTWARE_ASC730" if {
	scope.g001_effective_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
} else := "RESOLVED_WITH_POLICY_VIOLATIONS" if {
	count(policy_violations) > 0
} else := "RESOLVED_END_TO_END"

# Downstream Cross-Topic Hooks
_hook_asc805_active := true if {
	stage_b006_executed
	private_entity.asc805_pcc_pairing_active
} else := false

_hook_asc360_active := true if {
	stage_b003_executed
	general_intangibles.asc360_handoff_required
} else := true if {
	stage_b004_executed
	internal_use_software.stalled_software_asc360_handoff
} else := false

_hook_asc985_20_active := true if {
	scope.g001_effective_status == "CARVE_OUT_EXTERNAL_USE_SOFTWARE_ASC985_20"
} else := true if {
	stage_b004_executed
	internal_use_software.later_external_marketing_asc985_handoff
} else := false

_hook_asc730_active := true if {
	scope.g001_effective_status == "CARVE_OUT_RD_SOFTWARE_ASC730"
} else := false

hooks := {
	"asc805_goodwill_and_pcc_pairing": {
		"active": _hook_asc805_active,
		"handoff_id": "ASC350-H001",
		"outcome": _stage_status(stage_b006_executed, private_entity.g010_effective_status),
	},
	"asc360_long_lived_impairment": {
		"active": _hook_asc360_active,
		"handoff_id": "ASC350-H002",
	},
	"asc985_20_external_software": {
		"active": _hook_asc985_20_active,
		"handoff_id": "ASC350-H003",
	},
	"asc730_rd_software": {
		"active": _hook_asc730_active,
		"handoff_id": "ASC350-H004",
	},
	"asc740_intangible_tax_basis": {
		"active": _asc740_tax_basis_active,
		"handoff_id": "ASC350-H005",
	},
}

_stage_status(executed, st) := st if {
	executed
} else := "SHORT_CIRCUITED"

_decision_partial_disposal := goodwill.partial_disposal_goodwill_allocation_required if {
	stage_b002_g002_executed
} else := false

_decision_pre_reclass_imp := general_intangibles.pre_reclass_impairment_loss_recognized if {
	stage_b003_executed
} else := false

_decision_asu2025_06 := internal_use_software.asu_2025_06_active if {
	stage_b004_executed
} else := false

_decision_ineligible_expensed := internal_use_software.ineligible_costs_expensed if {
	stage_b004_executed
} else := false

_decision_crypto_fvni_sep := crypto_assets.fvni_separate_presentation_ready if {
	stage_b005_executed
} else := false

_decision_pcc_alts := sort([a | some a in private_entity.elected_alternatives]) if {
	stage_b006_executed
} else := []

decision := {
	"pipeline_status": pipeline_status,
	"asset_case_id": _h.asset_case_id,
	"scope_subtopic_status": scope.g001_effective_status,
	"goodwill_trigger_step0_status": _stage_status(stage_b002_g002_executed, goodwill.g002_effective_status),
	"goodwill_quantitative_status": _stage_status(stage_b002_g003_executed, goodwill.g003_effective_status),
	"goodwill_partial_disposal_allocation_required": _decision_partial_disposal,
	"general_intangible_useful_life_status": _stage_status(stage_b003_executed, general_intangibles.g004_effective_status),
	"general_intangible_residual_value_basis": _stage_status(stage_b003_executed, general_intangibles.residual_value_basis),
	"general_intangible_impairment_status": _stage_status(stage_b003_executed, general_intangibles.g005_effective_status),
	"pre_reclass_impairment_loss_recognized": _decision_pre_reclass_imp,
	"cca_scoping_status": _stage_status(stage_b004_executed, internal_use_software.g006_effective_status),
	"software_capitalization_gate_status": _stage_status(stage_b004_executed, internal_use_software.g007_effective_status),
	"asu_2025_06_active": _decision_asu2025_06,
	"software_cost_eligibility_status": _stage_status(stage_b004_executed, internal_use_software.g008_effective_status),
	"ineligible_software_costs_expensed": _decision_ineligible_expensed,
	"crypto_scope_status": _stage_status(stage_b005_executed, crypto_assets.g009_effective_status),
	"crypto_fvni_separate_presentation_ready": _decision_crypto_fvni_sep,
	"non_pbe_goodwill_status": _stage_status(stage_b006_executed, private_entity.g010_effective_status),
	"non_pbe_elected_alternatives": _decision_pcc_alts,
	"exogenous_valuation_boundary": common.exogenous_valuation_boundary,
	"hooks": hooks,
	"outbound_handoffs": [env | some env in outbound_handoffs],
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": sort([p | some p in cited_asc_pointers]),
}

# ---------------------------------------------------------------------------
# Structured Proof Trace (Keyed by Immutable ASC350-B001..B006, G001..G010)
# ---------------------------------------------------------------------------

_branch_status(executed) := "EVALUATED" if {
	executed
} else := "EXPLICITLY_PRUNED"

_pruned_gate(reason) := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": reason,
	"pruned_by_leaf": null,
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_gate_or_pruned(executed, trace_obj) := trace_obj if {
	executed
} else := _pruned_gate("PRUNED_UPSTREAM_SUBTOPIC_ROUTE")

_pt_branches := {
	"ASC350-B001": {
		"status": _branch_status(stage_b001_executed),
		"pruned_by_leaf": null,
	},
	"ASC350-B002": {
		"status": _branch_status(stage_b002_g002_executed),
		"pruned_by_leaf": null,
	},
	"ASC350-B003": {
		"status": _branch_status(stage_b003_executed),
		"pruned_by_leaf": null,
	},
	"ASC350-B004": {
		"status": _branch_status(stage_b004_executed),
		"pruned_by_leaf": null,
	},
	"ASC350-B005": {
		"status": _branch_status(stage_b005_executed),
		"pruned_by_leaf": null,
	},
	"ASC350-B006": {
		"status": _branch_status(stage_b006_executed),
		"pruned_by_leaf": null,
	},
}

_pt_gates := {
	"ASC350-G001": scope.proof_trace["ASC350-G001"],
	"ASC350-G002": _gate_or_pruned(stage_b002_g002_executed, goodwill.proof_trace["ASC350-G002"]),
	"ASC350-G003": _gate_or_pruned(stage_b002_g003_executed, goodwill.proof_trace["ASC350-G003"]),
	"ASC350-G004": _gate_or_pruned(stage_b003_executed, general_intangibles.proof_trace["ASC350-G004"]),
	"ASC350-G005": _gate_or_pruned(stage_b003_executed, general_intangibles.proof_trace["ASC350-G005"]),
	"ASC350-G006": _gate_or_pruned(stage_b004_executed, internal_use_software.proof_trace["ASC350-G006"]),
	"ASC350-G007": _gate_or_pruned(stage_b004_executed, internal_use_software.proof_trace["ASC350-G007"]),
	"ASC350-G008": _gate_or_pruned(stage_b004_executed, internal_use_software.proof_trace["ASC350-G008"]),
	"ASC350-G009": _gate_or_pruned(stage_b005_executed, crypto_assets.proof_trace["ASC350-G009"]),
	"ASC350-G010": _gate_or_pruned(stage_b006_executed, private_entity.proof_trace["ASC350-G010"]),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC350-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
