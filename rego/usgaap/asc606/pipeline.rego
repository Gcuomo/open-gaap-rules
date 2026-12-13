package usgaap.asc606.pipeline

import rego.v1

import data.usgaap.asc606.overlays.asc340_40_costs
import data.usgaap.asc606.overlays.principal_vs_agent
import data.usgaap.asc606.overlays.warranties_and_rights
import data.usgaap.asc606.step0_scope
import data.usgaap.asc606.step1_contract
import data.usgaap.asc606.step2_obligations
import data.usgaap.asc606.step3_price
import data.usgaap.asc606.step4_allocation
import data.usgaap.asc606.step5_recognition

# ---------------------------------------------------------------------------
# Sequential Demand-Driven Stage Activation (Strict Short-Circuiting)
# ---------------------------------------------------------------------------

stage0_executed := true

default stage1_executed := false

stage1_executed if {
	step0_scope.effective_status in {"IN_SCOPE_FULL", "PARTIAL_SCOPE_BIFURCATE"}
}

default stage2_executed := false

stage2_executed if {
	stage1_executed
	step1_contract.effective_status == "CONTRACT_EXISTS"
}

default stage3_executed := false

stage3_executed if {
	stage2_executed
	step2_obligations.effective_status == "OBLIGATIONS_IDENTIFIED"
	principal_vs_agent.effective_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

default stage4_executed := false

stage4_executed if {
	stage3_executed
	step3_price.effective_status == "TRANSACTION_PRICE_DETERMINED"
}

default stage5_executed := false

stage5_executed if {
	stage4_executed
	step4_allocation.effective_status in {"ALLOCATION_METHOD_RESOLVED", "SINGLE_PO_NO_ALLOCATION_NEEDED"}
}

# ---------------------------------------------------------------------------
# Pipeline Status & Minimal Active Judgment Handoffs
# ---------------------------------------------------------------------------

pipeline_status := "OUT_OF_SCOPE" if {
	step0_scope.effective_status == "OUT_OF_SCOPE"
} else := "CONTRACT_NOT_EXIST" if {
	stage1_executed
	step1_contract.effective_status == "CONTRACT_NOT_EXIST"
} else := "RESOLVED_END_TO_END" if {
	stage5_executed
	step5_recognition.effective_status == "ALL_ITEMS_RESOLVED"
	asc340_40_costs.effective_status != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "PENDING_JUDGMENT"

active_judgment_handoffs contains h if {
	step0_scope.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step0_scope.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage1_executed
	step1_contract.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step1_contract.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage2_executed
	step2_obligations.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step2_obligations.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage2_executed
	principal_vs_agent.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in principal_vs_agent.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage3_executed
	step3_price.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step3_price.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage4_executed
	step4_allocation.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step4_allocation.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage5_executed
	step5_recognition.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in step5_recognition.active_judgment_handoffs
}

active_judgment_handoffs contains h if {
	stage5_executed
	asc340_40_costs.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in asc340_40_costs.active_judgment_handoffs
}

# ---------------------------------------------------------------------------
# Aggregated Policy Violations (Executed Stages Only)
# ---------------------------------------------------------------------------

policy_violations contains v if {
	some v in step0_scope.policy_violations
}

policy_violations contains v if {
	stage1_executed
	some v in step1_contract.policy_violations
}

policy_violations contains v if {
	stage2_executed
	some v in step2_obligations.policy_violations
}

policy_violations contains v if {
	stage2_executed
	some v in principal_vs_agent.policy_violations
}

policy_violations contains v if {
	stage3_executed
	some v in step3_price.policy_violations
}

policy_violations contains v if {
	stage4_executed
	some v in step4_allocation.policy_violations
}

policy_violations contains v if {
	stage5_executed
	some v in step5_recognition.policy_violations
}

policy_violations contains v if {
	stage5_executed
	some v in asc340_40_costs.policy_violations
}

# ---------------------------------------------------------------------------
# Aggregated Bare ASC Pointers (Executed Stages Only)
# ---------------------------------------------------------------------------

cited_asc_pointers contains p if {
	some p in step0_scope.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage1_executed
	some p in step1_contract.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage2_executed
	some p in step2_obligations.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage2_executed
	some p in principal_vs_agent.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage3_executed
	some p in step3_price.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage4_executed
	some p in step4_allocation.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage5_executed
	some item_res in step5_recognition.item_results
	some p in item_res.cited_asc_pointers
}

cited_asc_pointers contains p if {
	stage5_executed
	some p in asc340_40_costs.cited_asc_pointers
}

# ---------------------------------------------------------------------------
# Lazy Per-Stage Audit Trace
# ---------------------------------------------------------------------------

_skipped_stage := {
	"executed": false,
	"raw_status": "SKIPPED_SHORT_CIRCUIT",
	"effective_status": "SKIPPED_SHORT_CIRCUIT",
}

_stage1_trace := {
	"executed": true,
	"raw_status": step1_contract.raw_status,
	"effective_status": step1_contract.effective_status,
} if {
	stage1_executed
} else := _skipped_stage

_stage2_trace := {
	"executed": true,
	"raw_status": step2_obligations.raw_status,
	"effective_status": step2_obligations.effective_status,
	"effective_po_count": step2_obligations.effective_po_count,
} if {
	stage2_executed
} else := _skipped_stage

_pa_trace := {
	"executed": true,
	"raw_status": principal_vs_agent.raw_status,
	"effective_status": principal_vs_agent.effective_status,
} if {
	stage2_executed
} else := _skipped_stage

_stage3_trace := {
	"executed": true,
	"raw_status": step3_price.raw_status,
	"effective_status": step3_price.effective_status,
} if {
	stage3_executed
} else := _skipped_stage

_stage4_trace := {
	"executed": true,
	"raw_status": step4_allocation.raw_status,
	"effective_status": step4_allocation.effective_status,
} if {
	stage4_executed
} else := _skipped_stage

_stage5_trace := {
	"executed": true,
	"raw_status": step5_recognition.raw_status,
	"effective_status": step5_recognition.effective_status,
} if {
	stage5_executed
} else := _skipped_stage

_costs_trace := {
	"executed": true,
	"raw_status": asc340_40_costs.raw_status,
	"effective_status": asc340_40_costs.effective_status,
} if {
	stage5_executed
} else := _skipped_stage

stage_trace := {
	"step0_scope": {
		"executed": stage0_executed,
		"raw_status": step0_scope.raw_status,
		"effective_status": step0_scope.effective_status,
	},
	"step1_contract": _stage1_trace,
	"step2_obligations": _stage2_trace,
	"principal_vs_agent": _pa_trace,
	"step3_price": _stage3_trace,
	"step4_allocation": _stage4_trace,
	"step5_recognition": _stage5_trace,
	"asc340_40_costs": _costs_trace,
}

_step5_outcomes := {item_id: res.effective_status |
	some item_id, res in step5_recognition.item_results
} if {
	stage5_executed
} else := {}

_pa_outcomes := {item_id: res.effective_status |
	some item_id, res in principal_vs_agent.item_results
} if {
	stage2_executed
} else := {}

_cash_treatment := step1_contract.cash_accounting_treatment if {
	stage1_executed
} else := "SKIPPED_SHORT_CIRCUIT"

# ---------------------------------------------------------------------------
# Standardized Output Balance Metadata Tags (Wave B — ASC 830/740/810/260)
# ---------------------------------------------------------------------------

_shared_txn_ctx := object.get(object.get(input, "shared_context", {}), "transaction", {})

_counterparty_entity_id := object.get(_shared_txn_ctx, "counterparty_entity_id", null) if {
	object.get(_shared_txn_ctx, "counterparty_is_related_party", "NO") == "YES"
} else := null

_eps_class := "OPTIONS_WARRANTS" if {
	object.get(_shared_txn_ctx, "contains_noncash_equity_consideration", "NO") == "YES"
} else := "NONE"

_base_balance_tags := {
	"contract_liability": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "DEFERRED_REV_451C",
		"counterparty_entity_id": _counterparty_entity_id,
		"eps_instrument_class": _eps_class,
	},
	"contract_asset": {
		"fx_monetary_class": "MONETARY",
		"tax_basis_rule_tag": "STANDARD_ACCRUAL",
		"counterparty_entity_id": _counterparty_entity_id,
		"eps_instrument_class": _eps_class,
	},
	"trade_receivable": {
		"fx_monetary_class": "MONETARY",
		"tax_basis_rule_tag": "STANDARD_ACCRUAL",
		"counterparty_entity_id": _counterparty_entity_id,
		"eps_instrument_class": _eps_class,
	},
	"revenue": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "STANDARD_ACCRUAL",
		"counterparty_entity_id": _counterparty_entity_id,
		"eps_instrument_class": _eps_class,
	},
}

_cap_commission_tag := {
	"capitalized_commission_340_40": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "CAP_COMMISSION_340_40",
		"counterparty_entity_id": _counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	_costs_trace.effective_status in {
		"CAPITALIZE_AND_AMORTIZE",
		"CAPITALIZE_AND_AMORTIZE_OVER_INITIAL_TERM",
		"CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
	}
} else := {}

balance_metadata_tags := object.union(_base_balance_tags, _cap_commission_tag)

decision := {
	"pipeline_status": pipeline_status,
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_violations": policy_violations,
	"cited_asc_pointers": cited_asc_pointers,
	"stage_trace": stage_trace,
	"item_recognition_outcomes": _step5_outcomes,
	"principal_agent_outcomes": _pa_outcomes,
	"cost_treatment": _costs_trace.effective_status,
	"cash_accounting_treatment": _cash_treatment,
	"balance_metadata_tags": balance_metadata_tags,
}


# ---------------------------------------------------------------------------
# Aggregated Structured Proof Trace (Wave A1)
# Keyed by immutable ASC606-B001..B007, ASC606-G001..G029, ASC606-H001..H024 IDs
# ---------------------------------------------------------------------------

_pruned_gate(guard_leaf, reason_code) := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": reason_code,
	"pruned_by_leaf": guard_leaf,
	"used_leaves": [guard_leaf],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

_branch_status(executed, eff_status) := "EXPLICITLY_PRUNED" if {
	not executed
} else := "BLOCKED" if {
	eff_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_b002_pruned_by := "ASC606-L0200" if {
	not stage1_executed
} else := null

_b003_pruned_by := "ASC606-L0062" if {
	not stage2_executed
	stage1_executed
} else := "ASC606-L0200" if {
	not stage2_executed
} else := null

_b004_pruned_by := "ASC606-L0112" if {
	not stage3_executed
	stage2_executed
} else := _b003_pruned_by if {
	not stage3_executed
} else := null

_b005_pruned_by := "ASC606-L0091" if {
	not stage4_executed
	stage3_executed
} else := _b004_pruned_by if {
	not stage4_executed
} else := null

_b006_pruned_by := "ASC606-L0023" if {
	not stage5_executed
	stage4_executed
} else := _b005_pruned_by if {
	not stage5_executed
} else := null

_pt_branches := {
	"ASC606-B001": {
		"status": _branch_status(stage0_executed, step0_scope.effective_status),
		"pruned_by_leaf": null,
	},
	"ASC606-B002": {
		"status": _branch_status(stage1_executed, step1_contract.effective_status),
		"pruned_by_leaf": _b002_pruned_by,
	},
	"ASC606-B003": {
		"status": _branch_status(stage2_executed, step2_obligations.effective_status),
		"pruned_by_leaf": _b003_pruned_by,
	},
	"ASC606-B004": {
		"status": _branch_status(stage3_executed, step3_price.effective_status),
		"pruned_by_leaf": _b004_pruned_by,
	},
	"ASC606-B005": {
		"status": _branch_status(stage4_executed, step4_allocation.effective_status),
		"pruned_by_leaf": _b005_pruned_by,
	},
	"ASC606-B006": {
		"status": _branch_status(stage5_executed, step5_recognition.effective_status),
		"pruned_by_leaf": _b006_pruned_by,
	},
	"ASC606-B007": {
		"status": _branch_status(stage2_executed, principal_vs_agent.effective_status),
		"pruned_by_leaf": _b003_pruned_by,
	},
}

_gate_or_pruned(executed, trace_obj, guard_leaf) := trace_obj if {
	executed
} else := _pruned_gate(guard_leaf, "PRUNED_UPSTREAM_SHORT_CIRCUIT")

_pt_gates := {
	"ASC606-G001": step0_scope.proof_trace["ASC606-G001"],
	"ASC606-G002": _gate_or_pruned(stage1_executed, step1_contract.proof_trace["ASC606-G002"], "ASC606-L0200"),
	"ASC606-G003": _gate_or_pruned(stage1_executed, step1_contract.proof_trace["ASC606-G003"], "ASC606-L0200"),
	"ASC606-G004": _gate_or_pruned(stage1_executed, step1_contract.proof_trace["ASC606-G004"], "ASC606-L0200"),
	"ASC606-G005": _gate_or_pruned(stage2_executed, step2_obligations.proof_trace["ASC606-G005"], _b003_pruned_by),
	"ASC606-G006": _gate_or_pruned(stage2_executed, step2_obligations.proof_trace["ASC606-G006"], _b003_pruned_by),
	"ASC606-G007": _gate_or_pruned(stage2_executed, step2_obligations.proof_trace["ASC606-G007"], _b003_pruned_by),
	"ASC606-G008": _gate_or_pruned(stage2_executed, step2_obligations.proof_trace["ASC606-G008"], _b003_pruned_by),
	"ASC606-G009": _gate_or_pruned(stage2_executed, step2_obligations.proof_trace["ASC606-G009"], _b003_pruned_by),
	"ASC606-G010": _gate_or_pruned(stage3_executed, step3_price.proof_trace["ASC606-G010"], _b004_pruned_by),
	"ASC606-G011": _gate_or_pruned(stage3_executed, step3_price.proof_trace["ASC606-G011"], _b004_pruned_by),
	"ASC606-G012": _gate_or_pruned(stage3_executed, step3_price.proof_trace["ASC606-G012"], _b004_pruned_by),
	"ASC606-G013": _gate_or_pruned(stage4_executed, step4_allocation.proof_trace["ASC606-G013"], _b005_pruned_by),
	"ASC606-G014": _gate_or_pruned(stage4_executed, step4_allocation.proof_trace["ASC606-G014"], _b005_pruned_by),
	"ASC606-G015": _gate_or_pruned(stage4_executed, step4_allocation.proof_trace["ASC606-G015"], _b005_pruned_by),
	"ASC606-G016": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G016"], _b006_pruned_by),
	"ASC606-G017": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G017"], _b006_pruned_by),
	"ASC606-G018": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G018"], _b006_pruned_by),
	"ASC606-G019": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G019"], _b006_pruned_by),
	"ASC606-G020": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G020"], _b006_pruned_by),
	"ASC606-G021": _gate_or_pruned(stage5_executed, step5_recognition.proof_trace["ASC606-G021"], _b006_pruned_by),
	"ASC606-G022": _gate_or_pruned(stage2_executed, principal_vs_agent.proof_trace["ASC606-G022"], _b003_pruned_by),
	"ASC606-G023": _gate_or_pruned(stage2_executed, principal_vs_agent.proof_trace["ASC606-G023"], _b003_pruned_by),
	"ASC606-G024": _gate_or_pruned(stage2_executed, warranties_and_rights.proof_trace["ASC606-G024"], _b003_pruned_by),
	"ASC606-G025": _gate_or_pruned(stage2_executed, warranties_and_rights.proof_trace["ASC606-G025"], _b003_pruned_by),
	"ASC606-G026": _gate_or_pruned(stage5_executed, asc340_40_costs.proof_trace["ASC606-G026"], _b006_pruned_by),
	"ASC606-G027": _pruned_gate("ASC606-L0200", "PRUNED_MODIFICATION_ENTRYPOINT_ONLY"),
	"ASC606-G028": _pruned_gate("ASC606-L0200", "PRUNED_MODIFICATION_ENTRYPOINT_ONLY"),
	"ASC606-G029": _pruned_gate("ASC606-L0200", "PRUNED_MODIFICATION_ENTRYPOINT_ONLY"),
}

_all_emitted_handoff_ids := {hid |
	some g in _pt_gates
	some hid in g.emitted_handoffs
}

proof_trace := {
	"root_id": "ASC606-R001",
	"pipeline_status": pipeline_status,
	"branches": _pt_branches,
	"gates": _pt_gates,
	"active_handoff_ids": sort([hid | some hid in _all_emitted_handoff_ids]),
}
