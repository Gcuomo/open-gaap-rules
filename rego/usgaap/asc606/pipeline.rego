package usgaap.asc606.pipeline

import rego.v1

import data.usgaap.asc606.overlays.asc340_40_costs
import data.usgaap.asc606.overlays.principal_vs_agent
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
}
