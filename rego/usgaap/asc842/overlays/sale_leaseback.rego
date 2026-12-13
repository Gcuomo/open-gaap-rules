package usgaap.asc842.overlays.sale_leaseback

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.step3_classification

# ASC 842 Branch B007 (ASC842-G008): Sale-Leaseback Accounting Overlay
# Bare pointers only: ASC 842-40-25-1..25-5, 842-40-30-2
# Strictly isolated: zero cross-topic Rego imports; delegates 842-40-25-1 sale control via HandoffEnvelope.

_h := input.facts.header
_slb := object.get(input.facts, "sale_leaseback", {})
_fed := object.get(input, "federated_responses", {})

# Check 1 (842-40-25-2): Finance leaseback or Sales-Type leaseback precludes sale
_leaseback_is_finance_or_sales_type if {
	step3_classification.effective_status in {"FINANCE_LEASE", "SALES_TYPE_LEASE"}
}

# Check 2 (842-40-25-3): Substantive repurchase option precludes sale unless BOTH FV-at-exercise AND readily available marketplace alternatives (real estate fails)
_repurchase_option_permitted if {
	common.is_yes(object.get(_slb, "repurchase_option_is_at_fair_value_at_exercise", null))
	common.is_yes(object.get(_slb, "alternative_assets_readily_available_in_marketplace", null))
	not common.is_yes(object.get(_slb, "is_real_estate_underlying_asset", null))
}

_repurchase_option_precludes_sale if {
	common.is_yes(object.get(_slb, "has_repurchase_option", null))
	not _repurchase_option_permitted
}

_blocked_by_leaseback_or_repurchase if {
	_leaseback_is_finance_or_sales_type
}

_blocked_by_leaseback_or_repurchase if {
	_repurchase_option_precludes_sale
}

# Check 3 (842-40-25-1): Federated delegation to ASC 606 Step 1 & Step 5 sale control transfer
_slb_control_resp := object.get(_fed, "evaluate_sale_leaseback_control", null)

_slb_ctx := {
	"sale_price_usd": object.get(_slb, "sale_price_usd", 0),
	"asset_fair_value_at_sale_usd": object.get(_slb, "asset_fair_value_at_sale_usd", 0),
	"asc606_sale_control_transfer_inputs": object.get(_slb, "asc606_sale_control_transfer_inputs", {}),
}

outbound_handoffs contains env if {
	not _blocked_by_leaseback_or_repurchase
	_slb_control_resp == null
	env := {
		"handoff_id": sprintf("HO-842-SLB-%s", [_h.lease_id]),
		"handoff_type": "SUBROUTINE_DELEGATION",
		"authority_pointer": "ASC 842-40-25-1",
		"caller_topic": "ASC_842",
		"caller_node_id": "ASC842-G008",
		"callee_topic": "ASC_606",
		"callee_port": "evaluate_sale_leaseback_control",
		"unit_of_account_id": _h.lease_id,
		"call_stack": [{
			"topic": "ASC_842",
			"port": "pipeline.decision",
			"unit_of_account_id": _h.lease_id,
		}],
		"call_depth": 1,
		"max_call_depth": 3,
		"context_overrides": _slb_ctx,
		"payload_sha256": crypto.sha256(json.marshal(_slb_ctx)),
	}
}

# Three-valued raw status & Pass-2 lock
raw_status := "FAILED_SALE_FINANCING" if {
	_blocked_by_leaseback_or_repurchase
} else := "AWAITING_FEDERATED_HANDOFF" if {
	_slb_control_resp == null
} else := "QUALIFYING_SALE_LEASEBACK" if {
	_slb_control_resp.control_transferred == "YES"
} else := "FAILED_SALE_FINANCING" if {
	_slb_control_resp.control_transferred == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_rj := input.resolved_judgments.asc842_slb_control

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"QUALIFYING_SALE_LEASEBACK", "FAILED_SALE_FINANCING"}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

failed_sale_reasons contains "FINANCE_OR_SALES_TYPE_LEASEBACK_842_40_25_2" if {
	_leaseback_is_finance_or_sales_type
}

failed_sale_reasons contains "SUBSTANTIVE_REPURCHASE_OPTION_842_40_25_3" if {
	_repurchase_option_precludes_sale
}

failed_sale_reasons contains "ASC606_CONTROL_NOT_TRANSFERRED_842_40_25_1" if {
	not _blocked_by_leaseback_or_repurchase
	_slb_control_resp != null
	_slb_control_resp.control_transferred == "NO"
}

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_slb_control",
		"node_id": "ASC842-H007",
		"reasons": ["SLB_ASC606_SALE_CONTROL_TRANSFER_UNCLEAR"],
		"asc_pointers": ["ASC 842-40-25-1", "ASC 842-40-25-4", "ASC 842-40-25-5"],
	}
}

policy_violations := set()

cited_asc_pointers contains "ASC 842-40-25-1"

cited_asc_pointers contains "ASC 842-40-25-2" if {
	_leaseback_is_finance_or_sales_type
}

cited_asc_pointers contains "ASC 842-40-25-3" if {
	_repurchase_option_precludes_sale
}

cited_asc_pointers contains "ASC 842-40-25-5" if {
	effective_status == "FAILED_SALE_FINANCING"
}

cited_asc_pointers contains p if {
	effective_status == "QUALIFYING_SALE_LEASEBACK"
	some p in {"ASC 842-40-25-4", "ASC 842-40-30-2"}
}

_gate_status := "BLOCKED" if {
	effective_status in {"AMBIGUOUS_NEEDS_JUDGMENT", "AWAITING_FEDERATED_HANDOFF"}
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H007"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G008": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
