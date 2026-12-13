package usgaap.asc842.step1_components

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Step 1 (ASC842-B002 / ASC842-G002): Component Separation & Allocation
# Supports both Lessee (15-28..37, 15-40A) and Lessor (15-38, 15-42A..42C).
# Strictly isolated: zero cross-topic Rego imports; cross-topic calls emit HandoffEnvelopes.

_h := input.facts.header
_c := input.facts.components
_l := object.get(input.facts, "lessor", {})
_fed := object.get(input, "federated_responses", {})

_is_lessor if {
	_h.entity_role == "LESSOR"
}

_has_nonlease_sp if {
	is_number(_c.nonlease_component_standalone_price_usd)
	_c.nonlease_component_standalone_price_usd > 0
}

_has_lease_sp if {
	is_number(_c.lease_component_standalone_price_usd)
	_c.lease_component_standalone_price_usd > 0
}

_lessor_ssp_schedule := object.get(_l, "lessor_component_ssp_schedule", [])

_lessor_has_nonlease_in_schedule if {
	some item in _lessor_ssp_schedule
	item.component_type == "NON_LEASE_ASC606"
}

_lessor_has_lease_in_schedule if {
	some item in _lessor_ssp_schedule
	item.component_type == "LEASE"
}

noncomponents_excluded_15_40a if {
	common.is_yes(_c.includes_noncomponent_taxes_or_insurance_15_40a)
}

# ---------------------------------------------------------------------------
# Lessor 842-10-15-42A / 15-42B Practical Expedient & Predominance Routing
# ---------------------------------------------------------------------------

_lessor_elects_15_42a if {
	_is_lessor
	common.is_yes(object.get(_l, "elects_lessor_combine_operating_components", null))
}

_lessor_15_42a_criteria_met if {
	_lessor_elects_15_42a
	not common.is_yes(object.get(_l, "fails_15_42a_qualifying_criteria", null))
	common.is_yes(object.get(_l, "nonlease_component_in_asc606_scope", null))
	common.is_yes(object.get(_l, "timing_and_pattern_of_transfer_match", null))
}

_lessor_predominance_resp := object.get(_fed, "route_combined_operating_predominance", null)

_lessor_ssp_resp := object.get(_fed, "allocate_lessor_components_ssp", null)

# Outbound HandoffEnvelope for Lessor 15-42A/15-42B Predominance
_predominance_ctx := {
	"nonlease_component_is_predominant": common.tri_state(object.get(_l, "nonlease_component_is_predominant", "UNCLEAR")),
	"total_contract_consideration_usd": object.get(_l, "total_contract_consideration_usd", object.get(_c, "total_contract_consideration_usd", 0)),
	"timing_and_pattern_of_transfer_match": "YES",
	"nonlease_component_in_asc606_scope": "YES",
}

outbound_handoffs contains env if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp == null
	env := {
		"handoff_id": sprintf("HO-842-15-42A-%s", [_h.lease_id]),
		"handoff_type": "UNIT_OF_ACCOUNT_COMBINATION",
		"authority_pointer": "ASC 842-10-15-42A",
		"caller_topic": "ASC_842",
		"caller_node_id": "ASC842-G002",
		"callee_topic": "ASC_606",
		"callee_port": "route_combined_operating_predominance",
		"unit_of_account_id": _h.lease_id,
		"call_stack": [{
			"topic": "ASC_842",
			"port": "pipeline.decision",
			"unit_of_account_id": _h.lease_id,
		}],
		"call_depth": 1,
		"max_call_depth": 3,
		"context_overrides": _predominance_ctx,
		"payload_sha256": crypto.sha256(json.marshal(_predominance_ctx)),
	}
}

# Outbound HandoffEnvelope for Lessor 15-38 SSP Delegation to ASC 606 Step 4
_lessor_needs_15_38_ssp if {
	_is_lessor
	not _lessor_15_42a_criteria_met
	_lessor_has_lease_in_schedule
	_lessor_has_nonlease_in_schedule
}

_ssp_ctx := {
	"total_contract_consideration_usd": object.get(_l, "total_contract_consideration_usd", object.get(_c, "total_contract_consideration_usd", 0)),
	"lessor_component_ssp_schedule": _lessor_ssp_schedule,
}

outbound_handoffs contains env if {
	_lessor_needs_15_38_ssp
	_lessor_ssp_resp == null
	env := {
		"handoff_id": sprintf("HO-842-15-38-%s", [_h.lease_id]),
		"handoff_type": "SUBROUTINE_DELEGATION",
		"authority_pointer": "ASC 842-10-15-38",
		"caller_topic": "ASC_842",
		"caller_node_id": "ASC842-G002",
		"callee_topic": "ASC_606",
		"callee_port": "allocate_lessor_components_ssp",
		"unit_of_account_id": _h.lease_id,
		"call_stack": [{
			"topic": "ASC_842",
			"port": "pipeline.decision",
			"unit_of_account_id": _h.lease_id,
		}],
		"call_depth": 1,
		"max_call_depth": 3,
		"context_overrides": _ssp_ctx,
		"payload_sha256": crypto.sha256(json.marshal(_ssp_ctx)),
	}
}

# ---------------------------------------------------------------------------
# Three-Valued Raw Status & Effective Status
# ---------------------------------------------------------------------------

raw_status := "ROUTED_100PCT_TO_ASC606_15_42B" if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp != null
	_lessor_predominance_resp.routed_topic == "ASC_606"
} else := "COMBINED_OPERATING_IN_ASC842_15_42A" if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp != null
	_lessor_predominance_resp.routed_topic == "ASC_842"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp != null
	_lessor_predominance_resp.routed_topic == "META_H001_UNRESOLVED"
} else := "AWAITING_FEDERATED_HANDOFF" if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp == null
} else := "SEPARATE_AND_ALLOCATE_LESSOR_15_38" if {
	_lessor_needs_15_38_ssp
	_lessor_ssp_resp != null
} else := "AWAITING_FEDERATED_HANDOFF" if {
	_lessor_needs_15_38_ssp
	_lessor_ssp_resp == null
} else := "COMBINE_LEASE_AND_NONLEASE" if {
	not _is_lessor
	common.is_yes(_c.elects_combine_nonlease_components_this_deal)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	not _is_lessor
	_c.elects_combine_nonlease_components_this_deal == "UNCLEAR"
} else := "SEPARATE_AND_ALLOCATE" if {
	_has_nonlease_sp
	_has_lease_sp
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_has_nonlease_sp
	not _has_lease_sp
} else := "SINGLE_LEASE_COMPONENT"

ambiguity_reasons contains r if {
	not _is_lessor
	_c.elects_combine_nonlease_components_this_deal == "UNCLEAR"
	r := "COMPONENT_COMBINATION_ELECTION_UNCLEAR"
}

ambiguity_reasons contains r if {
	_has_nonlease_sp
	not _has_lease_sp
	r := "LEASE_COMPONENT_STANDALONE_PRICE_MISSING"
}

ambiguity_reasons contains r if {
	_lessor_15_42a_criteria_met
	_lessor_predominance_resp != null
	_lessor_predominance_resp.routed_topic == "META_H001_UNRESOLVED"
	r := "LESSOR_15_42B_PREDOMINANCE_COLLISION_META_H001"
}

_rj := input.resolved_judgments.asc842_components

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"SEPARATE_AND_ALLOCATE", "COMBINE_LEASE_AND_NONLEASE"}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

policy_violations := set()

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_components",
		"node_id": "ASC842-H002",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-15-28",
			"ASC 842-10-15-31",
			"ASC 842-10-15-33",
			"ASC 842-10-15-37",
			"ASC 842-10-15-42A",
			"ASC 842-10-15-42B",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-15-28"

cited_asc_pointers contains "ASC 842-10-15-37" if {
	effective_status == "COMBINE_LEASE_AND_NONLEASE"
}

cited_asc_pointers contains p if {
	effective_status == "SEPARATE_AND_ALLOCATE"
	some p in {"ASC 842-10-15-31", "ASC 842-10-15-33"}
}

cited_asc_pointers contains "ASC 842-10-15-38" if {
	_lessor_needs_15_38_ssp
}

cited_asc_pointers contains p if {
	_lessor_15_42a_criteria_met
	some p in {"ASC 842-10-15-42A", "ASC 842-10-15-42B"}
}

cited_asc_pointers contains "ASC 842-10-15-40A" if {
	noncomponents_excluded_15_40a
}

_gate_status := "BLOCKED" if {
	effective_status in {"AMBIGUOUS_NEEDS_JUDGMENT", "AWAITING_FEDERATED_HANDOFF"}
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H002"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G002": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
