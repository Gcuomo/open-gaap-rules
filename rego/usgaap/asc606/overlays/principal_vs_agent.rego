package usgaap.asc606.overlays.principal_vs_agent

import rego.v1

import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.pa_inventory_and_pricing as pa_ip
import data.usgaap.asc606.step2_obligations

valid_verdicts := {
	"PRINCIPAL_GROSS",
	"AGENT_NET",
}

_items := object.get(object.get(input, "facts", {}), "promised_items", [])

_excluded_pa_ids := step2_obligations.excluded_non_po_ids | step2_obligations.bundled_item_ids

_is_target_item(item) if {
	not item.item_id in _excluded_pa_ids
	object.get(item, "involves_third_party_supplier", false) == true
	item.principal_agent != null
}

# Decomposed operational control helpers (prefer verifiable operational facts;
# fall back to legacy third_party_controls_core_fulfillment only when omitted).
_has_decomposed_pa(pa) if {
	object.get(pa, "third_party_hosts_and_operates_infrastructure", null) != null
}

_has_decomposed_pa(pa) if {
	object.get(pa, "entity_can_direct_third_party_without_customer_consent", null) != null
}

_has_decomposed_pa(pa) if {
	object.get(pa, "entity_owns_tier1_sla_remediation", null) != null
}

_decomposed_any_unclear(pa) if {
	some k in {
		"third_party_hosts_and_operates_infrastructure",
		"entity_can_direct_third_party_without_customer_consent",
		"entity_owns_tier1_sla_remediation",
	}
	v := object.get(pa, k, null)
	v != null
	common.tri_state(v) == "UNCLEAR"
}

_decomposed_control_signal(pa) := "MIXED_OR_UNCLEAR" if {
	_decomposed_any_unclear(pa)
} else := "ENTITY_CONTROLS" if {
	common.tri_state(object.get(pa, "third_party_hosts_and_operates_infrastructure", "UNCLEAR")) == "NO"
	common.tri_state(object.get(pa, "entity_owns_tier1_sla_remediation", "YES")) == "YES"
	common.tri_state(object.get(pa, "entity_can_direct_third_party_without_customer_consent", "YES")) == "YES"
} else := "ENTITY_CONTROLS" if {
	common.tri_state(object.get(pa, "entity_can_direct_third_party_without_customer_consent", "UNCLEAR")) == "YES"
	common.tri_state(object.get(pa, "entity_owns_tier1_sla_remediation", "UNCLEAR")) == "YES"
} else := "THIRD_PARTY_CONTROLS" if {
	common.tri_state(object.get(pa, "third_party_hosts_and_operates_infrastructure", "UNCLEAR")) == "YES"
	common.tri_state(object.get(pa, "entity_can_direct_third_party_without_customer_consent", "UNCLEAR")) == "NO"
	common.tri_state(object.get(pa, "entity_owns_tier1_sla_remediation", "UNCLEAR")) == "NO"
} else := "MIXED_OR_UNCLEAR"

_control_signal(pa) := _decomposed_control_signal(pa) if {
	_has_decomposed_pa(pa)
} else := "ENTITY_CONTROLS" if {
	common.tri_state(object.get(pa, "third_party_controls_core_fulfillment", "UNCLEAR")) == "NO"
} else := "THIRD_PARTY_CONTROLS" if {
	common.tri_state(object.get(pa, "third_party_controls_core_fulfillment", "UNCLEAR")) == "YES"
} else := "MIXED_OR_UNCLEAR"

_effective_inventory_risk(pa) := pa_ip.inventory_risk(pa, {}, {}) if {
	pa_ip.has_facts(pa)
} else := common.tri_state(pa.entity_holds_pre_sale_inventory_risk)

_effective_pricing_discretion(pa) := pa_ip.pricing_discretion(pa, {}, {}) if {
	pa_ip.has_facts(pa)
} else := common.tri_state(pa.entity_has_pricing_discretion)

# Control-first evaluation (ASC 606-10-55-37, 55-37A) before 55-39(a)-(c) indicators.
# Deliberately excludes legacy ASC 605-45 credit risk (entity_bears_customer_credit_risk).
_item_raw_status(item) := "PRINCIPAL_GROSS" if {
	pa := item.principal_agent
	pa.entity_is_sole_contracting_party == true
	_control_signal(pa) == "ENTITY_CONTROLS"
	_effective_inventory_risk(pa) == "YES"
	_effective_pricing_discretion(pa) == "YES"
	pa.pass_through_refund_on_cancellation == false
} else := "AGENT_NET" if {
	pa := item.principal_agent
	_control_signal(pa) == "THIRD_PARTY_CONTROLS"
	_effective_inventory_risk(pa) == "NO"
	_effective_pricing_discretion(pa) == "NO"
	pa.pass_through_refund_on_cancellation == true
	pa.entity_can_unilaterally_substitute_supplier == false
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_valid_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

_item_override_applied(item) if {
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.principal_agent_items[item.item_id]
	_valid_slot(slot)
}

_item_override_rejected(item) if {
	slot := input.resolved_judgments.principal_agent_items[item.item_id]
	not _valid_slot(slot)
}

_item_effective_status(item) := _item_raw_status(item) if {
	_item_raw_status(item) != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.principal_agent_items[item.item_id].verdict if {
	_item_override_applied(item)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_bool_applied(item) := true if {
	_item_override_applied(item)
} else := false

_bool_rejected(item) := true if {
	_item_override_rejected(item)
} else := false

_item_ambiguities(item) := {{
	"gate": "principal_agent_items",
	"item_id": item.item_id,
	"code": "PRINCIPAL_VS_AGENT_CONTROL_JUDGMENT",
	"pointers": [
		"ASC 606-10-55-36A",
		"ASC 606-10-55-37",
		"ASC 606-10-55-39",
		"ASC 606-10-55-39A",
	],
	"question": sprintf("Evaluate whether the entity controls specified good or service '%s' before transfer to the customer under ASC 606-10-55-36A, 55-37, 55-39, and 55-39A without relying on eliminated credit-risk factors or mechanical indicator counting.", [item.item_id]),
}} if {
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

item_results[item.item_id] := {
	"raw_status": _item_raw_status(item),
	"effective_status": _item_effective_status(item),
	"ambiguity_reasons": _item_ambiguities(item),
	"override_applied": _bool_applied(item),
	"override_rejected": _bool_rejected(item),
} if {
	some item in _items
	_is_target_item(item)
}

ambiguity_reasons contains h if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _item_ambiguities(item)
}

active_judgment_handoffs := ambiguity_reasons

_has_any_target_item if {
	some item in _items
	_is_target_item(item)
}

_any_raw_ambiguous if {
	some item in _items
	_is_target_item(item)
	_item_raw_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_effective_ambiguous if {
	some item in _items
	_is_target_item(item)
	_item_effective_status(item) == "AMBIGUOUS_NEEDS_JUDGMENT"
}

raw_status := "NOT_APPLICABLE_NO_THIRD_PARTY" if {
	not _has_any_target_item
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_raw_ambiguous
} else := "ROLES_DETERMINED"

effective_status := "NOT_APPLICABLE_NO_THIRD_PARTY" if {
	not _has_any_target_item
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_any_effective_ambiguous
} else := "ROLES_DETERMINED"

cited_asc_pointers contains ptr if {
	_has_any_target_item
	some ptr in {"ASC 606-10-55-36A", "ASC 606-10-55-37", "ASC 606-10-55-37A", "ASC 606-10-55-39", "ASC 606-10-55-39A"}
}

# Trap T-01: Relies on superseded ASC 605-45 credit risk factor
policy_violations contains violation if {
	some item in _items
	_is_target_item(item)
	item.principal_agent.proposed_relies_on_credit_risk == true
	violation := {
		"code": "PROHIBITED_LEGACY_CREDIT_RISK_605_45",
		"trap_id": "T-01",
		"item_id": item.item_id,
		"superseded_pointer": "ASC 605-45-45-19",
		"pointers": ["ASC 606-10-55-37", "ASC 606-10-55-39", "ASC 606-10-55-39A"],
	}
}

# Trap T-02: Mechanical indicator counting without evaluating core control principle
policy_violations contains violation if {
	some item in _items
	_is_target_item(item)
	item.principal_agent.proposed_uses_indicator_counting_only == true
	violation := {
		"code": "PROHIBITED_MECHANICAL_INDICATOR_COUNTING_55_39A",
		"trap_id": "T-02",
		"item_id": item.item_id,
		"pointers": ["ASC 606-10-55-37", "ASC 606-10-55-39A"],
	}
}

policy_violations contains violation if {
	some item in _items
	_is_target_item(item)
	_item_override_rejected(item)
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "principal_agent_items",
		"item_id": item.item_id,
		"pointers": ["ASC 606-10-55-36A", "ASC 606-10-55-37", "ASC 606-10-55-39A"],
	}
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_has_third_party if {
	some item in _items
	not item.item_id in _excluded_pa_ids
	object.get(item, "involves_third_party_supplier", false) == true
}

_pt_has_inv_pricing_facts if {
	some item in _items
	not item.item_id in _excluded_pa_ids
	object.get(item, "involves_third_party_supplier", false) == true
	pa := object.get(item, "principal_agent", {})
	object.get(pa, "inventory_and_pricing_facts", null) != null
}

_pt_g022_status := "EXPLICITLY_PRUNED" if {
	not _pt_has_third_party
} else := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_pt_g022_pruned_by := "ASC606-L0115" if {
	not _pt_has_third_party
} else := null

_pt_g022_handoffs := ["ASC606-H006"] if {
	_pt_has_third_party
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_pt_g023_trace := {
	"status": "EVALUATED",
	"effective_status": "EVALUATED",
	"pruned_by_leaf": null,
	"used_leaves": ["ASC606-L0168", "ASC606-L0170"],
	"emitted_handoffs": [],
	"asc_pointers": ["ASC 606-10-55-39"],
} if {
	_pt_has_inv_pricing_facts
} else := {
	"status": "EXPLICITLY_PRUNED",
	"effective_status": "PRUNED",
	"pruned_by_leaf": "ASC606-L0115",
	"used_leaves": ["ASC606-L0115"],
	"emitted_handoffs": [],
	"asc_pointers": [],
}

proof_trace := {
	"ASC606-G022": {
		"status": _pt_g022_status,
		"effective_status": effective_status,
		"pruned_by_leaf": _pt_g022_pruned_by,
		"used_leaves": ["ASC606-L0115"],
		"emitted_handoffs": _pt_g022_handoffs,
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G023": _pt_g023_trace,
}
