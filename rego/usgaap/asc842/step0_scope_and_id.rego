package usgaap.asc842.step0_scope_and_id

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Step 0 (ASC842-B001 / ASC842-G001): Scope, Lease Identification & Common Control
# Bare pointers only (METADATA_POINTER_ONLY): ASC 842-10-15-1..27, 15-3A..3C, ASU 2023-01

_s := input.facts.scope_and_id

# ASU 2023-01 Common-Control Written-Terms Practical Expedient (private companies only)
_elects_cc_expedient if {
	common.is_yes(_s.elects_common_control_written_terms_expedient)
}

common_control_written_terms_expedient_applied if {
	common.entity_is_pbe == "NO"
	common.entities_under_common_control == "YES"
	_elects_cc_expedient
}

policy_violations contains v if {
	common.entity_is_pbe == "YES"
	_elects_cc_expedient
	v := {
		"violation_code": "PROHIBITED_PBE_COMMON_CONTROL_WRITTEN_TERMS_EXPEDIENT",
		"gate": "asc842_scope_id",
		"asc_pointers": ["ASC 842-10-15-3A", "ASU 2023-01"],
	}
}

# Layer 0 Substantive Substitution Rights (ASC 842-10-15-10, 15-16, 15-17)
_has_swap_numbers if {
	is_number(_s.estimated_swap_logistics_cost_usd)
	is_number(_s.estimated_supplier_swap_benefit_usd)
}

_supplier_substitution_substantive := "NO" if {
	common.is_no(_s.supplier_has_alternative_assets_in_pool)
} else := "YES" if {
	common.is_yes(_s.supplier_has_alternative_assets_in_pool)
	_has_swap_numbers
	_s.estimated_supplier_swap_benefit_usd > _s.estimated_swap_logistics_cost_usd
} else := "NO" if {
	common.is_yes(_s.supplier_has_alternative_assets_in_pool)
	_has_swap_numbers
	_s.estimated_supplier_swap_benefit_usd <= _s.estimated_swap_logistics_cost_usd
} else := "NO" if {
	common.is_yes(_s.supplier_has_alternative_assets_in_pool)
	common.is_yes(_s.asset_located_at_lessee_premises)
	not _has_swap_numbers
} else := "UNCLEAR"

# Three-valued raw status
raw_status := "OUT_OF_SCOPE" if {
	common.is_yes(_s.scope_exclusion_intangibles_or_inventory_or_minerals_or_bio)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.is_unclear(_s.scope_exclusion_intangibles_or_inventory_or_minerals_or_bio)
} else := "NO_LEASE" if {
	common_control_written_terms_expedient_applied
	common.is_no(_s.written_terms_exist_between_common_control_entities)
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common_control_written_terms_expedient_applied
	common.is_unclear(_s.written_terms_exist_between_common_control_entities)
} else := "NO_LEASE" if {
	common.is_no(_s.asset_explicitly_or_implicitly_specified)
} else := "NO_LEASE" if {
	_supplier_substitution_substantive == "YES"
} else := "NO_LEASE" if {
	common.is_no(_s.has_right_to_substantially_all_economic_benefits)
} else := "NO_LEASE" if {
	common.is_no(_s.has_right_to_direct_use)
} else := "CONTAINS_LEASE" if {
	common.is_no(_s.scope_exclusion_intangibles_or_inventory_or_minerals_or_bio)
	common.is_yes(_s.asset_explicitly_or_implicitly_specified)
	_supplier_substitution_substantive == "NO"
	common.is_yes(_s.has_right_to_substantially_all_economic_benefits)
	common.is_yes(_s.has_right_to_direct_use)
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# Ambiguity reasons
ambiguity_reasons contains r if {
	common.is_unclear(_s.scope_exclusion_intangibles_or_inventory_or_minerals_or_bio)
	r := "SCOPE_EXCLUSION_UNCLEAR"
}

ambiguity_reasons contains r if {
	common_control_written_terms_expedient_applied
	common.is_unclear(_s.written_terms_exist_between_common_control_entities)
	r := "COMMON_CONTROL_WRITTEN_TERMS_UNCLEAR"
}

ambiguity_reasons contains r if {
	common.is_unclear(_s.asset_explicitly_or_implicitly_specified)
	r := "IDENTIFIED_ASSET_SPECIFICATION_UNCLEAR"
}

ambiguity_reasons contains r if {
	_supplier_substitution_substantive == "UNCLEAR"
	r := "SUBSTANTIVE_SUBSTITUTION_ECONOMICS_UNCLEAR"
}

ambiguity_reasons contains r if {
	common.is_unclear(_s.has_right_to_substantially_all_economic_benefits)
	r := "ECONOMIC_BENEFITS_RIGHT_UNCLEAR"
}

ambiguity_reasons contains r if {
	common.is_unclear(_s.has_right_to_direct_use)
	r := "DIRECT_USE_RIGHT_UNCLEAR"
}

# Verified Pass-2 judgment override lock
_rj := input.resolved_judgments.asc842_scope_id

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"CONTAINS_LEASE", "NO_LEASE", "OUT_OF_SCOPE"}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_scope_id",
		"node_id": "ASC842-H001",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-15-3",
			"ASC 842-10-15-4",
			"ASC 842-10-15-10",
			"ASC 842-10-15-16",
			"ASC 842-10-15-20",
			"ASC 842-10-15-24",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-15-2"
cited_asc_pointers contains "ASC 842-10-15-3"
cited_asc_pointers contains "ASC 842-10-15-4"

cited_asc_pointers contains "ASC 842-10-15-1" if {
	effective_status == "OUT_OF_SCOPE"
}

cited_asc_pointers contains "ASC 842-10-15-16" if {
	_supplier_substitution_substantive == "YES"
}

cited_asc_pointers contains "ASC 842-10-15-17" if {
	common.is_yes(_s.asset_located_at_lessee_premises)
}

cited_asc_pointers contains p if {
	common_control_written_terms_expedient_applied
	some p in {"ASC 842-10-15-3A", "ASC 842-10-15-3B", "ASU 2023-01"}
}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H001"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G001": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
