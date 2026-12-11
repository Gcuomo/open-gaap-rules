package usgaap.asc606.overlays.contract_modifications_test

import rego.v1

import data.usgaap.asc606.overlays.contract_modifications as cm

_base_policy := {
	"policy_id": "POL-REV-606-001",
	"policy_version": "1.0.0",
	"ip_provenance": "ORIGINAL_CPA_AUTHORED",
	"asc606": {
		"contract_modifications": {
			"ssp_tolerance_band_pct": 5.0,
			"selling_cost_adjustment_max_pct": 10.0,
			"materiality_escalation_threshold_usd": 250000,
			"require_written_approval_above_usd": 100000,
			"policy_directives": {
				"force_treatment_for_non_distinct": null,
				"allow_unapproved_mod_recognition": false,
			},
		},
	},
}

_distinct_ob := {
	"obligation_id": "OB-ADD-1",
	"description": "Additional standalone analytics module",
	"is_added_by_modification": true,
	"sold_standalone_in_catalog": true,
	"customer_can_benefit_with_readily_available_resources": true,
	"requires_significant_integration_service": false,
	"significantly_modifies_or_customizes_existing_items": false,
	"highly_interdependent_or_interrelated": false,
	"part_of_single_series_under_25_14b": false,
}

_non_distinct_ob := {
	"obligation_id": "OB-INT-1",
	"description": "Custom integrated core build phase",
	"is_added_by_modification": true,
	"sold_standalone_in_catalog": false,
	"customer_can_benefit_with_readily_available_resources": false,
	"requires_significant_integration_service": true,
	"significantly_modifies_or_customizes_existing_items": true,
	"highly_interdependent_or_interrelated": true,
	"part_of_single_series_under_25_14b": false,
}

_ambiguous_ob := {
	"obligation_id": "OB-AMB-1",
	"description": "Standalone module with single integration clause",
	"is_added_by_modification": true,
	"sold_standalone_in_catalog": true,
	"customer_can_benefit_with_readily_available_resources": true,
	"requires_significant_integration_service": true,
	"significantly_modifies_or_customizes_existing_items": false,
	"highly_interdependent_or_interrelated": false,
	"part_of_single_series_under_25_14b": false,
}

_series_ob := {
	"obligation_id": "OB-SER-1",
	"description": "Remaining months of daily cloud monitoring series",
	"is_added_by_modification": false,
	"sold_standalone_in_catalog": false,
	"customer_can_benefit_with_readily_available_resources": true,
	"requires_significant_integration_service": false,
	"significantly_modifies_or_customizes_existing_items": false,
	"highly_interdependent_or_interrelated": false,
	"part_of_single_series_under_25_14b": true,
}

_base_input := {
	"case_id": "CASE-BASE-001",
	"as_of_date": "2026-06-30",
	"reporting_framework": "US_GAAP",
	"entity_type": "PBE",
	"facts": {
		"existing_formula": {
			"triggered_by_existing_contract_clause": false,
			"pricing_formula_specified_in_original_contract": false,
			"exercise_adds_uncontemplated_scope_or_terms": true,
			"clause_type": "RENEGOTIATED_AMENDMENT",
			"requires_mutual_renegotiation": true,
		},
		"enforceability": {
			"approval_form": "EXECUTED_WRITTEN_AMENDMENT",
			"parties_have_approved_scope_change": true,
			"parties_have_approved_price_change": true,
			"customary_business_practice_history": false,
			"legal_enforceability_disputed": false,
			"price_determination_status": "FIXED_IN_AMENDMENT",
		},
		"pricing": {
			"mechanism": "OBSERVABLE_CATALOG_SSP",
			"discount_rationale": "NONE",
			"price_change_is_zero": false,
		},
		"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": false,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_distinct_ob],
		},
		"proposed_treatment_code": "NONE",
	},
	"evidence_map": [{
		"fact_path": "/facts/enforceability/approval_form",
		"source_doc_id": "DOC-AMD-01",
		"section_or_page": "Signature Block p. 3",
		"verbatim_quote": "Executed by authorized officers of both parties on June 30, 2026.",
	}],
	"computed": {
		"incremental_price_usd": 80000,
		"incremental_ssp_usd": 82000,
		"ssp_variance_pct": -2.44,
		"estimated_catchup_impact_usd": 0,
		"cumulative_contract_value_usd": 580000,
	},
	"resolved_judgments": {},
}

# ---------------------------------------------------------------------------
# 1. Clean Deterministic Paths (0 LLM handoffs)
# ---------------------------------------------------------------------------

test_deterministic_existing_formula_volume_tier if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"existing_formula": {
		"triggered_by_existing_contract_clause": true,
		"pricing_formula_specified_in_original_contract": true,
		"exercise_adds_uncontemplated_scope_or_terms": false,
		"clause_type": "PREDEFINED_VOLUME_TIER",
		"requires_mutual_renegotiation": false,
	}})})
	cm.treatment == "NO_MODIFICATION_EXISTING_TERMS" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.enforceability.executed == false with input as inp with data.company_policy as _base_policy
	cm.gate_trace.distinctness.executed == false with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
}

test_deterministic_unexecuted_draft_not_enforceable if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"enforceability": {
		"approval_form": "UNEXECUTED_DRAFT_OR_EMAIL",
		"parties_have_approved_scope_change": false,
		"parties_have_approved_price_change": false,
		"customary_business_practice_history": false,
		"legal_enforceability_disputed": false,
		"price_determination_status": "UNAPPROVED",
	}})})
	cm.treatment == "NO_ACCOUNTING_WAIT_FOR_APPROVAL" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.distinctness.executed == false with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
}

test_deterministic_separate_contract_observable_ssp if {
	cm.treatment == "PROSPECTIVE_SEPARATE_CONTRACT" with input as _base_input with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as _base_input with data.company_policy as _base_policy
	"ASC 606-10-25-12(a)" in cm.cited_asc_pointers with input as _base_input with data.company_policy as _base_policy
	"ASC 606-10-25-12(b)" in cm.cited_asc_pointers with input as _base_input with data.company_policy as _base_policy
}

test_deterministic_separate_contract_selling_cost_savings_within_cap if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"pricing": {
			"mechanism": "FIXED_NEGOTIATED_PRICE",
			"discount_rationale": "CONTRACT_SPECIFIC_SELLING_COST_SAVINGS",
			"price_change_is_zero": false,
		}}),
		"computed": object.union(_base_input.computed, {"ssp_variance_pct": -8.5}),
	})
	cm.treatment == "PROSPECTIVE_SEPARATE_CONTRACT" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
}

test_deterministic_prospective_termination_non_ssp_concession if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"pricing": {
			"mechanism": "FIXED_NEGOTIATED_PRICE",
			"discount_rationale": "VOLUME_OR_RELATIONSHIP_CONCESSION",
			"price_change_is_zero": false,
		}}),
		"computed": object.union(_base_input.computed, {"ssp_variance_pct": -22.0}),
	})
	cm.treatment == "PROSPECTIVE_TERMINATION_AND_NEW" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	"ASC 606-10-25-13(a)" in cm.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

test_deterministic_prospective_termination_series_no_added_goods if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"modification_scope": {
		"adds_goods_or_services": false,
		"modifies_remaining_goods_or_services": true,
		"existing_performance_obligations_partially_satisfied": true,
		"remaining_obligations": [_series_ob],
	}})})
	cm.treatment == "PROSPECTIVE_TERMINATION_AND_NEW" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
}

test_deterministic_cumulative_catch_up_non_distinct if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"modification_scope": {
		"adds_goods_or_services": true,
		"modifies_remaining_goods_or_services": true,
		"existing_performance_obligations_partially_satisfied": true,
		"remaining_obligations": [_non_distinct_ob],
	}})})
	cm.treatment == "CUMULATIVE_CATCH_UP" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
	"ASC 606-10-25-13(b)" in cm.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

test_deterministic_hybrid_allocation_mixed_obligations if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"modification_scope": {
		"adds_goods_or_services": true,
		"modifies_remaining_goods_or_services": true,
		"existing_performance_obligations_partially_satisfied": true,
		"remaining_obligations": [_distinct_ob, _non_distinct_ob],
	}})})
	cm.treatment == "HYBRID_ALLOCATION" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
	"ASC 606-10-25-13(c)" in cm.cited_asc_pointers with input as inp with data.company_policy as _base_policy
}

# ---------------------------------------------------------------------------
# 2. Upstream Short-Circuiting (Downstream Ambiguities Suppressed)
# ---------------------------------------------------------------------------

test_short_circuit_existing_formula_suppresses_downstream_ambiguities if {
	inp := object.union(_base_input, {"facts": {
		"existing_formula": {
			"triggered_by_existing_contract_clause": true,
			"pricing_formula_specified_in_original_contract": true,
			"exercise_adds_uncontemplated_scope_or_terms": false,
			"clause_type": "CPI_INDEX_ADJUSTMENT",
			"requires_mutual_renegotiation": false,
		},
		"enforceability": {
			"approval_form": "ORAL_AGREEMENT",
			"parties_have_approved_scope_change": true,
			"parties_have_approved_price_change": true,
			"customary_business_practice_history": true,
			"legal_enforceability_disputed": true,
			"price_determination_status": "PENDING_NEGOTIATION_OR_DISPUTE",
		},
		"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		},
		"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": true,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_ambiguous_ob],
		},
		"proposed_treatment_code": "NONE",
	}})
	cm.treatment == "NO_MODIFICATION_EXISTING_TERMS" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
}

test_short_circuit_ambiguous_enforceability_suppresses_distinctness_and_pricing if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"enforceability": {
			"approval_form": "ORAL_AGREEMENT",
			"parties_have_approved_scope_change": true,
			"parties_have_approved_price_change": true,
			"customary_business_practice_history": true,
			"legal_enforceability_disputed": false,
			"price_determination_status": "FIXED_IN_AMENDMENT",
		},
		"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		},
		"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": false,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_ambiguous_ob],
		},
	})})
	handoffs := cm.active_judgment_handoffs with input as inp with data.company_policy as _base_policy
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	count(handoffs) == 1
	every h in handoffs {
		h.gate == "enforceability"
	}
	cm.gate_trace.distinctness.executed == false with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
}

test_short_circuit_non_distinct_suppresses_pricing_ambiguity if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		},
		"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": true,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_non_distinct_ob],
		},
	})})
	cm.treatment == "CUMULATIVE_CATCH_UP" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.executed == false with input as inp with data.company_policy as _base_policy
}

# ---------------------------------------------------------------------------
# 3. Ambiguity Triggers with Exact Bare ASC Pointers
# ---------------------------------------------------------------------------

test_ambiguity_oral_approval_emits_bare_asc_pointers if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"enforceability": {
		"approval_form": "IMPLIED_CUSTOMARY_BUSINESS_PRACTICE",
		"parties_have_approved_scope_change": true,
		"parties_have_approved_price_change": true,
		"customary_business_practice_history": true,
		"legal_enforceability_disputed": false,
		"price_determination_status": "FIXED_IN_AMENDMENT",
	}})})
	handoffs := cm.active_judgment_handoffs with input as inp with data.company_policy as _base_policy
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	some h in handoffs
	h.gate == "enforceability"
	h.code == "ORAL_OR_IMPLIED_APPROVAL_ENFORCEABILITY"
	"ASC 606-10-25-10" in h.pointers
	"ASC 606-10-25-2" in h.pointers
}

test_ambiguity_distinctness_emits_bare_asc_pointers if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"modification_scope": {
		"adds_goods_or_services": true,
		"modifies_remaining_goods_or_services": false,
		"existing_performance_obligations_partially_satisfied": true,
		"remaining_obligations": [_ambiguous_ob],
	}})})
	handoffs := cm.active_judgment_handoffs with input as inp with data.company_policy as _base_policy
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	some h in handoffs
	h.gate == "distinctness"
	h.code == "OBLIGATION_DISTINCTNESS_JUDGMENT"
	h.obligation_id == "OB-AMB-1"
	"ASC 606-10-25-19" in h.pointers
	"ASC 606-10-25-21" in h.pointers
}

test_ambiguity_pricing_custom_bundle_emits_bare_asc_pointers if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"pricing": {
		"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
		"discount_rationale": "UNDOCUMENTED_OR_MIXED",
		"price_change_is_zero": false,
	}})})
	handoffs := cm.active_judgment_handoffs with input as inp with data.company_policy as _base_policy
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	some h in handoffs
	h.gate == "pricing"
	"ASC 606-10-25-12(b)" in h.pointers
	"ASC 606-10-32-31" in h.pointers
}

# ---------------------------------------------------------------------------
# 4. Pass-2 Override Acceptance & Rejection
# ---------------------------------------------------------------------------

test_pass2_override_accepted_when_verified_gates_passed_true if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		}}),
		"resolved_judgments": {"pricing": {
			"verdict": "REFLECTS_SSP",
			"verified_gates_passed": true,
			"memo_ref": "MEMO-2026-001",
		}},
	})
	cm.treatment == "PROSPECTIVE_SEPARATE_CONTRACT" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) == 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.override_applied == true with input as inp with data.company_policy as _base_policy
	count(cm.policy_violations) == 0 with input as inp with data.company_policy as _base_policy
}

test_pass2_override_rejected_when_verified_gates_passed_false if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		}}),
		"resolved_judgments": {"pricing": {
			"verdict": "REFLECTS_SSP",
			"verified_gates_passed": false,
			"memo_ref": "MEMO-2026-BAD",
		}},
	})
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	count(cm.active_judgment_handoffs) > 0 with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.override_applied == false with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.override_rejected == true with input as inp with data.company_policy as _base_policy
	violations := cm.policy_violations with input as inp with data.company_policy as _base_policy
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
	v.gate == "pricing"
}

test_pass2_override_rejected_on_invalid_verdict_enum if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"pricing": {
			"mechanism": "CUSTOM_DISCOUNTED_BUNDLE",
			"discount_rationale": "UNDOCUMENTED_OR_MIXED",
			"price_change_is_zero": false,
		}}),
		"resolved_judgments": {"pricing": {
			"verdict": "BOGUS_HALLUCINATED_VERDICT",
			"verified_gates_passed": true,
		}},
	})
	cm.treatment == "PENDING_JUDGMENT" with input as inp with data.company_policy as _base_policy
	cm.gate_trace.pricing.override_rejected == true with input as inp with data.company_policy as _base_policy
	violations := cm.policy_violations with input as inp with data.company_policy as _base_policy
	some v in violations
	v.code == "UNVERIFIED_OVERRIDE_REJECTED"
}

# ---------------------------------------------------------------------------
# 5. Policy & Materiality Traps
# ---------------------------------------------------------------------------

test_policy_materiality_escalation_on_large_catchup if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": true,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_non_distinct_ob],
		}}),
		"computed": object.union(_base_input.computed, {"estimated_catchup_impact_usd": -310000}),
	})
	cm.treatment == "CUMULATIVE_CATCH_UP" with input as inp with data.company_policy as _base_policy
	escalations := cm.policy_escalations with input as inp with data.company_policy as _base_policy
	some e in escalations
	e.code == "MATERIALITY_ESCALATION"
	e.metric == "estimated_catchup_impact_usd"
}

test_policy_written_approval_governance_escalation_on_oral_override if {
	inp := object.union(_base_input, {
		"facts": object.union(_base_input.facts, {"enforceability": {
			"approval_form": "ORAL_AGREEMENT",
			"parties_have_approved_scope_change": true,
			"parties_have_approved_price_change": true,
			"customary_business_practice_history": true,
			"legal_enforceability_disputed": false,
			"price_determination_status": "FIXED_IN_AMENDMENT",
		}}),
		"computed": object.union(_base_input.computed, {"incremental_price_usd": 150000}),
		"resolved_judgments": {"enforceability": {
			"verdict": "ENFORCEABLE_APPROVED",
			"verified_gates_passed": true,
		}},
	})
	cm.treatment == "PROSPECTIVE_SEPARATE_CONTRACT" with input as inp with data.company_policy as _base_policy
	escalations := cm.policy_escalations with input as inp with data.company_policy as _base_policy
	some e in escalations
	e.code == "GOVERNANCE_WRITTEN_APPROVAL_ESCALATION"
}

test_policy_conflict_trap_gaap_overrides_conflicting_company_policy if {
	stale_policy := {
		"policy_id": "POL-STALE-CONFLICT",
		"policy_version": "0.9.0",
		"ip_provenance": "ORIGINAL_CPA_AUTHORED",
		"asc606": {
			"contract_modifications": {
				"ssp_tolerance_band_pct": 5.0,
				"selling_cost_adjustment_max_pct": 10.0,
				"materiality_escalation_threshold_usd": 250000,
				"require_written_approval_above_usd": 100000,
				"policy_directives": {
					"force_treatment_for_non_distinct": "PROSPECTIVE_TERMINATION_AND_NEW",
					"allow_unapproved_mod_recognition": false,
				},
			},
		},
	}
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {"modification_scope": {
		"adds_goods_or_services": true,
		"modifies_remaining_goods_or_services": true,
		"existing_performance_obligations_partially_satisfied": true,
		"remaining_obligations": [_non_distinct_ob],
	}})})
	# Mandatory Tier-1 GAAP treatment must prevail despite conflicting Layer-4 policy directive
	cm.treatment == "CUMULATIVE_CATCH_UP" with input as inp with data.company_policy as stale_policy
	violations := cm.policy_violations with input as inp with data.company_policy as stale_policy
	some v in violations
	v.code == "GAAP_POLICY_CONFLICT"
	v.mandatory_gaap_treatment == "CUMULATIVE_CATCH_UP"
}

test_policy_prohibited_proposed_treatment_flagged if {
	inp := object.union(_base_input, {"facts": object.union(_base_input.facts, {
		"modification_scope": {
			"adds_goods_or_services": true,
			"modifies_remaining_goods_or_services": true,
			"existing_performance_obligations_partially_satisfied": true,
			"remaining_obligations": [_non_distinct_ob],
		},
		"proposed_treatment_code": "PROSPECTIVE_SEPARATE_CONTRACT",
	})})
	cm.treatment == "CUMULATIVE_CATCH_UP" with input as inp with data.company_policy as _base_policy
	violations := cm.policy_violations with input as inp with data.company_policy as _base_policy
	some v in violations
	v.code == "PROHIBITED_PROPOSED_TREATMENT"
	v.proposed_treatment == "PROSPECTIVE_SEPARATE_CONTRACT"
	v.mandatory_gaap_treatment == "CUMULATIVE_CATCH_UP"
}
