package usgaap.asc606.step1_contract

import rego.v1

import data.usgaap.asc606.predicates.collectibility_credit as coll_credit
import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.enforceability

_ct := input.facts.contract_terms

_policy := data.company_policy.asc606.step1_contract

_substantive_penalty_min := _policy.substantive_termination_penalty_min_pct

_valid_slot(slot, allowed) if {
	slot.verified_gates_passed == true
	slot.verdict in allowed
}

# ---------------------------------------------------------------------------
# Sub-gate 1A: Enforceability & Approval (reuses predicates/enforceability.rego)
# ---------------------------------------------------------------------------

_enf_raw := enforceability.eval_contract_enforceability_raw(_ct.enforceability)

_enf_ambiguities := enforceability.eval_contract_enforceability_ambiguities(
	_ct.enforceability,
	"step1_enforceability",
)

default _enf_override_applied := false

_enf_override_applied if {
	_enf_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_enforceability
	_valid_slot(slot, enforceability.valid_contract_verdicts)
}

default _enf_override_rejected := false

_enf_override_rejected if {
	slot := input.resolved_judgments.step1_enforceability
	not _valid_slot(slot, enforceability.valid_contract_verdicts)
}

_enf_effective := _enf_raw if {
	_enf_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_enforceability.verdict if {
	_enf_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 1B: Identifiable Rights & Payment Terms (ASC 606-10-25-1(b)-(c))
# ---------------------------------------------------------------------------

_valid_rights_payment_verdicts := {"IDENTIFIABLE", "NOT_IDENTIFIABLE"}

_rights_payment_raw := "IDENTIFIABLE" if {
	common.tri_state(_ct.identifiable_rights_to_goods_or_services) == "YES"
	common.tri_state(_ct.identifiable_payment_terms) == "YES"
} else := "NOT_IDENTIFIABLE" if {
	common.tri_state(_ct.identifiable_rights_to_goods_or_services) == "NO"
} else := "NOT_IDENTIFIABLE" if {
	common.tri_state(_ct.identifiable_payment_terms) == "NO"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_rights_payment_ambiguities := {{
	"gate": "step1_rights_and_payment",
	"code": "IDENTIFIABLE_RIGHTS_OR_PAYMENT_UNCLEAR",
	"pointers": ["ASC 606-10-25-1(b)", "ASC 606-10-25-1(c)"],
	"question": "Determine whether each party's rights regarding the goods or services to be transferred and the payment terms are identifiable under ASC 606-10-25-1(b) and 25-1(c).",
}} if {
	_rights_payment_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

default _rights_payment_override_applied := false

_rights_payment_override_applied if {
	_rights_payment_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_rights_and_payment
	_valid_slot(slot, _valid_rights_payment_verdicts)
}

default _rights_payment_override_rejected := false

_rights_payment_override_rejected if {
	slot := input.resolved_judgments.step1_rights_and_payment
	not _valid_slot(slot, _valid_rights_payment_verdicts)
}

_rights_payment_effective := _rights_payment_raw if {
	_rights_payment_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_rights_and_payment.verdict if {
	_rights_payment_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 1C: Commercial Substance (ASC 606-10-25-1(d))
# ---------------------------------------------------------------------------

_valid_substance_verdicts := {"HAS_COMMERCIAL_SUBSTANCE", "NO_COMMERCIAL_SUBSTANCE"}

_barter_or_related_party_red_flag if {
	raw := object.get(_ct, "is_nonmonetary_barter_or_related_party", null)
	raw != null
	common.tri_state(raw) in {"YES", "UNCLEAR"}
}

_substance_raw := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	_barter_or_related_party_red_flag
} else := "HAS_COMMERCIAL_SUBSTANCE" if {
	_ct.commercial_substance_expected_cash_flow_change == "CLEAR_ECONOMIC_CHANGE"
} else := "NO_COMMERCIAL_SUBSTANCE" if {
	_ct.commercial_substance_expected_cash_flow_change == "NO_ECONOMIC_CHANGE"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_substance_ambiguities := {{
	"gate": "step1_commercial_substance",
	"code": "COMMERCIAL_SUBSTANCE_JUDGMENT",
	"pointers": ["ASC 606-10-25-1(d)"],
	"question": "Assess whether the risk, timing, or amount of the entity's future cash flows is expected to change as a result of the contract under ASC 606-10-25-1(d).",
}} if {
	_substance_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

default _substance_override_applied := false

_substance_override_applied if {
	_substance_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_commercial_substance
	_valid_slot(slot, _valid_substance_verdicts)
}

default _substance_override_rejected := false

_substance_override_rejected if {
	slot := input.resolved_judgments.step1_commercial_substance
	not _valid_slot(slot, _valid_substance_verdicts)
}

_substance_effective := _substance_raw if {
	_substance_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_commercial_substance.verdict if {
	_substance_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sub-gate 1D: Collectibility (ASC 606-10-25-1(e))
# ---------------------------------------------------------------------------

_valid_collect_verdicts := {"COLLECTIBLE_PROBABLE", "NOT_COLLECTIBLE"}

_coll := _ct.collectibility

_collect_raw := coll_credit.evaluate(_ct, object.get(input, "computed", {}), data.company_policy) if {
	coll_credit.has_facts(_ct)
} else := "COLLECTIBLE_PROBABLE" if {
	_coll.upfront_deposit_or_collateral_covers_exposure == true
} else := "COLLECTIBLE_PROBABLE" if {
	_coll.customer_credit_tier in {"INVESTMENT_GRADE", "ESTABLISHED_PAYMENT_HISTORY"}
	_coll.prior_writeoffs_or_bankruptcy_indicator == false
	_coll.explicit_or_implicit_price_concession_history == false
} else := "NOT_COLLECTIBLE" if {
	_coll.customer_credit_tier == "DISTRESSED_OR_STARTUP_UNFUNDED"
	_coll.upfront_deposit_or_collateral_covers_exposure == false
	_coll.prior_writeoffs_or_bankruptcy_indicator == true
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_collect_ambiguities := {{
	"gate": "step1_collectibility",
	"code": "COLLECTIBILITY_THRESHOLD_JUDGMENT",
	"pointers": ["ASC 606-10-25-1(e)", "ASC 606-10-25-4"],
	"question": "Evaluate customer ability and intention to pay the consideration to which the entity will be entitled (including any implicit price concession) under ASC 606-10-25-1(e).",
}} if {
	_collect_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

default _collect_override_applied := false

_collect_override_applied if {
	_collect_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_collectibility
	_valid_slot(slot, _valid_collect_verdicts)
}

default _collect_override_rejected := false

_collect_override_rejected if {
	slot := input.resolved_judgments.step1_collectibility
	not _valid_slot(slot, _valid_collect_verdicts)
}

_collect_effective := _collect_raw if {
	_collect_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_collectibility.verdict if {
	_collect_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Mutual Termination Without Compensation (ASC 606-10-25-4)
# ---------------------------------------------------------------------------

_mutual_whim_no_contract if {
	_ct.termination_rights.either_party_can_terminate_without_compensation == true
	_ct.termination_rights.enforceable_notice_period_months == 0
}

# ---------------------------------------------------------------------------
# Core Step 1 Failure vs. Pass (Short-Circuits Sub-gates 1E & 1F)
# ---------------------------------------------------------------------------

_core_step1_failed if {
	_enf_effective == "NOT_ENFORCEABLE"
}

_core_step1_failed if {
	_rights_payment_effective == "NOT_IDENTIFIABLE"
}

_core_step1_failed if {
	_substance_effective == "NO_COMMERCIAL_SUBSTANCE"
}

_core_step1_failed if {
	_collect_effective == "NOT_COLLECTIBLE"
}

_core_step1_failed if {
	_mutual_whim_no_contract
}

_core_step1_passed if {
	not _core_step1_failed
	_enf_effective == "ENFORCEABLE"
	_rights_payment_effective == "IDENTIFIABLE"
	_substance_effective == "HAS_COMMERCIAL_SUBSTANCE"
	_collect_effective == "COLLECTIBLE_PROBABLE"
}

# ---------------------------------------------------------------------------
# Sub-gate 1E: Termination-for-Convenience Duration Cap (ASC 606-10-25-3)
# Strictly short-circuited when core Step 1 fails or is ambiguous
# ---------------------------------------------------------------------------

_valid_term_verdicts := {"SUBSTANTIVE_PENALTY_FULL_TERM", "NON_SUBSTANTIVE_CAP_TO_NOTICE"}

_tr := _ct.termination_rights

default gate_term_executed := false

gate_term_executed if {
	_core_step1_passed
}

_term_raw := "SUBSTANTIVE_PENALTY_FULL_TERM" if {
	_tr.customer_can_terminate_for_convenience == false
	_tr.either_party_can_terminate_without_compensation == false
} else := "NON_SUBSTANTIVE_CAP_TO_NOTICE" if {
	_tr.either_party_can_terminate_without_compensation == true
} else := "NON_SUBSTANTIVE_CAP_TO_NOTICE" if {
	_tr.customer_can_terminate_for_convenience == true
	_tr.termination_penalty_type == "NONE"
} else := "SUBSTANTIVE_PENALTY_FULL_TERM" if {
	_tr.customer_can_terminate_for_convenience == true
	_tr.termination_penalty_type in {"FIXED_FEE", "PERCENTAGE_OF_REMAINING_FEES"}
	input.computed.termination_penalty_pct_of_remaining >= _substantive_penalty_min
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_term_ambiguities := {{
	"gate": "step1_termination_penalty",
	"code": "TERMINATION_PENALTY_SUBSTANTIVENESS",
	"pointers": ["ASC 606-10-25-3"],
	"question": "Determine whether the termination-for-convenience penalty is substantive such that enforceable rights and obligations persist across the stated term under ASC 606-10-25-3.",
}} if {
	_term_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

default _term_override_applied := false

_term_override_applied if {
	gate_term_executed
	_term_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_termination_penalty
	_valid_slot(slot, _valid_term_verdicts)
}

default _term_override_rejected := false

_term_override_rejected if {
	gate_term_executed
	slot := input.resolved_judgments.step1_termination_penalty
	not _valid_slot(slot, _valid_term_verdicts)
}

_term_effective := _term_raw if {
	_term_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_termination_penalty.verdict if {
	_term_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

enforceable_duration_months := 0 if {
	_core_step1_failed
} else := _tr.stated_duration_months if {
	gate_term_executed
	_term_effective == "SUBSTANTIVE_PENALTY_FULL_TERM"
} else := _tr.enforceable_notice_period_months if {
	gate_term_executed
	_term_effective == "NON_SUBSTANTIVE_CAP_TO_NOTICE"
} else := null

# ---------------------------------------------------------------------------
# Sub-gate 1F: Contract Combination (ASC 606-10-25-17)
# Strictly short-circuited when core Step 1 fails or Sub-gate 1E is unresolved
# ---------------------------------------------------------------------------

_valid_comb_verdicts := {"COMBINE_CONTRACTS", "SEPARATE_CONTRACTS"}

_rc := _ct.related_contracts

default gate_combination_executed := false

gate_combination_executed if {
	gate_term_executed
	_term_effective != "AMBIGUOUS_NEEDS_JUDGMENT"
}

_any_25_17_criterion if {
	_rc.negotiated_as_package_single_commercial_objective == true
}

_any_25_17_criterion if {
	_rc.consideration_interdependent_across_contracts == true
}

_any_25_17_criterion if {
	_rc.goods_or_services_form_single_po_across_contracts == true
}

_comb_raw := "SEPARATE_CONTRACTS" if {
	_rc.entered_at_or_near_same_time_with_same_customer == false
} else := "COMBINE_CONTRACTS" if {
	_rc.entered_at_or_near_same_time_with_same_customer == true
	_any_25_17_criterion
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

_comb_ambiguities := {{
	"gate": "step1_contract_combination",
	"code": "CONCURRENT_CONTRACTS_COMBINATION_REVIEW",
	"pointers": [
		"ASC 606-10-25-17",
		"ASC 606-10-25-17(a)",
		"ASC 606-10-25-17(b)",
		"ASC 606-10-25-17(c)",
	],
	"question": "Assess whether contracts entered at or near the same time with the same customer meet any combination criterion under ASC 606-10-25-17(a)-(c).",
}} if {
	_comb_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := set()

default _comb_override_applied := false

_comb_override_applied if {
	gate_combination_executed
	_comb_raw == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.step1_contract_combination
	_valid_slot(slot, _valid_comb_verdicts)
}

default _comb_override_rejected := false

_comb_override_rejected if {
	gate_combination_executed
	slot := input.resolved_judgments.step1_contract_combination
	not _valid_slot(slot, _valid_comb_verdicts)
}

_comb_effective := _comb_raw if {
	_comb_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := input.resolved_judgments.step1_contract_combination.verdict if {
	_comb_override_applied
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

combination_status := "SKIPPED_SHORT_CIRCUIT" if {
	not gate_combination_executed
} else := _comb_effective

# ---------------------------------------------------------------------------
# Cash-Before-Contract Deferral / Recognition (ASC 606-10-25-7 & 25-8)
# ---------------------------------------------------------------------------

_cbc := _ct.cash_before_contract

cash_accounting_treatment := "NOT_APPLICABLE_CONTRACT_EXISTS" if {
	not _core_step1_failed
} else := "NO_CASH_RECEIVED" if {
	_cbc.nonrefundable_cash_received == false
} else := "RECOGNIZE_NONREFUNDABLE_CASH_25_7" if {
	_cbc.nonrefundable_cash_received == true
	_cbc.contract_terminated_and_nonrefundable == true
} else := "RECOGNIZE_NONREFUNDABLE_CASH_25_7" if {
	_cbc.nonrefundable_cash_received == true
	_cbc.entity_has_remaining_obligation_to_transfer == false
	_cbc.consideration_received_substantially_all_and_nonrefundable == true
} else := "DEFER_AS_CONTRACT_LIABILITY_25_8"

# ---------------------------------------------------------------------------
# Module-Level Three-Valued Contract & Short-Circuited Handoffs
# ---------------------------------------------------------------------------

ambiguity_reasons contains h if {
	not _core_step1_failed
	_enf_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _enf_ambiguities
}

ambiguity_reasons contains h if {
	not _core_step1_failed
	_rights_payment_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _rights_payment_ambiguities
}

ambiguity_reasons contains h if {
	not _core_step1_failed
	_substance_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _substance_ambiguities
}

ambiguity_reasons contains h if {
	not _core_step1_failed
	_collect_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _collect_ambiguities
}

ambiguity_reasons contains h if {
	gate_term_executed
	_term_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _term_ambiguities
}

ambiguity_reasons contains h if {
	gate_combination_executed
	_comb_effective == "AMBIGUOUS_NEEDS_JUDGMENT"
	some h in _comb_ambiguities
}

active_judgment_handoffs := ambiguity_reasons

_raw_core_failed if {
	_enf_raw == "NOT_ENFORCEABLE"
}

_raw_core_failed if {
	_rights_payment_raw == "NOT_IDENTIFIABLE"
}

_raw_core_failed if {
	_substance_raw == "NO_COMMERCIAL_SUBSTANCE"
}

_raw_core_failed if {
	_collect_raw == "NOT_COLLECTIBLE"
}

_raw_core_failed if {
	_mutual_whim_no_contract
}

raw_status := "CONTRACT_NOT_EXIST" if {
	_raw_core_failed
} else := "CONTRACT_EXISTS" if {
	_enf_raw == "ENFORCEABLE"
	_rights_payment_raw == "IDENTIFIABLE"
	_substance_raw == "HAS_COMMERCIAL_SUBSTANCE"
	_collect_raw == "COLLECTIBLE_PROBABLE"
	_term_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
	_comb_raw != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

effective_status := "CONTRACT_NOT_EXIST" if {
	_core_step1_failed
} else := "CONTRACT_EXISTS" if {
	_core_step1_passed
	_term_effective != "AMBIGUOUS_NEEDS_JUDGMENT"
	_comb_effective != "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Bare ASC Pointers, Policy Violations, and Gate Trace
# ---------------------------------------------------------------------------

cited_asc_pointers contains ptr if {
	effective_status == "CONTRACT_EXISTS"
	some ptr in {"ASC 606-10-25-1", "ASC 606-10-25-2", "ASC 606-10-25-3"}
}

cited_asc_pointers contains "ASC 606-10-25-17" if {
	gate_combination_executed
	_comb_effective == "COMBINE_CONTRACTS"
}

cited_asc_pointers contains "ASC 606-10-25-1" if {
	effective_status == "CONTRACT_NOT_EXIST"
}

cited_asc_pointers contains "ASC 606-10-25-4" if {
	_mutual_whim_no_contract
}

cited_asc_pointers contains "ASC 606-10-25-7" if {
	cash_accounting_treatment == "RECOGNIZE_NONREFUNDABLE_CASH_25_7"
}

cited_asc_pointers contains "ASC 606-10-25-8" if {
	cash_accounting_treatment == "DEFER_AS_CONTRACT_LIABILITY_25_8"
}

policy_violations contains violation if {
	_enf_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_enforceability",
		"pointers": ["ASC 606-10-25-1(a)", "ASC 606-10-25-2"],
	}
}

policy_violations contains violation if {
	_rights_payment_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_rights_and_payment",
		"pointers": ["ASC 606-10-25-1(b)", "ASC 606-10-25-1(c)"],
	}
}

policy_violations contains violation if {
	_substance_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_commercial_substance",
		"pointers": ["ASC 606-10-25-1(d)"],
	}
}

policy_violations contains violation if {
	_collect_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_collectibility",
		"pointers": ["ASC 606-10-25-1(e)"],
	}
}

policy_violations contains violation if {
	_term_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_termination_penalty",
		"pointers": ["ASC 606-10-25-3"],
	}
}

policy_violations contains violation if {
	_comb_override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "step1_contract_combination",
		"pointers": ["ASC 606-10-25-17"],
	}
}

_skipped_gate := {
	"executed": false,
	"raw_status": "SKIPPED_SHORT_CIRCUIT",
	"effective_status": "SKIPPED_SHORT_CIRCUIT",
	"override_applied": false,
	"override_rejected": false,
}

_term_trace := {
	"executed": true,
	"raw_status": _term_raw,
	"effective_status": _term_effective,
	"override_applied": _term_override_applied,
	"override_rejected": _term_override_rejected,
} if {
	gate_term_executed
} else := _skipped_gate

_comb_trace := {
	"executed": true,
	"raw_status": _comb_raw,
	"effective_status": _comb_effective,
	"override_applied": _comb_override_applied,
	"override_rejected": _comb_override_rejected,
} if {
	gate_combination_executed
} else := _skipped_gate

gate_trace := {
	"enforceability": {
		"executed": true,
		"raw_status": _enf_raw,
		"effective_status": _enf_effective,
		"override_applied": _enf_override_applied,
		"override_rejected": _enf_override_rejected,
	},
	"rights_and_payment": {
		"executed": true,
		"raw_status": _rights_payment_raw,
		"effective_status": _rights_payment_effective,
		"override_applied": _rights_payment_override_applied,
		"override_rejected": _rights_payment_override_rejected,
	},
	"commercial_substance": {
		"executed": true,
		"raw_status": _substance_raw,
		"effective_status": _substance_effective,
		"override_applied": _substance_override_applied,
		"override_rejected": _substance_override_rejected,
	},
	"collectibility": {
		"executed": true,
		"raw_status": _collect_raw,
		"effective_status": _collect_effective,
		"override_applied": _collect_override_applied,
		"override_rejected": _collect_override_rejected,
	},
	"termination_penalty": _term_trace,
	"contract_combination": _comb_trace,
}


# ---------------------------------------------------------------------------
# Structured Proof Trace (Wave A1)
# ---------------------------------------------------------------------------

_pt_handoff_id_by_gate := {
	"step1_collectibility": "ASC606-H008",
	"step1_commercial_substance": "ASC606-H009",
	"step1_contract_combination": "ASC606-H010",
	"step1_enforceability": "ASC606-H011",
	"step1_rights_and_payment": "ASC606-H012",
	"step1_termination_penalty": "ASC606-H013",
}

_pt_emitted_handoffs(target_gates) := sort([hid |
	some h in active_judgment_handoffs
	h.gate in target_gates
	hid := _pt_handoff_id_by_gate[h.gate]
])

_pt_g002_status := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step1_commercial_substance", "step1_contract_combination", "step1_rights_and_payment", "step1_termination_penalty"})) > 0
} else := "EVALUATED"

_pt_g003_status := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step1_enforceability"})) > 0
} else := "EVALUATED"

_pt_g004_status := "BLOCKED" if {
	count(_pt_emitted_handoffs({"step1_collectibility"})) > 0
} else := "EVALUATED"

proof_trace := {
	"ASC606-G002": {
		"status": _pt_g002_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0062", "ASC606-L0053"],
		"emitted_handoffs": _pt_emitted_handoffs({"step1_commercial_substance", "step1_contract_combination", "step1_rights_and_payment", "step1_termination_penalty"}),
		"asc_pointers": [p | some p in cited_asc_pointers],
	},
	"ASC606-G003": {
		"status": _pt_g003_status,
		"effective_status": gate_trace.enforceability.effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0062"],
		"emitted_handoffs": _pt_emitted_handoffs({"step1_enforceability"}),
		"asc_pointers": ["ASC 606-10-25-1(a)", "ASC 606-10-25-2"],
	},
	"ASC606-G004": {
		"status": _pt_g004_status,
		"effective_status": gate_trace.collectibility.effective_status,
		"pruned_by_leaf": null,
		"used_leaves": ["ASC606-L0053"],
		"emitted_handoffs": _pt_emitted_handoffs({"step1_collectibility"}),
		"asc_pointers": ["ASC 606-10-25-1(e)", "ASC 606-10-25-4"],
	},
}
