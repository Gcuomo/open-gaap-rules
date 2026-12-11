package usgaap.asc606.predicates.enforceability

import rego.v1

valid_verdicts := {
	"ENFORCEABLE_APPROVED",
	"SCOPE_APPROVED_PRICE_PENDING",
	"NOT_ENFORCEABLE",
}

valid_contract_verdicts := {
	"ENFORCEABLE",
	"NOT_ENFORCEABLE",
}

# ---------------------------------------------------------------------------
# Pure reusable helper functions (shared by contract_modifications & step1_contract)
# ---------------------------------------------------------------------------

is_form_non_enforceable(approval_form) if {
	approval_form in {"UNEXECUTED_DRAFT_OR_EMAIL", "UNILATERAL_REQUEST_ONLY"}
}

is_form_oral_or_implied(approval_form) if {
	approval_form in {"ORAL_AGREEMENT", "IMPLIED_CUSTOMARY_BUSINESS_PRACTICE"}
}

is_form_executed_written(approval_form) if {
	approval_form in {"EXECUTED_WRITTEN_AMENDMENT", "EXECUTED_WRITTEN_CONTRACT"}
}

_contract_oral_reasons(enf, gate_name) := [{
	"gate": gate_name,
	"code": "ORAL_OR_IMPLIED_APPROVAL_ENFORCEABILITY",
	"pointers": ["ASC 606-10-25-1(a)", "ASC 606-10-25-2"],
	"question": "Assess whether the oral or customary-business-practice approval creates legally enforceable rights and obligations under applicable jurisdiction per ASC 606-10-25-1(a) and ASC 606-10-25-2.",
}] if {
	not is_form_non_enforceable(enf.approval_form)
	enf.parties_committed_to_perform == true
	is_form_oral_or_implied(enf.approval_form)
} else := []

_contract_disputed_reasons(enf, gate_name) := [{
	"gate": gate_name,
	"code": "DISPUTED_LEGAL_ENFORCEABILITY",
	"pointers": ["ASC 606-10-25-1(a)", "ASC 606-10-25-2"],
	"question": "Evaluate whether disputed contract terms establish legally enforceable rights and obligations under ASC 606-10-25-1(a) and ASC 606-10-25-2.",
}] if {
	not is_form_non_enforceable(enf.approval_form)
	enf.parties_committed_to_perform == true
	enf.legal_enforceability_disputed == true
} else := []

eval_contract_enforceability_ambiguities(enf, gate_name) := {r |
	some r in array.concat(
		_contract_oral_reasons(enf, gate_name),
		_contract_disputed_reasons(enf, gate_name),
	)
}

eval_contract_enforceability_raw(enf) := "NOT_ENFORCEABLE" if {
	is_form_non_enforceable(enf.approval_form)
} else := "NOT_ENFORCEABLE" if {
	enf.parties_committed_to_perform == false
} else := "ENFORCEABLE" if {
	is_form_executed_written(enf.approval_form)
	enf.parties_committed_to_perform == true
	enf.legal_enforceability_disputed == false
} else := "AMBIGUOUS_NEEDS_JUDGMENT"

# ---------------------------------------------------------------------------
# Sprint 1A Contract Modification Predicate Interface (unchanged contract)
# ---------------------------------------------------------------------------

_enf := input.facts.enforceability

_scope := input.facts.modification_scope

_is_clearly_non_enforceable if {
	is_form_non_enforceable(_enf.approval_form)
}

_is_clearly_non_enforceable if {
	_enf.parties_have_approved_scope_change == false
	_enf.parties_have_approved_price_change == false
}

_is_price_only_change if {
	_enf.parties_have_approved_scope_change == false
	_enf.parties_have_approved_price_change == true
	_scope.adds_goods_or_services == false
	_scope.modifies_remaining_goods_or_services == false
}

_price_is_pending if {
	_enf.parties_have_approved_price_change == false
}

_price_is_pending if {
	_enf.price_determination_status == "PENDING_NEGOTIATION_OR_DISPUTE"
}

ambiguity_reasons contains reason if {
	not _is_clearly_non_enforceable
	is_form_oral_or_implied(_enf.approval_form)
	reason := {
		"gate": "enforceability",
		"code": "ORAL_OR_IMPLIED_APPROVAL_ENFORCEABILITY",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-25-2"],
		"question": "Assess whether the oral or customary-business-practice approval creates legally enforceable modified rights and obligations under applicable jurisdiction per ASC 606-10-25-10 and ASC 606-10-25-2.",
	}
}

ambiguity_reasons contains reason if {
	not _is_clearly_non_enforceable
	_enf.legal_enforceability_disputed == true
	reason := {
		"gate": "enforceability",
		"code": "DISPUTED_LEGAL_ENFORCEABILITY",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-25-11"],
		"question": "Evaluate whether disputed modification terms establish legally enforceable rights and obligations or require deferring modification accounting under ASC 606-10-25-10 and ASC 606-10-25-11.",
	}
}

ambiguity_reasons contains reason if {
	not _is_clearly_non_enforceable
	is_form_executed_written(_enf.approval_form)
	_enf.legal_enforceability_disputed == false
	_enf.parties_have_approved_scope_change == false
	_enf.parties_have_approved_price_change == true
	not _is_price_only_change
	reason := {
		"gate": "enforceability",
		"code": "SCOPE_UNAPPROVED_WITH_MODIFIED_DELIVERABLES",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-25-11"],
		"question": "Determine whether enforceable approval exists where deliverable scope changes are present but formal scope approval is unconfirmed under ASC 606-10-25-10 and ASC 606-10-25-11.",
	}
}

ambiguity_reasons contains reason if {
	not _is_clearly_non_enforceable
	is_form_executed_written(_enf.approval_form)
	_enf.legal_enforceability_disputed == false
	_enf.parties_have_approved_price_change == true
	_enf.price_determination_status == "UNAPPROVED"
	reason := {
		"gate": "enforceability",
		"code": "CONFLICTING_PRICE_APPROVAL_INDICATORS",
		"pointers": ["ASC 606-10-25-11"],
		"question": "Reconcile conflicting price-approval facts on the written amendment to determine whether price is finalized or must be estimated under ASC 606-10-25-11.",
	}
}

default raw_status := "AMBIGUOUS_NEEDS_JUDGMENT"

raw_status := "NOT_ENFORCEABLE" if {
	_is_clearly_non_enforceable
}

raw_status := "ENFORCEABLE_APPROVED" if {
	not _is_clearly_non_enforceable
	count(ambiguity_reasons) == 0
	is_form_executed_written(_enf.approval_form)
	_enf.legal_enforceability_disputed == false
	_enf.parties_have_approved_price_change == true
	_enf.price_determination_status in {"FIXED_IN_AMENDMENT", "SUBJECT_TO_EXISTING_RATE_CARD"}
}

raw_status := "SCOPE_APPROVED_PRICE_PENDING" if {
	not _is_clearly_non_enforceable
	count(ambiguity_reasons) == 0
	is_form_executed_written(_enf.approval_form)
	_enf.legal_enforceability_disputed == false
	_enf.parties_have_approved_scope_change == true
	_price_is_pending
}

_valid_override_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.enforceability
	_valid_override_slot(slot)
}

default override_rejected := false

override_rejected if {
	slot := input.resolved_judgments.enforceability
	not _valid_override_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

effective_status := input.resolved_judgments.enforceability.verdict if {
	override_applied
}

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not override_applied
}
