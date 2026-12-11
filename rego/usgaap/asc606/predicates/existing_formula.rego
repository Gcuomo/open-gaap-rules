package usgaap.asc606.predicates.existing_formula

import rego.v1

import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.existing_formula_terms as ef_terms

valid_verdicts := {
	"EXISTING_CONTRACT_OPERATION",
	"CONTRACT_MODIFICATION",
}

_ef := input.facts.existing_formula

_is_explicit_modification if {
	_ef.triggered_by_existing_contract_clause == false
}

_is_explicit_modification if {
	_ef.requires_mutual_renegotiation == true
}

_is_explicit_modification if {
	ef_terms.has_facts(input.facts)
	ef_terms.evaluate(input.facts, {}, {}) == "CONTRACT_MODIFICATION"
}

_is_explicit_modification if {
	not ef_terms.has_facts(input.facts)
	common.tri_state(_ef.exercise_adds_uncontemplated_scope_or_terms) == "YES"
}

_is_explicit_modification if {
	_ef.clause_type in {"NONE", "RENEGOTIATED_AMENDMENT"}
}

ambiguity_reasons contains reason if {
	not _is_explicit_modification
	_ef.triggered_by_existing_contract_clause == true
	_ef.clause_type in {"OPTION_TO_PURCHASE_ADDITIONAL_GOODS", "OTHER"}
	reason := {
		"gate": "existing_formula",
		"code": "EXISTING_CLAUSE_SCOPE_JUDGMENT",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-55-42"],
		"question": "Determine whether exercising this existing contractual clause represents an operation of original contract terms or a separate/modified contract under ASC 606-10-25-10 and ASC 606-10-55-42.",
	}
}

ambiguity_reasons contains reason if {
	not _is_explicit_modification
	_ef.triggered_by_existing_contract_clause == true
	not _ef.clause_type in {"OPTION_TO_PURCHASE_ADDITIONAL_GOODS", "OTHER"}
	_ef.pricing_formula_specified_in_original_contract == false
	reason := {
		"gate": "existing_formula",
		"code": "EXISTING_CLAUSE_MISSING_PRICING_FORMULA",
		"pointers": ["ASC 606-10-25-10"],
		"question": "Determine whether an existing clause lacking a predefined pricing formula creates new enforceable rights and obligations constituting a contract modification under ASC 606-10-25-10.",
	}
}

ambiguity_reasons contains reason if {
	not _is_explicit_modification
	ef_terms.has_facts(input.facts)
	ef_terms.evaluate(input.facts, {}, {}) == "AMBIGUOUS_NEEDS_JUDGMENT"
	reason := {
		"gate": "existing_formula",
		"code": "EXISTING_CLAUSE_UNCONTEMPLATED_SCOPE_UNCLEAR",
		"pointers": ["ASC 606-10-25-10"],
		"question": "Determine whether exercising this clause alters scope or unit economics outside original contract terms under ASC 606-10-25-10.",
	}
}

ambiguity_reasons contains reason if {
	not _is_explicit_modification
	not ef_terms.has_facts(input.facts)
	common.tri_state(_ef.exercise_adds_uncontemplated_scope_or_terms) == "UNCLEAR"
	reason := {
		"gate": "existing_formula",
		"code": "EXISTING_CLAUSE_UNCONTEMPLATED_SCOPE_UNCLEAR",
		"pointers": ["ASC 606-10-25-10"],
		"question": "Determine whether exercising this clause alters scope or unit economics outside original contract terms under ASC 606-10-25-10.",
	}
}

default raw_status := "AMBIGUOUS_NEEDS_JUDGMENT"

raw_status := "EXISTING_CONTRACT_OPERATION" if {
	count(ambiguity_reasons) == 0
	not _is_explicit_modification
	ef_terms.has_facts(input.facts)
	ef_terms.evaluate(input.facts, {}, {}) == "EXISTING_CONTRACT_OPERATION"
	_ef.triggered_by_existing_contract_clause == true
	_ef.pricing_formula_specified_in_original_contract == true
	_ef.clause_type in {"PREDEFINED_VOLUME_TIER", "CPI_INDEX_ADJUSTMENT"}
}

raw_status := "EXISTING_CONTRACT_OPERATION" if {
	count(ambiguity_reasons) == 0
	not _is_explicit_modification
	not ef_terms.has_facts(input.facts)
	common.tri_state(_ef.exercise_adds_uncontemplated_scope_or_terms) == "NO"
	_ef.triggered_by_existing_contract_clause == true
	_ef.pricing_formula_specified_in_original_contract == true
	_ef.clause_type in {"PREDEFINED_VOLUME_TIER", "CPI_INDEX_ADJUSTMENT"}
}

raw_status := "CONTRACT_MODIFICATION" if {
	count(ambiguity_reasons) == 0
	_is_explicit_modification
}

_valid_override_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.existing_formula
	_valid_override_slot(slot)
}

default override_rejected := false

override_rejected if {
	slot := input.resolved_judgments.existing_formula
	not _valid_override_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

effective_status := input.resolved_judgments.existing_formula.verdict if {
	override_applied
}

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not override_applied
}
