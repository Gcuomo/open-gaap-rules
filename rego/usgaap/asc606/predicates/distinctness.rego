package usgaap.asc606.predicates.distinctness

import rego.v1

import data.usgaap.asc606.predicates.common
import data.usgaap.asc606.predicates.context_distinctness as ctx_dist
import data.usgaap.asc606.predicates.readily_available as ra
import data.usgaap.asc606.predicates.series_criteria as sc

valid_verdicts := {
	"ALL_DISTINCT",
	"NONE_DISTINCT",
	"MIXED_DISTINCT_AND_NON_DISTINCT",
}

# ---------------------------------------------------------------------------
# Pure reusable item-level helper functions (shared by modifications & core steps)
# ---------------------------------------------------------------------------

has_any_25_21_indicator(item) if {
	common.tri_state(item.requires_significant_integration_service) == "YES"
}

has_any_25_21_indicator(item) if {
	common.tri_state(item.significantly_modifies_or_customizes_existing_items) == "YES"
}

has_any_25_21_indicator(item) if {
	common.tri_state(item.highly_interdependent_or_interrelated) == "YES"
}

_all_25_21_indicators_no(item) if {
	common.tri_state(item.requires_significant_integration_service) == "NO"
	common.tri_state(item.significantly_modifies_or_customizes_existing_items) == "NO"
	common.tri_state(item.highly_interdependent_or_interrelated) == "NO"
}

count_25_21_indicators(item) := count([flag |
	some flag in [
		item.requires_significant_integration_service,
		item.significantly_modifies_or_customizes_existing_items,
		item.highly_interdependent_or_interrelated,
	]
	common.tri_state(flag) == "YES"
])

_series_tri_state(item) := sc.evaluate(item, {}, {}) if {
	sc.has_facts(item)
} else := common.tri_state(item.part_of_single_series_under_25_14b)

_context_separately_identifiable(item) if {
	ctx_dist.has_facts(item)
	ctx_dist.evaluate(item, {}, {}) == "SEPARATELY_IDENTIFIABLE"
}

_context_separately_identifiable(item) if {
	not ctx_dist.has_facts(item)
	_all_25_21_indicators_no(item)
}

_context_integrated_non_distinct(item) if {
	ctx_dist.has_facts(item)
	ctx_dist.evaluate(item, {}, {}) == "INTEGRATED_NON_DISTINCT"
}

_context_integrated_non_distinct(item) if {
	not ctx_dist.has_facts(item)
	count_25_21_indicators(item) >= 2
}

_context_integrated_non_distinct(item) if {
	not ctx_dist.has_facts(item)
	item.sold_standalone_in_catalog == false
	count_25_21_indicators(item) >= 1
}

_can_benefit_tri_state(item) := ra.evaluate(item, {}, {}) if {
	ra.has_facts(item)
} else := common.tri_state(item.customer_can_benefit_with_readily_available_resources)

is_item_distinct(item) if {
	_series_tri_state(item) == "YES"
	_context_separately_identifiable(item)
}

is_item_distinct(item) if {
	_series_tri_state(item) == "NO"
	item.sold_standalone_in_catalog == true
	_can_benefit_tri_state(item) == "YES"
	_context_separately_identifiable(item)
}

is_item_non_distinct(item) if {
	_series_tri_state(item) == "NO"
	_can_benefit_tri_state(item) == "NO"
}

is_item_non_distinct(item) if {
	_series_tri_state(item) == "NO"
	_context_integrated_non_distinct(item)
}

is_item_ambiguous(item) if {
	not is_item_distinct(item)
	not is_item_non_distinct(item)
}

classify_item(item) := "DISTINCT" if {
	is_item_distinct(item)
} else := "NON_DISTINCT" if {
	is_item_non_distinct(item)
} else := "AMBIGUOUS"

# ---------------------------------------------------------------------------
# Sprint 1A Contract Modification Predicate Interface (unchanged contract)
# ---------------------------------------------------------------------------

_obligations := input.facts.modification_scope.remaining_obligations

distinct_obligation_ids contains item.obligation_id if {
	some item in _obligations
	is_item_distinct(item)
}

non_distinct_obligation_ids contains item.obligation_id if {
	some item in _obligations
	is_item_non_distinct(item)
}

ambiguous_obligation_ids contains item.obligation_id if {
	some item in _obligations
	is_item_ambiguous(item)
}

ambiguity_reasons contains reason if {
	count(_obligations) == 0
	reason := {
		"gate": "distinctness",
		"code": "NO_REMAINING_OBLIGATIONS_SPECIFIED",
		"pointers": ["ASC 606-10-25-13"],
		"question": "Identify the remaining goods or services at the modification date to evaluate distinctness under ASC 606-10-25-13.",
	}
}

ambiguity_reasons contains reason if {
	some item in _obligations
	is_item_ambiguous(item)
	reason := {
		"gate": "distinctness",
		"code": "OBLIGATION_DISTINCTNESS_JUDGMENT",
		"obligation_id": item.obligation_id,
		"pointers": ["ASC 606-10-25-19", "ASC 606-10-25-20", "ASC 606-10-25-21"],
		"question": sprintf("Evaluate whether remaining obligation '%s' is capable of being distinct and separately identifiable from prior transfers under ASC 606-10-25-19 through 25-21.", [item.obligation_id]),
	}
}

default raw_status := "AMBIGUOUS_NEEDS_JUDGMENT"

raw_status := "ALL_DISTINCT" if {
	count(_obligations) > 0
	count(ambiguity_reasons) == 0
	count(distinct_obligation_ids) == count(_obligations)
}

raw_status := "NONE_DISTINCT" if {
	count(_obligations) > 0
	count(ambiguity_reasons) == 0
	count(non_distinct_obligation_ids) == count(_obligations)
}

raw_status := "MIXED_DISTINCT_AND_NON_DISTINCT" if {
	count(_obligations) > 0
	count(ambiguity_reasons) == 0
	count(distinct_obligation_ids) > 0
	count(non_distinct_obligation_ids) > 0
}

_valid_override_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.distinctness
	_valid_override_slot(slot)
}

default override_rejected := false

override_rejected if {
	slot := input.resolved_judgments.distinctness
	not _valid_override_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

effective_status := input.resolved_judgments.distinctness.verdict if {
	override_applied
}

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not override_applied
}
