package usgaap.asc606.predicates.pricing

import rego.v1

import data.usgaap.asc606.predicates.concession_history as ch

valid_verdicts := {
	"REFLECTS_SSP",
	"DOES_NOT_REFLECT_SSP",
}

_pr := input.facts.pricing

_enf := input.facts.enforceability

_comp := input.computed

_policy := data.company_policy.asc606.contract_modifications

_ssp_tol := _policy.ssp_tolerance_band_pct

_sell_cost_cap := _policy.selling_cost_adjustment_max_pct

_abs_variance := abs(_comp.ssp_variance_pct)

_clearly_not_ssp if {
	_pr.price_change_is_zero == true
}

_clearly_not_ssp if {
	_comp.incremental_price_usd <= 0
}

_clearly_not_ssp if {
	_pr.discount_rationale == "VOLUME_OR_RELATIONSHIP_CONCESSION"
	_abs_variance > _ssp_tol
}

_clearly_not_ssp if {
	_pr.mechanism in {"OBSERVABLE_CATALOG_SSP", "FIXED_LIST_PRICE", "FIXED_NEGOTIATED_PRICE"}
	_pr.discount_rationale == "NONE"
	_abs_variance > _ssp_tol
}

_clearly_reflects_ssp if {
	_pr.price_change_is_zero == false
	_comp.incremental_price_usd > 0
	_enf.price_determination_status != "PENDING_NEGOTIATION_OR_DISPUTE"
	_pr.mechanism in {"OBSERVABLE_CATALOG_SSP", "FIXED_LIST_PRICE", "FIXED_NEGOTIATED_PRICE"}
	_pr.discount_rationale == "NONE"
	_abs_variance <= _ssp_tol
}

_clearly_reflects_ssp if {
	_pr.price_change_is_zero == false
	_comp.incremental_price_usd > 0
	_enf.price_determination_status != "PENDING_NEGOTIATION_OR_DISPUTE"
	_pr.mechanism in {"OBSERVABLE_CATALOG_SSP", "FIXED_LIST_PRICE", "FIXED_NEGOTIATED_PRICE"}
	_pr.discount_rationale == "CONTRACT_SPECIFIC_SELLING_COST_SAVINGS"
	_abs_variance <= _sell_cost_cap
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	_enf.price_determination_status == "PENDING_NEGOTIATION_OR_DISPUTE"
	reason := {
		"gate": "pricing",
		"code": "UNFINALIZED_PRICE_SSP_ASSESSMENT",
		"pointers": ["ASC 606-10-25-11", "ASC 606-10-25-12(b)", "ASC 606-10-32-5"],
		"question": "Estimate whether the unfinalized transaction price change reflects standalone selling price of the added distinct goods or services under ASC 606-10-25-11 and ASC 606-10-25-12(b).",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	_pr.mechanism in {"CUSTOM_DISCOUNTED_BUNDLE", "VARIABLE_OR_UNSPECIFIED", "NO_PRICE_CHANGE"}
	reason := {
		"gate": "pricing",
		"code": "NON_OBSERVABLE_OR_BUNDLED_PRICING",
		"pointers": ["ASC 606-10-25-12(b)", "ASC 606-10-32-31"],
		"question": "Determine whether the custom bundle or variable pricing for added distinct goods or services reflects standalone selling price with appropriate contract-specific adjustments under ASC 606-10-25-12(b) and ASC 606-10-32-31.",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	_pr.discount_rationale == "UNDOCUMENTED_OR_MIXED"
	reason := {
		"gate": "pricing",
		"code": "UNDOCUMENTED_DISCOUNT_RATIONALE",
		"pointers": ["ASC 606-10-25-12(b)", "ASC 606-10-32-31"],
		"question": "Evaluate whether the undocumented or mixed price discount reflects contract-specific selling cost savings versus a non-SSP price concession under ASC 606-10-25-12(b).",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	_pr.discount_rationale == "CONTRACT_SPECIFIC_SELLING_COST_SAVINGS"
	_abs_variance > _sell_cost_cap
	reason := {
		"gate": "pricing",
		"code": "SELLING_COST_ADJUSTMENT_EXCEEDS_POLICY_CAP",
		"pointers": ["ASC 606-10-25-12(b)", "ASC 606-10-32-31"],
		"question": "Substantiate whether a selling-cost-savings discount exceeding corporate auto-approval tolerance still reflects standalone selling price under ASC 606-10-25-12(b).",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	_pr.discount_rationale == "VOLUME_OR_RELATIONSHIP_CONCESSION"
	_abs_variance <= _ssp_tol
	reason := {
		"gate": "pricing",
		"code": "CONCESSION_WITHIN_SSP_BAND_REVIEW",
		"pointers": ["ASC 606-10-25-12(b)", "ASC 606-10-32-31"],
		"question": "Assess whether a relationship/volume concession within the quantitative SSP tolerance band qualifies as reflecting standalone selling price under ASC 606-10-25-12(b).",
	}
}

ambiguity_reasons contains reason if {
	not _clearly_not_ssp
	ch.has_facts(_pr)
	ch.evaluate(_pr, _comp, data.company_policy) == "IMPLIED_CONCESSION_HISTORY_EVALUATION"
	reason := {
		"gate": "pricing",
		"code": "IMPLIED_CONCESSION_HISTORY_EVALUATION",
		"pointers": ["ASC 606-10-32-6", "ASC 606-10-32-7", "ASC 606-10-25-12(b)"],
		"question": "Evaluate historical segment credit-memo frequency and average concession magnitude to determine whether an implied price concession exists under ASC 606-10-32-6 and 32-7.",
	}
}

default raw_status := "AMBIGUOUS_NEEDS_JUDGMENT"

raw_status := "DOES_NOT_REFLECT_SSP" if {
	_clearly_not_ssp
}

raw_status := "REFLECTS_SSP" if {
	not _clearly_not_ssp
	count(ambiguity_reasons) == 0
	_clearly_reflects_ssp
}

_valid_override_slot(slot) if {
	slot.verified_gates_passed == true
	slot.verdict in valid_verdicts
}

default override_applied := false

override_applied if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	slot := input.resolved_judgments.pricing
	_valid_override_slot(slot)
}

default override_rejected := false

override_rejected if {
	slot := input.resolved_judgments.pricing
	not _valid_override_slot(slot)
}

effective_status := raw_status if {
	raw_status != "AMBIGUOUS_NEEDS_JUDGMENT"
}

effective_status := input.resolved_judgments.pricing.verdict if {
	override_applied
}

effective_status := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	not override_applied
}
