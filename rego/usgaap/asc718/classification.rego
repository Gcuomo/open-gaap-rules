package usgaap.asc718.classification

import rego.v1

import data.usgaap.asc718.common

# ASC 718 Branch 3 (ASC718-B003): Equity vs. Liability Classification (G004 & G005)
# Enforces OVERRIDE_FIRST precedence: any liability trigger overrides equity.
# Bare pointers: ASC 718-10-25-7, ASC 718-10-25-9, ASC 718-10-25-11, ASC 718-10-25-13, ASC 718-10-25-14, ASC 718-10-25-15, ASC 718-10-25-18

_c := input.facts.classification

# ---------------------------------------------------------------------------
# Gate G004: Cash Settlement & Repurchase Features (OVERRIDE_FIRST)
# ---------------------------------------------------------------------------

g004_liability_triggers contains "ASC480_LIABILITY_CLASSIFICATION" if {
	common.is_yes(_c.subject_to_asc480_liability_classification)
}

g004_liability_triggers contains "MANDATORY_CASH_SETTLEMENT" if {
	common.is_yes(_c.mandatory_cash_settlement_required)
}

g004_liability_triggers contains "GRANTEE_CASH_SETTLEMENT_OPTION" if {
	common.is_yes(_c.grantee_holds_cash_settlement_option)
}

g004_liability_triggers contains "IMMATURE_SHARE_REPURCHASE_UNDER_6M" if {
	common.is_yes(_c.has_repurchase_put_or_call_feature)
	common.is_yes(_c.repurchase_before_six_months_mature_shares)
}

g004_liability_triggers contains "NON_FAIR_VALUE_REPURCHASE_FEATURE" if {
	common.is_yes(_c.has_repurchase_put_or_call_feature)
	common.is_yes(_c.repurchase_at_other_than_fair_value)
}

g004_liability_triggers contains "PROBABLE_CONTINGENT_CASH_EVENT" if {
	common.is_yes(_c.contingent_cash_settlement_event_probable)
}

g004_ambiguous if {
	count(g004_liability_triggers) == 0
	common.is_unclear(_c.contingent_cash_settlement_event_probable)
}

g004_ambiguous if {
	count(g004_liability_triggers) == 0
	common.is_yes(_c.has_repurchase_put_or_call_feature)
	common.is_unclear(_c.repurchase_before_six_months_mature_shares)
}

g004_raw_status := "LIABILITY_CLASSIFIED" if {
	count(g004_liability_triggers) > 0
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	g004_ambiguous
} else := "EQUITY_CLASSIFIED"

_rj := input.resolved_judgments.asc718_classification

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"EQUITY_CLASSIFIED", "LIABILITY_CLASSIFIED"}
}

g004_effective_status := _rj.verdict if {
	g004_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := g004_raw_status

# ---------------------------------------------------------------------------
# Gate G005: Fixed Monetary, Indexation & Withholding (OVERRIDE_FIRST)
# ---------------------------------------------------------------------------

g005_liability_triggers contains "PREDOMINANTLY_FIXED_MONETARY_AMOUNT" if {
	common.is_yes(_c.predominantly_fixed_monetary_amount_known_at_inception)
}

g005_liability_triggers contains "NON_STANDARD_INDEXATION_OUTSIDE_CURRENCY_EXCEPTION" if {
	common.is_yes(_c.indexed_to_factor_beyond_service_perf_market)
	common.is_no(_c.indexation_qualifies_for_currency_exception)
}

g005_liability_triggers contains "TAX_WITHHOLDING_ABOVE_MAX_STATUTORY_RATE" if {
	common.is_yes(_c.has_net_share_tax_withholding_feature)
	common.is_yes(_c.tax_withholding_exceeds_max_statutory_rate)
}

g005_effective_status := "LIABILITY_CLASSIFIED" if {
	count(g005_liability_triggers) > 0
} else := "EQUITY_CLASSIFIED"

# Combined Branch 3 Classification (OVERRIDE_FIRST precedence)
all_liability_triggers := g004_liability_triggers | g005_liability_triggers

branch_classification := "LIABILITY_CLASSIFIED" if {
	g004_effective_status == "LIABILITY_CLASSIFIED"
} else := "LIABILITY_CLASSIFIED" if {
	g005_effective_status == "LIABILITY_CLASSIFIED"
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	g004_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EQUITY_CLASSIFIED"

ambiguity_reasons contains "CONTINGENT_CASH_OR_REPURCHASE_MATURITY_UNCLEAR" if {
	g004_raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
}

active_judgment_handoffs contains h if {
	g004_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc718_classification",
		"node_id": "ASC718-H003",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": ["ASC 718-10-25-9", "ASC 718-10-25-11"],
	}
}

cited_asc_pointers contains "ASC 718-10-25-7"
cited_asc_pointers contains "ASC 718-10-25-11"

cited_asc_pointers contains "ASC 718-10-25-9" if {
	common.is_yes(_c.has_repurchase_put_or_call_feature)
}

cited_asc_pointers contains "ASC 718-10-25-13" if {
	common.is_yes(_c.indexed_to_factor_beyond_service_perf_market)
}

cited_asc_pointers contains "ASC 718-10-25-14" if {
	common.is_yes(_c.predominantly_fixed_monetary_amount_known_at_inception)
}

cited_asc_pointers contains "ASC 718-10-25-18" if {
	common.is_yes(_c.has_net_share_tax_withholding_feature)
}

policy_violations := set()

_g004_emitted := ["ASC718-H003"] if {
	g004_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

_g004_trace_status := "BLOCKED" if {
	g004_effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

proof_trace := {
	"ASC718-G004": {
		"status": _g004_trace_status,
		"effective_status": g004_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g004_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC718-G005": {
		"status": "EVALUATED",
		"effective_status": g005_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
