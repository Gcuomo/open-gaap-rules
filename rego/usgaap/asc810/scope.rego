package usgaap.asc810.scope

import rego.v1

import data.usgaap.asc810.common

# ASC 810 Branch 1 (ASC810-B001): General Scope Exceptions (G001) & VIE Subsection Exceptions (G002)
# Bare pointers: ASC 810-10-15-10, ASC 810-10-15-12, ASC 810-10-15-17, ASC 946-810-45-2, ASU 2018-17

_h := input.facts.header
_sc := input.facts.scope

# ---------------------------------------------------------------------------
# Gate G001: General ASC 810 Scope Exceptions
# ---------------------------------------------------------------------------

g001_effective_status := "OUT_OF_SCOPE_NOT_A_LEGAL_ENTITY" if {
	common.is_no(_sc.investee_is_legal_entity)
} else := "SCOPE_EXCEPTION_EMPLOYEE_BENEFIT_PLAN" if {
	common.is_yes(_sc.investee_is_employee_benefit_plan)
} else := "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946" if {
	common.is_yes(_sc.reporting_entity_is_investment_company_asc946)
} else := "SCOPE_EXCEPTION_GOVERNMENTAL_ENTITY" if {
	common.is_yes(_sc.investee_is_governmental_entity)
} else := "SCOPE_EXCEPTION_MONEY_MARKET_FUND" if {
	common.is_yes(_sc.investee_is_money_market_fund)
} else := "IN_SCOPE_EVALUATE_VIE_EXCEPTIONS"

# ---------------------------------------------------------------------------
# Gate G002: VIE Subsection Scope Exceptions (Business Scope, NFP, Pre-2004, Non-PBE G010)
# ---------------------------------------------------------------------------

_business_scope_exception_met if {
	common.is_yes(_sc.investee_meets_asc805_business_definition)
	common.is_no(_sc.biz_override_entity_participated_significantly_in_design)
	common.is_no(_sc.biz_override_substantially_all_activities_involve_reporting_entity)
	common.is_no(_sc.biz_override_entity_provides_over_half_subordinated_support)
	common.is_no(_sc.biz_override_securitization_asset_backed_or_single_lessee)
}

g002_effective_status := "VIE_EXCEPTION_NFP_ROUTE_VOE" if {
	common.is_yes(_sc.investee_is_not_for_profit_entity)
} else := "VIE_EXCEPTION_PRE_2004_ROUTE_VOE" if {
	common.is_yes(_sc.qualifies_for_pre_2004_information_unavailable_exception)
} else := "DELEGATE_NON_PBE_COMMON_CONTROL_G010" if {
	common.is_yes(_sc.elects_non_pbe_common_control_vie_alternative)
} else := "VIE_EXCEPTION_BUSINESS_SCOPE_ROUTE_VOE" if {
	_business_scope_exception_met
} else := "PROCEED_TO_VIE_ANALYSIS"

outbound_handoffs contains env if {
	g001_effective_status == "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946"
	env := {
		"handoff_id": "ASC810-H005",
		"handoff_type": "CARVE_OUT_TO_ASC946",
		"caller_topic": "ASC_810",
		"callee_topic": "ASC_946",
		"callee_port": "investment_company_scope.decision",
		"authority_pointers": ["ASC 810-10-15-12", "ASC 946-810-45-2"],
		"payload": {
			"consolidation_case_id": _h.consolidation_case_id,
			"reason": "INVESTMENT_COMPANY_FAIR_VALUE_EXCEPTION",
		},
	}
}

cited_asc_pointers contains "ASC 810-10-15-10"
cited_asc_pointers contains "ASC 810-10-15-12"

cited_asc_pointers contains "ASC 946-810-45-2" if {
	g001_effective_status == "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946"
}

cited_asc_pointers contains "ASC 810-10-15-17" if {
	g001_effective_status == "IN_SCOPE_EVALUATE_VIE_EXCEPTIONS"
}

cited_asc_pointers contains "ASU 2018-17" if {
	g002_effective_status == "DELEGATE_NON_PBE_COMMON_CONTROL_G010"
}

policy_violations := set()
active_judgment_handoffs := set()

_g001_emitted := ["ASC810-H005"] if {
	g001_effective_status == "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946"
} else := []

proof_trace := {
	"ASC810-G001": {
		"status": "EVALUATED",
		"effective_status": g001_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": _g001_emitted,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
	"ASC810-G002": {
		"status": "EVALUATED",
		"effective_status": g002_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
