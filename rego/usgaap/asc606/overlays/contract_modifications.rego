package usgaap.asc606.overlays.contract_modifications

import rego.v1

import data.usgaap.asc606.predicates.distinctness
import data.usgaap.asc606.predicates.enforceability
import data.usgaap.asc606.predicates.existing_formula
import data.usgaap.asc606.predicates.pricing

_policy := data.company_policy.asc606.contract_modifications

# Sequential demand-driven gate activation (short-circuiting)
gate1_executed := true

default gate2_executed := false

gate2_executed if {
	existing_formula.effective_status == "CONTRACT_MODIFICATION"
}

default gate3_executed := false

gate3_executed if {
	gate2_executed
	enforceability.effective_status in {"ENFORCEABLE_APPROVED", "SCOPE_APPROVED_PRICE_PENDING"}
}

default gate4_executed := false

gate4_executed if {
	gate3_executed
	distinctness.effective_status == "ALL_DISTINCT"
	input.facts.modification_scope.adds_goods_or_services == true
}

# Active judgment handoffs: only the first unresolved executed gate emits handoffs
active_judgment_handoffs contains handoff if {
	existing_formula.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some handoff in existing_formula.ambiguity_reasons
}

active_judgment_handoffs contains handoff if {
	gate2_executed
	enforceability.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some handoff in enforceability.ambiguity_reasons
}

active_judgment_handoffs contains handoff if {
	gate3_executed
	distinctness.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some handoff in distinctness.ambiguity_reasons
}

active_judgment_handoffs contains handoff if {
	gate4_executed
	pricing.effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	some handoff in pricing.ambiguity_reasons
}

# Mutually exclusive treatment resolution
default treatment := "PENDING_JUDGMENT"

treatment := "NO_MODIFICATION_EXISTING_TERMS" if {
	existing_formula.effective_status == "EXISTING_CONTRACT_OPERATION"
}

treatment := "NO_ACCOUNTING_WAIT_FOR_APPROVAL" if {
	gate2_executed
	enforceability.effective_status == "NOT_ENFORCEABLE"
}

treatment := "CUMULATIVE_CATCH_UP" if {
	gate3_executed
	distinctness.effective_status == "NONE_DISTINCT"
}

treatment := "HYBRID_ALLOCATION" if {
	gate3_executed
	distinctness.effective_status == "MIXED_DISTINCT_AND_NON_DISTINCT"
}

treatment := "PROSPECTIVE_TERMINATION_AND_NEW" if {
	gate3_executed
	distinctness.effective_status == "ALL_DISTINCT"
	input.facts.modification_scope.adds_goods_or_services == false
}

treatment := "PROSPECTIVE_SEPARATE_CONTRACT" if {
	gate4_executed
	pricing.effective_status == "REFLECTS_SSP"
}

treatment := "PROSPECTIVE_TERMINATION_AND_NEW" if {
	gate4_executed
	pricing.effective_status == "DOES_NOT_REFLECT_SSP"
}

# Bare ASC pointers supporting resolved treatment
cited_asc_pointers contains "ASC 606-10-25-10" if {
	treatment == "NO_MODIFICATION_EXISTING_TERMS"
}

cited_asc_pointers contains ptr if {
	treatment == "NO_ACCOUNTING_WAIT_FOR_APPROVAL"
	some ptr in {"ASC 606-10-25-10", "ASC 606-10-25-11"}
}

cited_asc_pointers contains ptr if {
	treatment == "PROSPECTIVE_SEPARATE_CONTRACT"
	some ptr in {"ASC 606-10-25-12", "ASC 606-10-25-12(a)", "ASC 606-10-25-12(b)"}
}

cited_asc_pointers contains "ASC 606-10-25-13(a)" if {
	treatment == "PROSPECTIVE_TERMINATION_AND_NEW"
}

cited_asc_pointers contains "ASC 606-10-25-13(b)" if {
	treatment == "CUMULATIVE_CATCH_UP"
}

cited_asc_pointers contains "ASC 606-10-25-13(c)" if {
	treatment == "HYBRID_ALLOCATION"
}

cited_asc_pointers contains "ASC 606-10-25-11" if {
	gate2_executed
	enforceability.effective_status == "SCOPE_APPROVED_PRICE_PENDING"
}

# Governance & materiality escalations (read exclusively from data.company_policy)
policy_escalations contains escalation if {
	abs(input.computed.estimated_catchup_impact_usd) >= _policy.materiality_escalation_threshold_usd
	escalation := {
		"code": "MATERIALITY_ESCALATION",
		"metric": "estimated_catchup_impact_usd",
		"observed_usd": abs(input.computed.estimated_catchup_impact_usd),
		"threshold_usd": _policy.materiality_escalation_threshold_usd,
		"action": "ESCALATE_TO_TECHNICAL_ACCOUNTING_CONTROLLER",
	}
}

policy_escalations contains escalation if {
	abs(input.computed.incremental_price_usd) >= _policy.materiality_escalation_threshold_usd
	escalation := {
		"code": "MATERIALITY_ESCALATION",
		"metric": "incremental_price_usd",
		"observed_usd": abs(input.computed.incremental_price_usd),
		"threshold_usd": _policy.materiality_escalation_threshold_usd,
		"action": "ESCALATE_TO_TECHNICAL_ACCOUNTING_CONTROLLER",
	}
}

policy_escalations contains escalation if {
	gate2_executed
	enforceability.effective_status in {"ENFORCEABLE_APPROVED", "SCOPE_APPROVED_PRICE_PENDING"}
	input.facts.enforceability.approval_form in {"ORAL_AGREEMENT", "IMPLIED_CUSTOMARY_BUSINESS_PRACTICE"}
	abs(input.computed.incremental_price_usd) >= _policy.require_written_approval_above_usd
	escalation := {
		"code": "GOVERNANCE_WRITTEN_APPROVAL_ESCALATION",
		"approval_form": input.facts.enforceability.approval_form,
		"observed_usd": abs(input.computed.incremental_price_usd),
		"threshold_usd": _policy.require_written_approval_above_usd,
		"action": "OBTAIN_RETROACTIVE_WRITTEN_APPROVAL_AND_DISCLOSE_CONTROL_EXCEPTION",
	}
}

# Policy violations & GAAP-vs.-policy conflict checks (Layer 4 never overrides Tier 1-2 GAAP)
policy_violations contains violation if {
	existing_formula.override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "existing_formula",
		"pointers": ["ASC 606-10-25-10"],
	}
}

policy_violations contains violation if {
	gate2_executed
	enforceability.override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "enforceability",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-25-11"],
	}
}

policy_violations contains violation if {
	gate3_executed
	distinctness.override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "distinctness",
		"pointers": ["ASC 606-10-25-19", "ASC 606-10-25-21"],
	}
}

policy_violations contains violation if {
	gate4_executed
	pricing.override_rejected
	violation := {
		"code": "UNVERIFIED_OVERRIDE_REJECTED",
		"gate": "pricing",
		"pointers": ["ASC 606-10-25-12(b)"],
	}
}

policy_violations contains violation if {
	treatment == "CUMULATIVE_CATCH_UP"
	forced := _policy.policy_directives.force_treatment_for_non_distinct
	forced != null
	forced != "CUMULATIVE_CATCH_UP"
	violation := {
		"code": "GAAP_POLICY_CONFLICT",
		"policy_directive": forced,
		"mandatory_gaap_treatment": "CUMULATIVE_CATCH_UP",
		"pointers": ["ASC 606-10-25-13(b)"],
	}
}

policy_violations contains violation if {
	treatment == "NO_ACCOUNTING_WAIT_FOR_APPROVAL"
	_policy.policy_directives.allow_unapproved_mod_recognition == true
	violation := {
		"code": "GAAP_POLICY_CONFLICT",
		"policy_directive": "allow_unapproved_mod_recognition",
		"mandatory_gaap_treatment": "NO_ACCOUNTING_WAIT_FOR_APPROVAL",
		"pointers": ["ASC 606-10-25-10", "ASC 606-10-25-11"],
	}
}

policy_violations contains violation if {
	treatment != "PENDING_JUDGMENT"
	proposed := input.facts.proposed_treatment_code
	proposed != "NONE"
	proposed != treatment
	violation := {
		"code": "PROHIBITED_PROPOSED_TREATMENT",
		"proposed_treatment": proposed,
		"mandatory_gaap_treatment": treatment,
		"pointers": sort([p | some p in cited_asc_pointers]),
	}
}

# Audit trace across all four gates (lazy per-gate evaluation)
_skipped_trace := {
	"executed": false,
	"raw_status": "SKIPPED_SHORT_CIRCUIT",
	"effective_status": "SKIPPED_SHORT_CIRCUIT",
	"override_applied": false,
	"override_rejected": false,
}

_gate2_trace := {
	"executed": true,
	"raw_status": enforceability.raw_status,
	"effective_status": enforceability.effective_status,
	"override_applied": enforceability.override_applied,
	"override_rejected": enforceability.override_rejected,
} if {
	gate2_executed
} else := _skipped_trace

_gate3_trace := {
	"executed": true,
	"raw_status": distinctness.raw_status,
	"effective_status": distinctness.effective_status,
	"override_applied": distinctness.override_applied,
	"override_rejected": distinctness.override_rejected,
} if {
	gate3_executed
} else := _skipped_trace

_gate4_trace := {
	"executed": true,
	"raw_status": pricing.raw_status,
	"effective_status": pricing.effective_status,
	"override_applied": pricing.override_applied,
	"override_rejected": pricing.override_rejected,
} if {
	gate4_executed
} else := _skipped_trace

gate_trace := {
	"existing_formula": {
		"executed": gate1_executed,
		"raw_status": existing_formula.raw_status,
		"effective_status": existing_formula.effective_status,
		"override_applied": existing_formula.override_applied,
		"override_rejected": existing_formula.override_rejected,
	},
	"enforceability": _gate2_trace,
	"distinctness": _gate3_trace,
	"pricing": _gate4_trace,
}

decision := {
	"treatment": treatment,
	"active_judgment_handoffs": active_judgment_handoffs,
	"policy_escalations": policy_escalations,
	"policy_violations": policy_violations,
	"cited_asc_pointers": cited_asc_pointers,
	"gate_trace": gate_trace,
}
