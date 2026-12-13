package usgaap.asc842.step3_classification

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.step2_term_and_rate

# ASC 842 Step 3 (ASC842-B004 / ASC842-G004): Lessee & Lessor Lease Classification
# Bare pointers only: ASC 842-10-25-2(a)-(e), 842-10-25-3, 842-10-25-3A, 842-30-25-3, ASU 2021-05

_h := input.facts.header
_cl := input.facts.classification
_t := input.facts.term_and_rate
_l := object.get(input.facts, "lessor", {})

_is_lessor if {
	_h.entity_role == "LESSOR"
}

# Layer 4 Policy Cutoffs (Decimal strings parsed via to_number)
_major_part_min := to_number(data.company_policy.asc842.major_part_economic_life_min_pct)
_sub_all_min := to_number(data.company_policy.asc842.substantially_all_fair_value_min_pct)
_near_end_max := to_number(data.company_policy.asc842.near_end_of_economic_life_max_pct)

# Effective numeric ratios (preferring Python Decimal computed fields)
_term_to_life_ratio := input.computed.term_to_economic_life_ratio if {
	is_number(input.computed.term_to_economic_life_ratio)
} else := step2_term_and_rate.effective_lease_term_months / _cl.remaining_economic_life_months if {
	is_number(step2_term_and_rate.effective_lease_term_months)
	is_number(_cl.remaining_economic_life_months)
	_cl.remaining_economic_life_months > 0
}

_pv_to_fv_ratio := input.computed.pv_to_fair_value_ratio if {
	is_number(input.computed.pv_to_fair_value_ratio)
} else := input.computed.pv_lease_payments_usd / _cl.underlying_asset_fair_value_usd if {
	is_number(input.computed.pv_lease_payments_usd)
	is_number(_cl.underlying_asset_fair_value_usd)
	_cl.underlying_asset_fair_value_usd > 0
}

_lessor_pv_with_3p_rvg_ratio := input.computed.lessor_pv_with_third_party_rvg_to_fv_ratio if {
	is_number(input.computed.lessor_pv_with_third_party_rvg_to_fv_ratio)
} else := (input.computed.pv_lease_payments_usd + object.get(_l, "third_party_rvg_pv_usd", 0)) / _cl.underlying_asset_fair_value_usd if {
	is_number(input.computed.pv_lease_payments_usd)
	is_number(_cl.underlying_asset_fair_value_usd)
	_cl.underlying_asset_fair_value_usd > 0
} else := _pv_to_fv_ratio

_rem_life_at_commencement_ratio := input.computed.remaining_life_at_commencement_ratio if {
	is_number(input.computed.remaining_life_at_commencement_ratio)
} else := _cl.remaining_economic_life_months / _cl.total_economic_life_months if {
	is_number(_cl.remaining_economic_life_months)
	is_number(_cl.total_economic_life_months)
	_cl.total_economic_life_months > 0
}

# Near-end-of-economic-life exemption (final 25% of total economic life exempts 25-2(c) and 25-2(d))
default near_end_exemption_applies := false

near_end_exemption_applies if {
	_rem_life_at_commencement_ratio <= _near_end_max
}

# Five ASC 842-10-25-2 criteria
_crit_a_ownership_transfer if {
	common.is_yes(_cl.transfers_ownership_by_end_of_term)
}

_crit_b_purchase_option if {
	common.is_yes(_t.purchase_option_exists)
	common.is_yes(_t.purchase_option_reasonably_certain)
}

_crit_c_major_part_life if {
	not near_end_exemption_applies
	_term_to_life_ratio >= _major_part_min
}

_crit_d_substantially_all_fv if {
	not near_end_exemption_applies
	_pv_to_fv_ratio >= _sub_all_min
}

_crit_e_specialized_no_alt_use if {
	is_number(input.computed.reconfiguration_to_end_fv_ratio)
	input.computed.reconfiguration_to_end_fv_ratio >= 1
} else if {
	is_number(_cl.estimated_reconfiguration_cost_usd)
	is_number(_cl.asset_fair_value_at_end_of_term_usd)
	_cl.estimated_reconfiguration_cost_usd > 0
	_cl.estimated_reconfiguration_cost_usd >= _cl.asset_fair_value_at_end_of_term_usd
}

triggered_finance_criteria contains "25-2(a)_OWNERSHIP_TRANSFER" if {
	_crit_a_ownership_transfer
}

triggered_finance_criteria contains "25-2(b)_PURCHASE_OPTION" if {
	_crit_b_purchase_option
}

triggered_finance_criteria contains "25-2(c)_MAJOR_PART_ECONOMIC_LIFE" if {
	_crit_c_major_part_life
}

triggered_finance_criteria contains "25-2(d)_SUBSTANTIALLY_ALL_FAIR_VALUE" if {
	_crit_d_substantially_all_fv
}

triggered_finance_criteria contains "25-2(e)_SPECIALIZED_NO_ALTERNATIVE_USE" if {
	_crit_e_specialized_no_alt_use
}

# ---------------------------------------------------------------------------
# Lessor Classification + ASU 2021-05 Day-1 Selling Loss Override & 842-30-25-3
# ---------------------------------------------------------------------------

_lessor_df_eligible if {
	_is_lessor
	count(triggered_finance_criteria) == 0
	not near_end_exemption_applies
	_lessor_pv_with_3p_rvg_ratio >= _sub_all_min
	common.is_yes(object.get(_l, "lessee_and_rvg_collectibility_probable", null))
}

_lessor_candidate_class := "SALES_TYPE_LEASE" if {
	_is_lessor
	count(triggered_finance_criteria) > 0
} else := "DIRECT_FINANCING_LEASE" if {
	_lessor_df_eligible
} else := "OPERATING_LEASE" if {
	_is_lessor
}

default asu_2021_05_override_applied := false

asu_2021_05_override_applied if {
	_is_lessor
	_lessor_candidate_class in {"SALES_TYPE_LEASE", "DIRECT_FINANCING_LEASE"}
	common.is_yes(object.get(_l, "has_predominantly_variable_payments_not_index_rate", null))
	object.get(input.computed, "would_recognize_day1_selling_loss", false) == true
}

default lessor_deposit_liability_required := false

lessor_deposit_liability_required if {
	_is_lessor
	_lessor_candidate_class == "SALES_TYPE_LEASE"
	not asu_2021_05_override_applied
	common.is_no(object.get(_l, "lessee_and_rvg_collectibility_probable", null))
}

# Three-valued raw status
raw_status := "OPERATING_LEASE" if {
	_is_lessor
	asu_2021_05_override_applied
} else := _lessor_candidate_class if {
	_is_lessor
	not common.is_unclear(_cl.transfers_ownership_by_end_of_term)
} else := "FINANCE_LEASE" if {
	not _is_lessor
	count(triggered_finance_criteria) > 0
} else := "AMBIGUOUS_NEEDS_JUDGMENT" if {
	common.is_unclear(_cl.transfers_ownership_by_end_of_term)
} else := "OPERATING_LEASE"

ambiguity_reasons contains r if {
	common.is_unclear(_cl.transfers_ownership_by_end_of_term)
	count(triggered_finance_criteria) == 0
	r := "OWNERSHIP_TRANSFER_TERM_UNCLEAR"
}

_rj := input.resolved_judgments.asc842_classification

_has_valid_override if {
	_rj.verified_gates_passed == true
	_rj.verdict in {"FINANCE_LEASE", "OPERATING_LEASE", "SALES_TYPE_LEASE", "DIRECT_FINANCING_LEASE"}
}

effective_status := _rj.verdict if {
	raw_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	_has_valid_override
} else := raw_status

policy_violations := set()

active_judgment_handoffs contains h if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
	h := {
		"gate": "asc842_classification",
		"node_id": "ASC842-H004",
		"reasons": sort([r | some r in ambiguity_reasons]),
		"asc_pointers": [
			"ASC 842-10-25-2",
			"ASC 842-10-25-3",
		],
	}
}

cited_asc_pointers contains "ASC 842-10-25-2"

cited_asc_pointers contains "ASC 842-10-25-2(a)" if {
	_crit_a_ownership_transfer
}

cited_asc_pointers contains "ASC 842-10-25-2(b)" if {
	_crit_b_purchase_option
}

cited_asc_pointers contains "ASC 842-10-25-2(c)" if {
	_crit_c_major_part_life
}

cited_asc_pointers contains "ASC 842-10-25-2(d)" if {
	_crit_d_substantially_all_fv
}

cited_asc_pointers contains "ASC 842-10-25-2(e)" if {
	_crit_e_specialized_no_alt_use
}

cited_asc_pointers contains "ASC 842-10-25-3" if {
	near_end_exemption_applies
}

cited_asc_pointers contains "ASC 842-10-25-3" if {
	_lessor_df_eligible
}

cited_asc_pointers contains p if {
	asu_2021_05_override_applied
	some p in {"ASC 842-10-25-3A", "ASU 2021-05"}
}

cited_asc_pointers contains "ASC 842-30-25-3" if {
	lessor_deposit_liability_required
}

_gate_status := "BLOCKED" if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := "EVALUATED"

_emitted_handoffs := ["ASC842-H004"] if {
	effective_status == "AMBIGUOUS_NEEDS_JUDGMENT"
} else := []

proof_trace := {
	"ASC842-G004": {
		"status": _gate_status,
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": _emitted_handoffs,
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
