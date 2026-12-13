package usgaap.asc842.step4_measurement

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.step2_term_and_rate
import data.usgaap.asc842.step3_classification

# ASC 842 Step 4 (ASC842-B005 / ASC842-G005): Initial Measurement, Lessor & BTS Tags, ASU 2023-01 LHI
# Bare pointers only: ASC 842-20-25-2, 842-20-30-1, 842-20-30-5, 842-20-35-12A, 842-30-25-1..3, 842-30-30-1, ASU 2023-01

_h := input.facts.header
_m := input.facts.measurement

_is_lessor if {
	_h.entity_role == "LESSOR"
}

# ASU 2023-01 Common-Control Leasehold Improvements (applies to BOTH PBEs and private companies)
common_control_lhi_applies if {
	not _is_lessor
	common.entities_under_common_control == "YES"
	common.is_yes(_m.has_common_control_leasehold_improvements)
}

common_control_lhi_amortization := {
	"applies": true,
	"amortization_period_months": _m.remaining_useful_life_to_common_control_group_months,
	"basis": "USEFUL_LIFE_TO_COMMON_CONTROL_GROUP",
	"asc_pointer": "ASC 842-20-35-12A",
} if {
	common_control_lhi_applies
} else := {
	"applies": false,
	"amortization_period_months": null,
	"basis": "NOT_APPLICABLE",
	"asc_pointer": null,
}

effective_status := "DEPOSIT_LIABILITY_842_30_25_3" if {
	_is_lessor
	step3_classification.lessor_deposit_liability_required
} else := "LESSOR_NET_INVESTMENT_RECOGNIZED" if {
	_is_lessor
	step3_classification.effective_status in {"SALES_TYPE_LEASE", "DIRECT_FINANCING_LEASE"}
} else := "LESSOR_OPERATING_ASSET_RETAINED" if {
	_is_lessor
} else := "SHORT_TERM_EXPENSE_ONLY" if {
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
} else := "INITIAL_RECOGNITION_COMPUTED"

initial_lease_liability_usd := 0 if {
	effective_status == "SHORT_TERM_EXPENSE_ONLY"
} else := input.computed.initial_lease_liability_usd if {
	not _is_lessor
	is_number(input.computed.initial_lease_liability_usd)
} else := null

initial_rou_asset_usd := 0 if {
	effective_status == "SHORT_TERM_EXPENSE_ONLY"
} else := input.computed.initial_rou_asset_usd if {
	not _is_lessor
	is_number(input.computed.initial_rou_asset_usd)
} else := null

lessor_net_investment_in_lease_usd := input.computed.lessor_net_investment_in_lease_usd if {
	effective_status == "LESSOR_NET_INVESTMENT_RECOGNIZED"
	is_number(input.computed.lessor_net_investment_in_lease_usd)
} else := null

policy_violations := set()

# Standardized Balance Metadata Tags (conforming to schemas/balance_metadata.schema.json)
_base_balance_tags := {
	"rou_asset": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "ASC842_ROU_ASSET_TEMPORARY_DIFF",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
	"lease_liability": {
		"fx_monetary_class": "MONETARY",
		"tax_basis_rule_tag": "ASC842_LEASE_LIABILITY_TEMPORARY_DIFF",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	effective_status == "INITIAL_RECOGNITION_COMPUTED"
} else := {
	"net_investment_in_lease": {
		"fx_monetary_class": "MONETARY",
		"tax_basis_rule_tag": "LEASE_NET_INV_TEMP_DIFF",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	effective_status == "LESSOR_NET_INVESTMENT_RECOGNIZED"
} else := {
	"underlying_leased_asset": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "LEASED_ASSET_DEPR_TEMP_DIFF",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	effective_status in {"LESSOR_OPERATING_ASSET_RETAINED", "DEPOSIT_LIABILITY_842_30_25_3"}
} else := {}

_lhi_balance_tags := {
	"common_control_leasehold_improvement": {
		"fx_monetary_class": "NON_MONETARY",
		"tax_basis_rule_tag": "ASC842_COMMON_CONTROL_LHI_AMORT",
		"counterparty_entity_id": common.counterparty_entity_id,
		"eps_instrument_class": "NONE",
	},
} if {
	common_control_lhi_applies
} else := {}

balance_metadata_tags := object.union(_base_balance_tags, _lhi_balance_tags)

cited_asc_pointers contains "ASC 842-20-25-2" if {
	effective_status == "SHORT_TERM_EXPENSE_ONLY"
}

cited_asc_pointers contains p if {
	effective_status == "INITIAL_RECOGNITION_COMPUTED"
	some p in {"ASC 842-20-30-1", "ASC 842-20-30-5"}
}

cited_asc_pointers contains p if {
	effective_status == "LESSOR_NET_INVESTMENT_RECOGNIZED"
	some p in {"ASC 842-30-25-1", "ASC 842-30-30-1"}
}

cited_asc_pointers contains "ASC 842-30-25-3" if {
	effective_status == "DEPOSIT_LIABILITY_842_30_25_3"
}

cited_asc_pointers contains "ASC 842-30-25-11" if {
	effective_status == "LESSOR_OPERATING_ASSET_RETAINED"
}

cited_asc_pointers contains p if {
	common_control_lhi_applies
	some p in {"ASC 842-20-35-12A", "ASU 2023-01"}
}

proof_trace := {
	"ASC842-G005": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
