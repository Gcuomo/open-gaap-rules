package usgaap.asc842.step4_measurement

import rego.v1

import data.usgaap.asc842.common
import data.usgaap.asc842.step2_term_and_rate

# ASC 842 Step 4 (ASC842-B005 / ASC842-G005): Initial Measurement, ASU 2023-01 LHI & Balance Metadata
# Bare pointers only: ASC 842-20-25-2, 842-20-30-1, 842-20-30-5, 842-20-35-12A, ASU 2023-01

_m := input.facts.measurement

# ASU 2023-01 Common-Control Leasehold Improvements (applies to BOTH PBEs and private companies)
common_control_lhi_applies if {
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

effective_status := "SHORT_TERM_EXPENSE_ONLY" if {
	step2_term_and_rate.effective_status == "SHORT_TERM_EXEMPT"
} else := "INITIAL_RECOGNITION_COMPUTED"

initial_lease_liability_usd := 0 if {
	effective_status == "SHORT_TERM_EXPENSE_ONLY"
} else := input.computed.initial_lease_liability_usd if {
	is_number(input.computed.initial_lease_liability_usd)
} else := null

initial_rou_asset_usd := 0 if {
	effective_status == "SHORT_TERM_EXPENSE_ONLY"
} else := input.computed.initial_rou_asset_usd if {
	is_number(input.computed.initial_rou_asset_usd)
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
