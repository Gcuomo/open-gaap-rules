package usgaap.asc350.crypto_assets

import rego.v1

import data.usgaap.asc350.common

# ASC 350 Branch 5 (ASC350-B005): Crypto Assets Scope & Fair Value (G009 — ASC 350-60 / ASU 2023-08)
# Bare pointers: ASC 350-60-15-1, ASC 350-60-35-1, ASC 350-30-35-1, ASU 2023-08

_cr := input.facts.crypto_assets

# ---------------------------------------------------------------------------
# Gate G009: Crypto Asset 6-Criteria Scope Bright Lines
# ---------------------------------------------------------------------------

_all_six_crypto_criteria_met if {
	common.is_yes(_cr.crypto_meets_intangible_asset_definition)
	common.is_yes(_cr.crypto_confers_no_enforceable_rights_to_underlying_assets)
	common.is_yes(_cr.crypto_resides_on_distributed_ledger_or_blockchain)
	common.is_yes(_cr.crypto_secured_through_cryptography)
	common.is_yes(_cr.crypto_asset_is_fungible)
	common.is_yes(_cr.crypto_not_created_or_issued_by_entity_or_related_party)
}

g009_effective_status := "IN_SCOPE_ASC350_60_MANDATORY_FVNI" if {
	_all_six_crypto_criteria_met
} else := "FALLBACK_ASC350_30_COST_LESS_IMPAIRMENT"

fvni_separate_presentation_ready := true if {
	g009_effective_status == "IN_SCOPE_ASC350_60_MANDATORY_FVNI"
	common.is_yes(_cr.crypto_fair_value_changes_tracked_separately_in_net_income)
} else := false

cited_asc_pointers contains "ASC 350-60-15-1"
cited_asc_pointers contains "ASU 2023-08"

cited_asc_pointers contains "ASC 350-60-35-1" if {
	g009_effective_status == "IN_SCOPE_ASC350_60_MANDATORY_FVNI"
}

cited_asc_pointers contains "ASC 350-30-35-1" if {
	g009_effective_status == "FALLBACK_ASC350_30_COST_LESS_IMPAIRMENT"
}

outbound_handoffs := set()
policy_violations := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC350-G009": {
		"status": "EVALUATED",
		"effective_status": g009_effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
