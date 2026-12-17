package usgaap.asc805.acquirer

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 2 (ASC805-B002 / ASC805-G003): Accounting Acquirer & VIE Override (incl. ASU 2025-03)
# Bare pointers: ASC 805-10-25-4, ASC 805-10-25-5, ASC 805-10-55-12, ASU 2025-03

_h := input.facts.header
_a := input.facts.acquirer

default asu_2025_03_vie_override_applied := false

# When ASU 2025-03 is active and a VIE business is acquired primarily by exchanging equity,
# bypass the automatic primary-beneficiary-as-acquirer rule and evaluate general 805-10-55-12 factors.
asu_2025_03_vie_override_applied if {
	common.is_yes(_a.legal_acquiree_is_vie)
	common.is_yes(_a.transaction_effected_primarily_by_exchanging_equity)
	common.is_yes(_h.policy_effective_asu_2025_03)
}

_reverse_acquisition_indicated if {
	common.is_yes(_a.legal_acquiree_former_owners_hold_majority_voting_rights)
}

_reverse_acquisition_indicated if {
	common.is_yes(_a.legal_acquiree_controls_combined_board_or_senior_mgmt)
}

_reverse_acquisition_indicated if {
	common.is_yes(_a.legal_acquirer_is_nonoperating_shell_or_spac)
}

effective_status := "REVERSE_ACQUISITION_LEGAL_ACQUIREE_IS_ACQUIRER" if {
	asu_2025_03_vie_override_applied
	_reverse_acquisition_indicated
} else := "STANDARD_ACQUISITION_LEGAL_ACQUIRER_IS_ACQUIRER" if {
	asu_2025_03_vie_override_applied
} else := "VIE_PRIMARY_BENEFICIARY_IS_ACQUIRER" if {
	common.is_yes(_a.legal_acquiree_is_vie)
	common.is_yes(_a.acquirer_is_vie_primary_beneficiary)
} else := "REVERSE_ACQUISITION_LEGAL_ACQUIREE_IS_ACQUIRER" if {
	_reverse_acquisition_indicated
} else := "STANDARD_ACQUISITION_LEGAL_ACQUIRER_IS_ACQUIRER"

cited_asc_pointers contains "ASC 805-10-25-4"
cited_asc_pointers contains "ASC 805-10-25-5"
cited_asc_pointers contains "ASC 805-10-55-12"

cited_asc_pointers contains "ASU 2025-03" if {
	asu_2025_03_vie_override_applied
}

policy_violations := set()
active_judgment_handoffs := set()

proof_trace := {
	"ASC805-G003": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
