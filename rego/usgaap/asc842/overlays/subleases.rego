package usgaap.asc842.overlays.subleases

import rego.v1

import data.usgaap.asc842.common

# ASC 842 Branch B007 (ASC842-G009): Sublease Accounting Overlay
# Bare pointers only: ASC 842-10-25-1, 842-20-35-14
# Enforces sublease classification by reference to the underlying asset (not the ROU asset)
# when the original head lease is not extinguished.

_sub := object.get(input.facts, "sublease", {})

effective_status := "HEAD_LEASE_EXTINGUISHED_DERECOGNIZE" if {
	common.is_yes(object.get(_sub, "head_lease_is_extinguished", null))
} else := "SEPARATE_SUBLEASE_CLASSIFIED_ON_UNDERLYING_ASSET"

classification_reference_basis := "UNDERLYING_ASSET" if {
	effective_status == "SEPARATE_SUBLEASE_CLASSIFIED_ON_UNDERLYING_ASSET"
} else := "NOT_APPLICABLE_EXTINGUISHED"

head_lease_accounting_retained := true if {
	effective_status == "SEPARATE_SUBLEASE_CLASSIFIED_ON_UNDERLYING_ASSET"
} else := false

policy_violations := set()
active_judgment_handoffs := set()

cited_asc_pointers contains "ASC 842-10-25-1"

proof_trace := {
	"ASC842-G009": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"used_leaves": [],
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
