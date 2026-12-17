package usgaap.asc805.private_entity

import rego.v1

import data.usgaap.asc805.common

# ASC 805 Branch 6 (ASC805-B006 / ASC805-G010): Non-PBE PCC Intangible Accounting Alternative
# Gated on is_non_pbe and mandatory pairing with ASC 350-20 PCC goodwill amortization election.
# Bare pointers: ASC 805-20-25-30, ASC 805-20-25-31, ASC 805-20-25-32, ASC 350-20-15-4, ASU 2014-18

_p := input.facts.private_entity

effective_status := "PBE_PCC_ALTERNATIVE_INELIGIBLE_VIOLATION" if {
	not common.is_non_pbe
	common.is_yes(_p.elects_pcc_intangible_accounting_alternative)
} else := "PBE_NOT_ELIGIBLE" if {
	not common.is_non_pbe
} else := "PCC_INTANGIBLE_REQUIRES_ASC350_GOODWILL_AMORTIZATION_VIOLATION" if {
	common.is_non_pbe
	common.is_yes(_p.elects_pcc_intangible_accounting_alternative)
	common.is_no(_p.elects_pcc_goodwill_amortization_asc350_20)
} else := "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL" if {
	common.is_non_pbe
	common.is_yes(_p.elects_pcc_intangible_accounting_alternative)
	common.is_yes(_p.elects_pcc_goodwill_amortization_asc350_20)
} else := "NON_PBE_STANDARD_INTANGIBLE_RECOGNITION"

subsumed_into_goodwill_categories contains "NONCOMPETE_AGREEMENTS" if {
	effective_status == "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL"
	common.is_yes(_p.has_noncompete_agreements_acquired)
}

subsumed_into_goodwill_categories contains "NON_SEPARABLE_CUSTOMER_RELATED_INTANGIBLES" if {
	effective_status == "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL"
	common.is_yes(_p.has_non_separable_customer_related_intangibles)
}

default pcc_goodwill_hook_active := false

pcc_goodwill_hook_active if {
	effective_status == "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL"
}

pcc_goodwill_hook_active if {
	common.is_non_pbe
	common.is_yes(_p.elects_pcc_goodwill_amortization_asc350_20)
}

policy_violations contains v if {
	effective_status == "PBE_PCC_ALTERNATIVE_INELIGIBLE_VIOLATION"
	v := {
		"code": "PBE_CANNOT_ELECT_PCC_INTANGIBLE_ALTERNATIVE",
		"gate": "ASC805-G010",
		"asc_pointers": ["ASC 805-20-25-30", "ASU 2014-18"],
	}
}

policy_violations contains v if {
	effective_status == "PCC_INTANGIBLE_REQUIRES_ASC350_GOODWILL_AMORTIZATION_VIOLATION"
	v := {
		"code": "PCC_INTANGIBLE_ALTERNATIVE_REQUIRES_ASC350_20_GOODWILL_AMORTIZATION",
		"gate": "ASC805-G010",
		"asc_pointers": ["ASC 805-20-25-32", "ASC 350-20-15-4"],
	}
}

cited_asc_pointers contains "ASC 805-20-25-30" if {
	common.is_yes(_p.elects_pcc_intangible_accounting_alternative)
}

cited_asc_pointers contains "ASC 805-20-25-31" if {
	effective_status == "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL"
}

cited_asc_pointers contains "ASC 805-20-25-32" if {
	common.is_yes(_p.elects_pcc_intangible_accounting_alternative)
}

cited_asc_pointers contains "ASC 350-20-15-4" if {
	pcc_goodwill_hook_active
}

cited_asc_pointers contains "ASU 2014-18" if {
	effective_status == "NON_PBE_PCC_SUBSUME_NONCOMPETE_AND_NONSEPARABLE_CRI_INTO_GOODWILL"
}

proof_trace := {
	"ASC805-G010": {
		"status": "EVALUATED",
		"effective_status": effective_status,
		"pruned_by_leaf": null,
		"emitted_handoffs": [],
		"asc_pointers": sort([p | some p in cited_asc_pointers]),
	},
}
