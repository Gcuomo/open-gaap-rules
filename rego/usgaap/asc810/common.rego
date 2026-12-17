package usgaap.asc810.common

import rego.v1

# Standalone ASC 810 tri-state, shared-context, and exogenous quantitative boundary helpers.
# Strictly topic-isolated: zero cross-topic Rego imports.

tri_state(val) := "YES" if {
	val == true
} else := "NO" if {
	val == false
} else := "YES" if {
	val == "YES"
} else := "NO" if {
	val == "NO"
} else := "UNCLEAR" if {
	val == "UNCLEAR"
} else := "UNCLEAR"

is_yes(val) if {
	tri_state(val) == "YES"
}

is_no(val) if {
	tri_state(val) == "NO"
}

is_unclear(val) if {
	tri_state(val) == "UNCLEAR"
}

entity_is_pbe := input.shared_context.entity.entity_is_pbe if {
	input.shared_context.entity.entity_is_pbe in {"YES", "NO"}
} else := "NO" if {
	input.entity_type == "NON_PBE"
} else := "YES"

default is_non_pbe := false

is_non_pbe if {
	entity_is_pbe == "NO"
}

exogenous_quantitative_boundary := {
	"quantitative_modeling_is_exogenous": true,
	"prohibited_embedded_models": [
		"MONTE_CARLO_EXPECTED_LOSS_SIMULATION",
		"EXPECTED_RESIDUAL_RETURN_PROBABILITY_MODEL",
		"CONSOLIDATION_ELIMINATION_JOURNAL_ENGINE",
		"DCF_EQUITY_SUFFICIENCY_MODEL",
	],
	"consumes_exogenous_booleans_and_cutoffs_only": true,
}
