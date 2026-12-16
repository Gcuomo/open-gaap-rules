package usgaap.asc718.common

import rego.v1

# Standalone ASC 718 tri-state and shared-context helpers.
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
