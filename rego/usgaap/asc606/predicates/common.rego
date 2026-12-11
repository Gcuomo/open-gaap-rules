package usgaap.asc606.predicates.common

import rego.v1

# Normalize tri-state strings ("YES", "NO", "UNCLEAR") and legacy booleans
# (true/false) into a strict 3-valued domain so downstream rules never treat
# "UNCLEAR" as "NO" via Rego negation (`not`).
tri_state(val) := "YES" if {
	val == true
} else := "NO" if {
	val == false
} else := val if {
	val in {"YES", "NO", "UNCLEAR"}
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
