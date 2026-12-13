package usgaap.asc842.common

import rego.v1

# Standalone ASC 842 tri-state and shared-context helpers.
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

# Elevated shared_context readers with safe fallback to top-level entity_type
entity_is_pbe := input.shared_context.entity.entity_is_pbe if {
	input.shared_context.entity.entity_is_pbe in {"YES", "NO"}
} else := "NO" if {
	input.entity_type == "NON_PBE"
} else := "YES"

entities_under_common_control := input.shared_context.transaction.entities_under_common_control if {
	input.shared_context.transaction.entities_under_common_control in {"YES", "NO", "UNCLEAR"}
} else := "NO"

counterparty_entity_id := input.shared_context.transaction.counterparty_entity_id if {
	is_string(input.shared_context.transaction.counterparty_entity_id)
} else := null
