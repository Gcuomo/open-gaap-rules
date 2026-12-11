package usgaap.asc606.predicates.concession_history

import rego.v1

# Layer 0 ERP billing/credit-memo telemetry rollup for implied concession history.
# Pure helpers taking (pricing_container, computed, policy).

has_facts(container) if {
	object.get(container, "concession_history_facts", null) != null
}

_facts(container) := container.concession_history_facts

_cfg(policy) := object.get(object.get(policy, "asc606", {}), "concession_history", {})

_min_sample(policy) := object.get(_cfg(policy), "min_sample_invoices_24m", 10)

_clear_max_freq(policy) := object.get(_cfg(policy), "clear_no_history_max_freq_pct", 0.02)

_alert_freq_min(policy) := object.get(_cfg(policy), "alert_freq_min_pct", 0.05)

_alert_avg_dollar(policy) := object.get(_cfg(policy), "alert_avg_dollar_pct", 0.05)

_freq_pct(container, computed) := freq if {
	freq := object.get(computed, "concession_frequency_pct", null)
	freq != null
} else := cm / inv if {
	f := _facts(container)
	inv := object.get(f, "erp_segment_invoice_count_24m", null)
	cm := object.get(f, "erp_segment_credit_memo_count_24m", null)
	inv != null
	cm != null
	inv > 0
}

evaluate(container, computed, policy) := "NO_IMPLIED_CONCESSION" if {
	f := _facts(container)
	inv := object.get(f, "erp_segment_invoice_count_24m", null)
	cm := object.get(f, "erp_segment_credit_memo_count_24m", null)
	inv != null
	cm != null
	inv >= _min_sample(policy)
	object.get(f, "credit_memos_stem_solely_from_quality_defects", "UNCLEAR") == "YES"
} else := "NO_IMPLIED_CONCESSION" if {
	f := _facts(container)
	inv := object.get(f, "erp_segment_invoice_count_24m", null)
	cm := object.get(f, "erp_segment_credit_memo_count_24m", null)
	avg_pct := object.get(f, "avg_concession_pct_of_invoice", null)
	inv != null
	cm != null
	avg_pct != null
	inv >= _min_sample(policy)
	object.get(f, "credit_memos_stem_solely_from_quality_defects", "UNCLEAR") in {"YES", "NO"}
	freq := _freq_pct(container, computed)
	freq <= _clear_max_freq(policy)
	avg_pct < _alert_avg_dollar(policy)
} else := "IMPLIED_CONCESSION_HISTORY_EVALUATION"
