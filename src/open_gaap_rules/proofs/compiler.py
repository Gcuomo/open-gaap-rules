"""Audit-grade ProofCertificate compiler with closed-world 317-node accounting and zero-LLM sensitivity."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc606_math import (
    compute_commission_rate_spread,
    compute_concession_frequency_pct,
    compute_discount_variance_pct,
    compute_incremental_option_discount,
    compute_rework_cost_ratio,
    compute_ssp_corridor_coverage,
    compute_ssp_min_max_ratio,
)
from open_gaap_rules.calculators.asc842_math import populate_asc842_computed_fields
from open_gaap_rules.opa_runner import OPARunner, resolve_opa_command
from open_gaap_rules.paths import get_engine_git_sha, get_engine_paths, get_engine_version
from open_gaap_rules.topology import (
    ASC842_GATE_ALLOWED_VERDICTS,
    ASC842_GATE_TO_HANDOFF_NODE_ID,
)
from open_gaap_rules.verifiers.irac_verifier import GATE_ALLOWED_VERDICTS

PROOF_SCHEMA_VERSION = "1.0.0"

# Canonical map: Pass-2 resolved_judgments gate key -> immutable ASC606-Hxxx node_id
GATE_TO_HANDOFF_NODE_ID: dict[str, str] = {
    "asc340_40_costs": "ASC606-H001",
    "distinctness": "ASC606-H002",
    "enforceability": "ASC606-H003",
    "existing_formula": "ASC606-H004",
    "pricing": "ASC606-H005",
    "principal_agent_items": "ASC606-H006",
    "step0_scope": "ASC606-H007",
    "step1_collectibility": "ASC606-H008",
    "step1_commercial_substance": "ASC606-H009",
    "step1_contract_combination": "ASC606-H010",
    "step1_enforceability": "ASC606-H011",
    "step1_rights_and_payment": "ASC606-H012",
    "step1_termination_penalty": "ASC606-H013",
    "step2_item_distinctness": "ASC606-H014",
    "step3_concession_history": "ASC606-H015",
    "step3_financing": "ASC606-H016",
    "step3_noncash": "ASC606-H017",
    "step3_payable_to_customer": "ASC606-H018",
    "step3_vc_constraint": "ASC606-H019",
    "step4_discount_exception": "ASC606-H020",
    "step4_ssp_estimation": "ASC606-H021",
    "step4_variable_exception": "ASC606-H022",
    "step5_items": "ASC606-H023",
    "warranties_and_rights_items": "ASC606-H024",
}

PER_ITEM_JUDGMENT_GATES: frozenset[str] = frozenset(
    {
        "step2_item_distinctness",
        "principal_agent_items",
        "warranties_and_rights_items",
        "step5_items",
    }
)


def canonical_sha256(payload: Any) -> str:
    """Compute canonical deterministic SHA-256 hex digest over JSON-serializable data."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _detect_opa_version(runner: OPARunner) -> str:
    try:
        proc = subprocess.run(
            [*runner.opa_cmd, "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.startswith("Version:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def _effective_policy_dict(policy_override: Mapping[str, Any] | None) -> dict[str, Any]:
    paths = get_engine_paths()
    base = json.loads(paths.company_policy.read_text(encoding="utf-8"))["company_policy"]
    if not policy_override:
        return base
    override_body = (
        policy_override["company_policy"]
        if "company_policy" in policy_override
        and isinstance(policy_override["company_policy"], Mapping)
        else policy_override
    )
    merged = copy.deepcopy(base)

    def _merge(dst: dict[str, Any], src: Mapping[str, Any]) -> None:
        for k, v in src.items():
            if k in dst and isinstance(dst[k], dict) and isinstance(v, Mapping):
                _merge(dst[k], v)
            else:
                dst[k] = copy.deepcopy(v)

    _merge(merged, override_body)
    return merged


def _resolve_json_path_values(payload: Mapping[str, Any], json_path: str) -> Any:
    """Extract value(s) from ``payload`` at schema ``json_path`` (supporting ``[]`` arrays)."""
    segments = [s for s in json_path.strip("/").split("/") if s]
    current: Any = payload
    for idx, seg in enumerate(segments):
        if seg.endswith("[]"):
            key = seg[:-2]
            if not isinstance(current, Mapping) or key not in current:
                return None
            arr = current[key]
            if not isinstance(arr, list):
                return None
            rest = "/" + "/".join(segments[idx + 1 :])
            vals = [_resolve_json_path_values(elem, rest) for elem in arr if isinstance(elem, Mapping)]
            non_null = [v for v in vals if v is not None]
            if not non_null:
                return None
            return non_null[0] if len(non_null) == 1 else non_null
        if not isinstance(current, Mapping) or seg not in current:
            return None
        current = current[seg]
    return current


def precompute_decimal_steps(
    input_payload: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run deterministic Decimal math pre-computations and emit typed ``DECIMAL_CALC`` steps."""
    enriched = copy.deepcopy(input_payload)
    facts = enriched.get("facts", {})
    computed = enriched.setdefault("computed", {})
    calc_steps: list[dict[str, Any]] = []

    def _add_calc(
        *,
        node_id: str,
        fn_name: str,
        inputs: dict[str, str],
        output: Decimal,
    ) -> None:
        calc_steps.append(
            {
                "step_id": f"CALC-{len(calc_steps) + 1:03d}",
                "step_kind": "DECIMAL_CALC",
                "node_id": node_id,
                "x_discovery_source": "COMPUTED_PYTHON",
                "function_name": fn_name,
                "decimal_inputs": inputs,
                "decimal_output": str(output),
                "value": float(output),
            }
        )

    # 1. ASC 340-40 renewal commission spread
    cc = facts.get("contract_costs") or {}
    if (
        isinstance(cc, Mapping)
        and cc.get("initial_commission_rate_pct") is not None
        and cc.get("renewal_commission_rate_pct") is not None
    ):
        init_s = str(cc["initial_commission_rate_pct"])
        ren_s = str(cc["renewal_commission_rate_pct"])
        spread = compute_commission_rate_spread(init_s, ren_s)
        computed["commission_rate_spread_pct"] = float(spread)
        _add_calc(
            node_id="ASC606-L0002",
            fn_name="compute_commission_rate_spread",
            inputs={"initial_rate": init_s, "renewal_rate": ren_s},
            output=spread,
        )

    # 2. Concession frequency pct
    pt = facts.get("pricing_terms") or {}
    chf = pt.get("concession_history_facts") if isinstance(pt, Mapping) else None
    if (
        isinstance(chf, Mapping)
        and chf.get("erp_segment_credit_memo_count_24m") is not None
        and chf.get("erp_segment_invoice_count_24m") is not None
        and int(chf["erp_segment_invoice_count_24m"]) > 0
    ):
        cm = int(chf["erp_segment_credit_memo_count_24m"])
        inv = int(chf["erp_segment_invoice_count_24m"])
        freq = compute_concession_frequency_pct(cm, inv)
        computed["concession_frequency_pct"] = float(freq)
        _add_calc(
            node_id="ASC606-L0009",
            fn_name="compute_concession_frequency_pct",
            inputs={"credit_memo_count": str(cm), "invoice_count": str(inv)},
            output=freq,
        )

    # 3. Per-item rework ratios & option discounts
    rework_map = dict(computed.get("alternative_use_rework_ratios") or {})
    opt_map = dict(computed.get("incremental_option_discounts") or {})
    for item in facts.get("promised_items") or []:
        if not isinstance(item, Mapping):
            continue
        item_id = str(item.get("item_id", ""))
        otf = item.get("over_time_facts") or {}
        auf = otf.get("alternative_use_facts") if isinstance(otf, Mapping) else None
        if (
            isinstance(auf, Mapping)
            and auf.get("estimated_rework_cost_usd") is not None
            and auf.get("contract_price_usd") is not None
            and Decimal(str(auf["contract_price_usd"])) > Decimal("0")
        ):
            rw_s = str(auf["estimated_rework_cost_usd"])
            cp_s = str(auf["contract_price_usd"])
            ratio = compute_rework_cost_ratio(rw_s, cp_s)
            rework_map[item_id] = float(ratio)
            _add_calc(
                node_id="ASC606-L0001",
                fn_name="compute_rework_cost_ratio",
                inputs={"item_id": item_id, "estimated_rework_cost_usd": rw_s, "contract_price_usd": cp_s},
                output=ratio,
            )
        wt = item.get("warranty_and_option_terms") or {}
        if (
            isinstance(wt, Mapping)
            and wt.get("standard_customer_discount_pct") is not None
            and wt.get("option_discount_pct") is not None
        ):
            std_s = str(wt["standard_customer_discount_pct"])
            opt_s = str(wt["option_discount_pct"])
            inc = compute_incremental_option_discount(std_s, opt_s)
            opt_map[item_id] = float(inc)
            _add_calc(
                node_id="ASC606-L0011",
                fn_name="compute_incremental_option_discount",
                inputs={"item_id": item_id, "standard_discount": std_s, "option_discount": opt_s},
                output=inc,
            )
    if rework_map:
        computed["alternative_use_rework_ratios"] = rework_map
    if opt_map:
        computed["incremental_option_discounts"] = opt_map

    # 4. Step 4 SSP variability & bundle discount variance
    at = facts.get("allocation_terms") or {}
    if isinstance(at, Mapping):
        cov_map = dict(computed.get("ssp_corridor_coverage_pct") or {})
        ratio_map = dict(computed.get("ssp_min_max_ratio") or {})
        for obs in at.get("ssp_observations") or []:
            if not isinstance(obs, Mapping):
                continue
            item_id = str(obs.get("item_id", ""))
            svf = obs.get("ssp_variability_facts")
            if isinstance(svf, Mapping):
                if (
                    svf.get("erp_standalone_sales_in_corridor_count_12m") is not None
                    and svf.get("erp_sku_standalone_sales_count_12m") is not None
                    and int(svf["erp_sku_standalone_sales_count_12m"]) > 0
                ):
                    in_c = int(svf["erp_standalone_sales_in_corridor_count_12m"])
                    tot = int(svf["erp_sku_standalone_sales_count_12m"])
                    cov = compute_ssp_corridor_coverage(in_c, tot)
                    cov_map[item_id] = float(cov)
                    _add_calc(
                        node_id="ASC606-L0013",
                        fn_name="compute_ssp_corridor_coverage",
                        inputs={"item_id": item_id, "in_corridor_count": str(in_c), "total_sales_count": str(tot)},
                        output=cov,
                    )
                if (
                    svf.get("erp_min_standalone_price_usd") is not None
                    and svf.get("erp_max_standalone_price_usd") is not None
                ):
                    mn_s = str(svf["erp_min_standalone_price_usd"])
                    mx_s = str(svf["erp_max_standalone_price_usd"])
                    mm = compute_ssp_min_max_ratio(mn_s, mx_s)
                    ratio_map[item_id] = float(mm)
                    _add_calc(
                        node_id="ASC606-L0014",
                        fn_name="compute_ssp_min_max_ratio",
                        inputs={"item_id": item_id, "min_price_usd": mn_s, "max_price_usd": mx_s},
                        output=mm,
                    )
        if cov_map:
            computed["ssp_corridor_coverage_pct"] = cov_map
        if ratio_map:
            computed["ssp_min_max_ratio"] = ratio_map

        bdt = at.get("bundle_discount_terms") or {}
        esf = bdt.get("erp_subset_facts") if isinstance(bdt, Mapping) else None
        if (
            isinstance(esf, Mapping)
            and esf.get("current_contract_discount_pct") is not None
            and esf.get("subset_bundle_historical_discount_pct") is not None
        ):
            cur_s = str(esf["current_contract_discount_pct"])
            his_s = str(esf["subset_bundle_historical_discount_pct"])
            var = compute_discount_variance_pct(cur_s, his_s)
            computed["subset_discount_variance_pct"] = float(var)
            _add_calc(
                node_id="ASC606-L0015",
                fn_name="compute_discount_variance_pct",
                inputs={"current_discount_pct": cur_s, "historical_discount_pct": his_s},
                output=var,
            )

    return enriched, calc_steps


def _extract_active_judgment_slots(
    resolved_judgments: Mapping[str, Any],
) -> list[tuple[str, str | None, Mapping[str, Any]]]:
    """Flatten scalar and per-item ``resolved_judgments`` entries into (gate, item_id, slot)."""
    entries: list[tuple[str, str | None, Mapping[str, Any]]] = []
    for gate in sorted(resolved_judgments.keys()):
        val = resolved_judgments[gate]
        if not isinstance(val, Mapping):
            continue
        if gate in PER_ITEM_JUDGMENT_GATES or "verdict" not in val:
            for item_id in sorted(val.keys()):
                slot = val[item_id]
                if isinstance(slot, Mapping) and "verdict" in slot:
                    entries.append((gate, str(item_id), slot))
        else:
            entries.append((gate, None, val))
    return entries


def _diff_decisions(base: Mapping[str, Any], alt: Mapping[str, Any]) -> dict[str, Any]:
    delta: dict[str, Any] = {}
    all_keys = sorted(set(base.keys()) | set(alt.keys()))
    for k in all_keys:
        if base.get(k) != alt.get(k):
            delta[k] = {"baseline": base.get(k), "counterfactual": alt.get(k)}
    return delta


def _seal_certificate(cert_without_digest: dict[str, Any]) -> dict[str, Any]:
    sealed = copy.deepcopy(cert_without_digest)
    sealed["provenance"]["certificate_sha256"] = ""
    digest = canonical_sha256(sealed)
    sealed["provenance"]["certificate_sha256"] = digest
    return sealed


def compile_proof(
    facts: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
    resolved_judgments: Mapping[str, Any] | None = None,
    gate_certs: Mapping[str, Mapping[str, Any]] | None = None,
    opa_runner: OPARunner | None = None,
    *,
    topic: str = "asc606",
    shared_context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile a schema-valid, SHA-256 sealed ProofCertificate for an ASC 606 or ASC 842 evaluation."""
    topic_norm = topic.strip().lower()
    if topic_norm not in {"asc606", "asc842"}:
        raise ValueError(f"Unsupported proof topic '{topic}'. Expected 'asc606' or 'asc842'.")

    paths = get_engine_paths()
    runner = opa_runner or OPARunner()
    index_path = paths.asc842_node_index_path if topic_norm == "asc842" else paths.node_index_path
    node_index = json.loads(index_path.read_text(encoding="utf-8"))
    effective_policy = _effective_policy_dict(policy)

    gate_to_handoff = ASC842_GATE_TO_HANDOFF_NODE_ID if topic_norm == "asc842" else GATE_TO_HANDOFF_NODE_ID
    allowed_verdicts_map = ASC842_GATE_ALLOWED_VERDICTS if topic_norm == "asc842" else GATE_ALLOWED_VERDICTS

    # Normalize input payload & merge explicit resolved_judgments / shared_context if provided
    raw_input = copy.deepcopy(dict(facts))
    if shared_context is not None:
        raw_input["shared_context"] = copy.deepcopy(dict(shared_context))
    merged_rj = copy.deepcopy(raw_input.get("resolved_judgments") or {})
    if resolved_judgments:
        for gate, val in resolved_judgments.items():
            merged_rj[gate] = copy.deepcopy(val)
    raw_input["resolved_judgments"] = merged_rj

    # Snapshot exact pre-enrichment facts & resolved_judgments hashes for tamper detection
    facts_for_hash = copy.deepcopy(raw_input)
    facts_for_hash.pop("resolved_judgments", None)
    input_facts_sha256 = canonical_sha256(facts_for_hash)
    policy_sha256 = canonical_sha256(effective_policy)
    resolved_judgments_sha256 = canonical_sha256(merged_rj)

    # 1. Run Decimal pre-computations and collect DECIMAL_CALC steps
    if topic_norm == "asc842":
        enriched_input, calc_steps = populate_asc842_computed_fields(
            raw_input, shared_context=raw_input.get("shared_context")
        )
        # 2. Evaluate ASC 842 pipeline.decision + pipeline.proof_trace in one OPA call
        bundle = runner.eval_asc842_pipeline_with_proof_trace(
            enriched_input, company_policy_override=policy
        )
    else:
        enriched_input, calc_steps = precompute_decimal_steps(raw_input)
        # 2. Evaluate ASC 606 pipeline.decision + pipeline.proof_trace in one OPA call
        bundle = runner.eval_pipeline_with_proof_trace(
            enriched_input, company_policy_override=policy
        )
    decision: dict[str, Any] = bundle["decision"]
    pt: dict[str, Any] = bundle["proof_trace"]
    branches_pt: Mapping[str, Any] = pt.get("branches", {})
    gates_pt: Mapping[str, Any] = pt.get("gates", {})
    active_blocked_handoffs: set[str] = set(pt.get("active_handoff_ids", []))

    # 3. Reconcile all active nodes from metadata/<topic>_node_index.json
    active_non_leaf = [n for n in node_index["nodes"] if n["status"] == "ACTIVE"]
    active_leaves = [l for l in node_index["leaves"] if l["status"] == "ACTIVE"]

    evaluated_det: set[str] = set()
    evaluated_judg: set[str] = set()
    pruned_ids: set[str] = set()
    unresolved_ids: set[str] = set()

    derivation_dag: list[dict[str, Any]] = []
    step_counter = 1

    def _next_step_id(prefix: str) -> str:
        nonlocal step_counter
        sid = f"{prefix}-{step_counter:04d}"
        step_counter += 1
        return sid

    # Record active judgment premises first so we know which H-nodes were resolved
    active_judgment_slots = _extract_active_judgment_slots(merged_rj)
    resolved_handoff_node_ids: set[str] = set()
    for gate, item_id, slot in active_judgment_slots:
        hid = gate_to_handoff.get(gate)
        if not hid:
            continue
        verdict = str(slot.get("verdict", ""))
        verified_ok = bool(slot.get("verified_gates_passed", False))
        memo_id = slot.get("memo_id")
        if gate_certs is not None:
            cert_key = f"{gate}:{item_id}" if item_id else gate
            gcert = gate_certs.get(cert_key) or gate_certs.get(hid) or gate_certs.get(gate)
            if isinstance(gcert, Mapping):
                verified_ok = verified_ok and bool(gcert.get("verified_gates_passed", False))
        if verified_ok:
            resolved_handoff_node_ids.add(hid)
        derivation_dag.append(
            {
                "step_id": _next_step_id("JUDG"),
                "step_kind": "JUDGMENT_PREMISE",
                "node_id": hid,
                "gate": gate,
                "item_id": item_id,
                "chosen_premise": verdict,
                "memo_id": str(memo_id) if memo_id is not None else None,
                "verified_gates_passed": verified_ok,
            }
        )

    # Append DECIMAL_CALC steps
    for cs in calc_steps:
        derivation_dag.append(cs)

    # Record active POLICY_BAND steps read from company_policy.json
    if topic_norm == "asc842":
        p842 = effective_policy.get("asc842", {})
        policy_band_samples = [
            ("ASC842-G003", "asc842.short_term_lease_max_months", p842.get("short_term_lease_max_months")),
            ("ASC842-G004", "asc842.major_part_economic_life_min_pct", p842.get("major_part_economic_life_min_pct")),
            ("ASC842-G004", "asc842.substantially_all_fair_value_min_pct", p842.get("substantially_all_fair_value_min_pct")),
            ("ASC842-G004", "asc842.near_end_of_economic_life_max_pct", p842.get("near_end_of_economic_life_max_pct")),
        ]
    else:
        policy_band_samples = [
            ("ASC606-G026", "asc340_40.elect_short_term_commission_expedient", effective_policy.get("asc340_40", {}).get("elect_short_term_commission_expedient")),
            ("ASC606-G010", "asc606.elect_1yr_financing_expedient", effective_policy.get("asc606", {}).get("elect_1yr_financing_expedient")),
            ("ASC606-G013", "asc606.ssp_corridor_pct", effective_policy.get("asc606", {}).get("ssp_corridor_pct")),
        ]
    for gate_nid, pkey, pval in policy_band_samples:
        g_trace = gates_pt.get(gate_nid, {})
        if g_trace.get("status") == "EVALUATED" and pval is not None:
            derivation_dag.append(
                {
                    "step_id": _next_step_id("POL"),
                    "step_kind": "POLICY_BAND",
                    "node_id": gate_nid,
                    "policy_key": pkey,
                    "policy_value": pval,
                }
            )

    # Account for ROOT + BRANCH + GATE + HANDOFF non-leaf nodes
    gate_status_map: dict[str, str] = {}
    gate_prune_guard: dict[str, str | None] = {}

    for rec in active_non_leaf:
        nid = str(rec["node_id"])
        ntype = str(rec["node_type"])

        if ntype == "ROOT":
            evaluated_det.add(nid)
            derivation_dag.append(
                {
                    "step_id": _next_step_id("DED"),
                    "step_kind": "REGO_DEDUCTION",
                    "node_id": nid,
                    "predicate_result": str(decision.get("pipeline_status", "")),
                    "antecedent_node_ids": [
                        b for b in sorted(branches_pt.keys()) if branches_pt[b].get("status") != "EXPLICITLY_PRUNED"
                    ],
                    "asc_pointers": sorted(decision.get("cited_asc_pointers", [])),
                }
            )
        elif ntype == "BRANCH":
            b_trace = branches_pt.get(nid, {"status": "EXPLICITLY_PRUNED", "pruned_by_leaf": "ASC606-L0200"})
            b_status = str(b_trace.get("status", "EXPLICITLY_PRUNED"))
            if b_status == "EXPLICITLY_PRUNED":
                pruned_ids.add(nid)
                guard = b_trace.get("pruned_by_leaf")
                derivation_dag.append(
                    {
                        "step_id": _next_step_id("PRUNE"),
                        "step_kind": "EXPLICIT_PRUNE",
                        "node_id": nid,
                        "pruned_by_leaf": str(guard) if guard else None,
                        "reason": "Branch short-circuited by upstream deterministic gate.",
                    }
                )
            elif b_status == "BLOCKED":
                unresolved_ids.add(nid)
            else:
                evaluated_det.add(nid)
        elif ntype == "GATE":
            g_trace = gates_pt.get(nid, {"status": "EXPLICITLY_PRUNED", "pruned_by_leaf": "ASC606-L0200"})
            g_status = str(g_trace.get("status", "EXPLICITLY_PRUNED"))
            gate_status_map[nid] = g_status
            gate_prune_guard[nid] = g_trace.get("pruned_by_leaf")
            if g_status == "EXPLICITLY_PRUNED":
                pruned_ids.add(nid)
                guard = g_trace.get("pruned_by_leaf")
                derivation_dag.append(
                    {
                        "step_id": _next_step_id("PRUNE"),
                        "step_kind": "EXPLICIT_PRUNE",
                        "node_id": nid,
                        "pruned_by_leaf": str(guard) if guard else None,
                        "reason": str(g_trace.get("effective_status", "PRUNED")),
                    }
                )
            elif g_status == "BLOCKED":
                unresolved_ids.add(nid)
                derivation_dag.append(
                    {
                        "step_id": _next_step_id("DED"),
                        "step_kind": "REGO_DEDUCTION",
                        "node_id": nid,
                        "predicate_result": "BLOCKED_NEEDS_JUDGMENT",
                        "antecedent_node_ids": list(g_trace.get("used_leaves", [])),
                        "asc_pointers": list(g_trace.get("asc_pointers", [])),
                    }
                )
            else:
                evaluated_det.add(nid)
                derivation_dag.append(
                    {
                        "step_id": _next_step_id("DED"),
                        "step_kind": "REGO_DEDUCTION",
                        "node_id": nid,
                        "predicate_result": str(g_trace.get("effective_status", "EVALUATED")),
                        "antecedent_node_ids": list(g_trace.get("used_leaves", [])),
                        "asc_pointers": list(g_trace.get("asc_pointers", [])),
                    }
                )
        elif ntype == "HANDOFF":
            if nid in active_blocked_handoffs:
                unresolved_ids.add(nid)
            elif nid in resolved_handoff_node_ids:
                evaluated_judg.add(nid)
            else:
                pruned_ids.add(nid)

    # Account for all 256 active LEAVES cleanly via parent gate status + payload presence
    for leaf in active_leaves:
        lid = str(leaf["node_id"])
        parent_gid = str(leaf["parent_gate_id"])
        schema_file = str(leaf["schema_file"])
        parent_status = gate_status_map.get(parent_gid, "EXPLICITLY_PRUNED")

        # Modification-only schema leaves are explicitly pruned during core pipeline evaluation
        if "mod_primitives" in schema_file or parent_status == "EXPLICITLY_PRUNED":
            pruned_ids.add(lid)
            continue

        val = _resolve_json_path_values(enriched_input, str(leaf["json_path"]))
        if val is None:
            # Optional unpopulated Layer 0 / auxiliary leaf on an active gate -> pruned cleanly
            pruned_ids.add(lid)
            continue

        if parent_status == "BLOCKED" and val == "UNCLEAR":
            unresolved_ids.add(lid)
        else:
            evaluated_det.add(lid)

        derivation_dag.append(
            {
                "step_id": _next_step_id("FACT"),
                "step_kind": "FACT_AXIOM",
                "node_id": lid,
                "x_discovery_source": str(leaf["x_discovery_source"]),
                "value": val,
            }
        )

    # Verify closed-world 317-node accounting
    all_active_ids = {
        *(str(n["node_id"]) for n in active_non_leaf),
        *(str(l["node_id"]) for l in active_leaves),
    }
    accounted_ids = evaluated_det | evaluated_judg | pruned_ids | unresolved_ids
    unaccounted_ids = sorted(all_active_ids - accounted_ids)

    completeness_ledger = {
        "total_active_nodes": len(all_active_ids),
        "evaluated_deterministic": len(evaluated_det),
        "evaluated_judgment": len(evaluated_judg),
        "explicitly_pruned": len(pruned_ids),
        "unresolved_blocking": len(unresolved_ids),
        "unaccounted_nodes": len(unaccounted_ids),
        "evaluated_deterministic_ids": sorted(evaluated_det),
        "evaluated_judgment_ids": sorted(evaluated_judg),
        "explicitly_pruned_ids": sorted(pruned_ids),
        "unresolved_blocking_ids": sorted(unresolved_ids),
        "unaccounted_node_ids": unaccounted_ids,
    }

    # 4. Zero-LLM Counterfactual Judgment Sensitivity Sweep
    sensitivity_records: list[dict[str, Any]] = []
    for gate, item_id, slot in active_judgment_slots:
        hid = gate_to_handoff.get(gate)
        allowed = allowed_verdicts_map.get(gate)
        if not hid or not allowed:
            continue
        chosen = str(slot.get("verdict", ""))
        counterfactuals: list[dict[str, Any]] = []
        any_changed = False

        for alt_verdict in allowed:
            if alt_verdict == chosen:
                continue
            alt_input = copy.deepcopy(raw_input if topic_norm == "asc842" else enriched_input)
            if item_id is not None:
                alt_input["resolved_judgments"][gate][item_id]["verdict"] = alt_verdict
                alt_input["resolved_judgments"][gate][item_id]["verified_gates_passed"] = True
            else:
                alt_input["resolved_judgments"][gate]["verdict"] = alt_verdict
                alt_input["resolved_judgments"][gate]["verified_gates_passed"] = True
            if topic_norm == "asc842":
                alt_enriched, _ = populate_asc842_computed_fields(
                    alt_input, shared_context=alt_input.get("shared_context")
                )
                alt_decision = runner.eval_asc842_pipeline(
                    alt_enriched, company_policy_override=policy
                )
            else:
                alt_decision = runner.eval_pipeline(alt_input, company_policy_override=policy)
            delta = _diff_decisions(decision, alt_decision)
            changed = len(delta) > 0
            if changed:
                any_changed = True
            counterfactuals.append(
                {
                    "flipped_to": alt_verdict,
                    "decision_changed": changed,
                    "conclusion_delta": delta,
                }
            )

        # If MOOT, surface dominating evaluated deterministic gate/leaf IDs from parent gate
        dominating: list[str] = []
        if not any_changed:
            parent_gate_id = next(
                (str(n["parent_id"]) for n in active_non_leaf if str(n["node_id"]) == hid and n.get("parent_id")),
                None,
            )
            if parent_gate_id:
                dominating.append(parent_gate_id)
                used = gates_pt.get(parent_gate_id, {}).get("used_leaves", [])
                for u in used:
                    if u in evaluated_det and u not in dominating:
                        dominating.append(u)

        sensitivity_records.append(
            {
                "node_id": hid,
                "gate": gate,
                "item_id": item_id,
                "chosen_premise": chosen,
                "impact": "LOAD_BEARING" if any_changed else "MOOT",
                "dominating_node_ids": dominating,
                "counterfactuals": counterfactuals,
            }
        )

    proof_status = (
        "PROOF_INCOMPLETE_BLOCKED"
        if (
            completeness_ledger["unresolved_blocking"] > 0
            or completeness_ledger["unaccounted_nodes"] > 0
            or decision.get("pipeline_status")
            in {"PENDING_JUDGMENT", "WAVE2_OVERLAY_REQUIRED", "AWAITING_FEDERATED_HANDOFF"}
        )
        else "PROOF_VALID_COMPLETE"
    )

    cert = {
        "schema_version": PROOF_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "proof_status": proof_status,
        "provenance": {
            "engine_version": get_engine_version(),
            "engine_git_sha": get_engine_git_sha(),
            "policy_sha256": policy_sha256,
            "input_facts_sha256": input_facts_sha256,
            "resolved_judgments_sha256": resolved_judgments_sha256,
            "opa_version": _detect_opa_version(runner),
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "certificate_sha256": "",
        },
        "conclusion": decision,
        "derivation_dag": derivation_dag,
        "completeness_ledger": completeness_ledger,
        "judgment_sensitivity": sensitivity_records,
    }
    sealed = _seal_certificate(cert)

    # Validate final certificate against schemas/proof_certificate.schema.json
    cert_schema = json.loads(paths.proof_certificate_schema.read_text(encoding="utf-8"))
    Draft202012Validator(cert_schema).validate(sealed)
    return sealed
