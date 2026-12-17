"""Canonical Multi-Topic Decision Tree Manifest Exporter for open-gaap-rules.

Introspects ``metadata/<topic>_node_index.json``, ``schemas/*.json``,
``rego/usgaap/<topic>/**/*.rego``, ``examples/conformance/``, and ``knowledge/``
to emit strictly isolated topic manifests:
- ``dist/asc606-bundle/tree_manifest.json`` (immutable ``ASC606-*`` IDs only)
- ``dist/asc842-bundle/tree_manifest.json`` (immutable ``ASC842-*`` IDs only)

Validated against ``schemas/tree_manifest.schema.json``.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.knowledge.loader import KnowledgeBaseLoader
from open_gaap_rules.paths import get_engine_paths, get_engine_version
from open_gaap_rules.topics import active_topic_ids, get_topic
from open_gaap_rules.topology import (
    ASC718_GATE_ALLOWED_VERDICTS,
    ASC718_GATE_SPECS,
    ASC805_GATE_ALLOWED_VERDICTS,
    ASC805_GATE_SPECS,
    ASC810_GATE_ALLOWED_VERDICTS,
    ASC810_GATE_SPECS,
    ASC842_GATE_ALLOWED_VERDICTS,
    ASC842_REGO_MODULE_TO_GATE,
    REGO_MODULE_TO_GATE,
    human_label,
    sanitize_segment,
    scan_rego_metadata,
)
from open_gaap_rules.verifiers.evidence_checklist import (
    LEAF_REF_DEFS,
    extract_schema_leaf_annotations,
)
from open_gaap_rules.verifiers.irac_verifier import GATE_ALLOWED_VERDICTS

MANIFEST_SCHEMA_VERSION = "2.2.0"
SUPPORTED_TOPICS: tuple[str, ...] = active_topic_ids()

_TOPIC_TOPOLOGY_HOOKS: dict[str, tuple[Mapping[str, Any] | tuple[tuple[str, str, str, str], ...], Mapping[str, Any]]] = {
    "asc606": (REGO_MODULE_TO_GATE, GATE_ALLOWED_VERDICTS),
    "asc842": (ASC842_REGO_MODULE_TO_GATE, ASC842_GATE_ALLOWED_VERDICTS),
    "asc718": (ASC718_GATE_SPECS, ASC718_GATE_ALLOWED_VERDICTS),
    "asc805": (ASC805_GATE_SPECS, ASC805_GATE_ALLOWED_VERDICTS),
    "asc810": (ASC810_GATE_SPECS, ASC810_GATE_ALLOWED_VERDICTS),
}

# Canonical calculator metadata mapping: computed field name -> (source_calculator, input_leaf_ids)
ASC606_COMPUTED_META: dict[str, tuple[str, tuple[str, ...]]] = {
    "alternative_use_rework_ratios": ("asc606_math.compute_rework_cost_ratio", ("ASC606-L0132", "ASC606-L0129")),
    "commission_rate_spread_pct": ("asc606_math.compute_commission_rate_spread", ("ASC606-L0044", "ASC606-L0047")),
    "computed_bundle_discount_usd": ("asc606_math.compute_discount_subset_allocation", ("ASC606-L0089", "ASC606-L0029")),
    "computed_constrained_vc_usd": ("asc606_math.compute_variable_consideration", ("ASC606-L0104", "ASC606-L0100")),
    "computed_ssp_allocations": ("asc606_math.compute_relative_ssp_allocation", ("ASC606-L0089", "ASC606-L0029")),
    "computed_total_ssp_usd": ("asc606_math.compute_relative_ssp_allocation", ("ASC606-L0029",)),
    "computed_transaction_price_usd": ("asc606_math.compute_variable_consideration", ("ASC606-L0089", "ASC606-L0091")),
    "computed_variable_consideration_usd": ("asc606_math.compute_variable_consideration", ("ASC606-L0104",)),
    "concession_frequency_pct": ("asc606_math.compute_concession_frequency_pct", ("ASC606-L0080", "ASC606-L0081")),
    "incremental_option_discount_pct": ("asc606_math.compute_incremental_option_discount", ("ASC606-L0193", "ASC606-L0194")),
    "incremental_option_discount_pct_by_item": ("asc606_math.compute_incremental_option_discount", ("ASC606-L0193", "ASC606-L0194")),
    "ssp_corridor_coverage_pct": ("asc606_math.compute_ssp_corridor_coverage", ("ASC606-L0034", "ASC606-L0033")),
    "ssp_min_max_ratio": ("asc606_math.compute_ssp_min_max_ratio", ("ASC606-L0031", "ASC606-L0032")),
    "subset_discount_variance_pct": ("asc606_math.compute_discount_variance_pct", ("ASC606-L0020", "ASC606-L0021")),
    "estimated_catchup_impact_usd": ("asc606_math.compute_modification_catch_up", ("ASC606-L0210", "ASC606-L0212")),
}

ASC842_COMPUTED_META: dict[str, tuple[str, tuple[str, ...]]] = {
    "allocated_lease_consideration_usd": ("asc842_math.compute_relative_standalone_allocation", ("ASC842-L0026", "ASC842-L0023", "ASC842-L0025")),
    "allocated_nonlease_consideration_usd": ("asc842_math.compute_relative_standalone_allocation", ("ASC842-L0026", "ASC842-L0023", "ASC842-L0025")),
    "bts_land_lease_to_improvements_life_ratio": ("asc842_math.compute_land_lease_to_improvements_life_ratio", ("ASC842-L0103", "ASC842-L0104", "ASC842-L0090")),
    "bts_reconfiguration_ratio": ("asc842_math.compute_bts_reconfiguration_ratio", ("ASC842-L0014", "ASC842-L0086")),
    "effective_lease_term_months": ("asc842_math.populate_asc842_computed_fields", ("ASC842-L0058", "ASC842-L0068", "ASC842-L0069", "ASC842-L0070", "ASC842-L0071")),
    "initial_lease_liability_usd": ("asc842_math.compute_initial_rou_and_liability", ("ASC842-L0007",)),
    "initial_rou_asset_usd": ("asc842_math.compute_initial_rou_and_liability", ("ASC842-L0007", "ASC842-L0038", "ASC842-L0035", "ASC842-L0036")),
    "lessor_day1_selling_profit_loss_usd": ("asc842_math.compute_lessor_net_investment_and_day1_pnl", ("ASC842-L0007", "ASC842-L0121", "ASC842-L0120")),
    "lessor_net_investment_in_lease_usd": ("asc842_math.compute_lessor_net_investment_and_day1_pnl", ("ASC842-L0007", "ASC842-L0121", "ASC842-L0011")),
    "lessor_pv_with_third_party_rvg_to_fv_ratio": ("asc842_math.compute_pv_to_fair_value_ratio", ("ASC842-L0007", "ASC842-L0117", "ASC842-L0018")),
    "option_compulsion_cost_ratio": ("asc842_math.populate_asc842_computed_fields", ("ASC842-L0053", "ASC842-L0072", "ASC842-L0074")),
    "partial_termination_gain_loss_usd": ("asc842_math.compute_partial_termination_gain_loss", ("ASC842-L0131", "ASC842-L0128", "ASC842-L0135")),
    "partial_termination_rou_reduction_usd": ("asc842_math.compute_partial_termination_gain_loss", ("ASC842-L0131", "ASC842-L0135")),
    "pv_lease_payments_usd": ("asc842_math.compute_pv_lease_payments", ("ASC842-L0061", "ASC842-L0059", "ASC842-L0060", "ASC842-L0003", "ASC842-L0011")),
    "pv_to_fair_value_ratio": ("asc842_math.compute_pv_to_fair_value_ratio", ("ASC842-L0007", "ASC842-L0018")),
    "reconfiguration_to_end_fv_ratio": ("asc842_math.populate_asc842_computed_fields", ("ASC842-L0014", "ASC842-L0013")),
    "remaining_life_at_commencement_ratio": ("asc842_math.compute_remaining_life_at_commencement_ratio", ("ASC842-L0015", "ASC842-L0016")),
    "selected_discount_rate_pct": ("asc842_math.populate_asc842_computed_fields", ("ASC842-L0066", "ASC842-L0055", "ASC842-L0051", "ASC842-L0073", "ASC842-L0050")),
    "slb_additional_financing_adjustment_usd": ("asc842_math.compute_slb_off_market_adjustment", ("ASC842-L0148", "ASC842-L0144")),
    "slb_prepaid_rent_adjustment_usd": ("asc842_math.compute_slb_off_market_adjustment", ("ASC842-L0148", "ASC842-L0144")),
    "term_to_economic_life_ratio": ("asc842_math.compute_term_to_economic_life_ratio", ("ASC842-L0003", "ASC842-L0015")),
    "would_recognize_day1_selling_loss": ("asc842_math.compute_lessor_net_investment_and_day1_pnl", ("ASC842-L0007", "ASC842-L0121", "ASC842-L0120")),
}

# Declared cross-topic ports aligned with rego/usgaap/meta/precedence.rego
TOPIC_HANDOFF_PORTS: dict[str, tuple[dict[str, str], ...]] = {
    "asc606": (
        {
            "port_id": "lease_scope.decision",
            "target_topic": "ASC_842",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 606-10-15-2(a)",
            "label": "Carve Out Embedded Lease Component to Lease Engine",
        },
        {
            "port_id": "insurance_scope.decision",
            "target_topic": "ASC_944",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 606-10-15-2(b)",
            "label": "Carve Out Insurance Contract Component",
        },
        {
            "port_id": "guarantee_scope.decision",
            "target_topic": "ASC_460",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 606-10-15-2(d)",
            "label": "Carve Out Financial Guarantee Component",
        },
        {
            "port_id": "cecl_impairment.decision",
            "target_topic": "ASC_326",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 606-10-45-4",
            "label": "Hand Off Unconditional Receivable to Credit Loss Engine",
        },
        {
            "port_id": "subsequent_measurement.decision",
            "target_topic": "ASC_815",
            "direction": "OUTBOUND",
            "authority_pointer": "ASU 2025-07",
            "label": "Hand Off Post-Vesting Noncash Equity Consideration",
        },
        {
            "port_id": "step4_allocation.decision",
            "target_topic": "ASC_842",
            "direction": "INBOUND",
            "authority_pointer": "ASC 842-10-15-38",
            "label": "Receive Lessor Bundled SSP Allocation Delegation",
        },
        {
            "port_id": "route_combined_operating_predominance",
            "target_topic": "ASC_842",
            "direction": "INBOUND",
            "authority_pointer": "ASC 842-10-15-42B",
            "label": "Receive Predominant Nonlease Combined Unit",
        },
        {
            "port_id": "evaluate_sale_leaseback_control",
            "target_topic": "ASC_842",
            "direction": "INBOUND",
            "authority_pointer": "ASC 842-40-25-1",
            "label": "Evaluate Sale-Leaseback Control Transfer",
        },
    ),
    "asc842": (
        {
            "port_id": "allocate_lessor_components_ssp",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 842-10-15-38",
            "label": "Delegate Lessor Component SSP Allocation to Revenue Engine",
        },
        {
            "port_id": "route_combined_operating_predominance",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 842-10-15-42A",
            "label": "Route Combined Operating Unit by Predominance",
        },
        {
            "port_id": "evaluate_sale_leaseback_control",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 842-40-25-1",
            "label": "Delegate Sale-Leaseback Transfer-of-Control Test",
        },
        {
            "port_id": "lease_scope.decision",
            "target_topic": "ASC_606",
            "direction": "INBOUND",
            "authority_pointer": "ASC 842-10-15-3",
            "label": "Receive Carved-Out Embedded Lease from Revenue Engine",
        },
    ),
    "asc718": (
        {
            "port_id": "customer_consideration_reduction.decision",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 606-10-32-25",
            "label": "Route Non-Distinct Customer Award to Revenue Reduction (ASU 2025-04)",
        },
        {
            "port_id": "measure_customer_share_based_award",
            "target_topic": "ASC_606",
            "direction": "INBOUND",
            "authority_pointer": "ASC 718-10-15-3",
            "label": "Receive Customer Share-Based Consideration Measurement Delegation",
        },
        {
            "port_id": "replacement_award.decision",
            "target_topic": "ASC_805",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 805-30-30-9",
            "label": "Reserved Business Combination Replacement Award Hook",
        },
    ),
    "asc805": (
        {
            "port_id": "main.decision",
            "target_topic": "ASC_718",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 805-30-30-9",
            "label": "Delegate Replacement Share-Based Awards and Continuing-Employment Earnouts",
        },
        {
            "port_id": "pipeline.decision",
            "target_topic": "ASC_842",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 805-20-25-28A",
            "label": "Delegate Acquired Lease Recognition and Remeasurement Exception",
        },
        {
            "port_id": "pipeline.decision",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASU 2021-08",
            "label": "Delegate Acquired Customer Revenue Contract Measurement Exception",
        },
        {
            "port_id": "asset_acquisition.decision",
            "target_topic": "ASC_805_50",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 805-50-30-1",
            "label": "Carve Out Asset Acquisitions and Common-Control Carryover Transfers",
        },
    ),
    "asc810": (
        {
            "port_id": "initial_vie_business_consolidation.decision",
            "target_topic": "ASC_805",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 810-10-30-1",
            "label": "Delegate Initial VIE Business Consolidation and Equity-Exchange Acquirer Rules",
        },
        {
            "port_id": "consolidation_control.decision",
            "target_topic": "ASC_805",
            "direction": "INBOUND",
            "authority_pointer": "ASC 810-10-15-8",
            "label": "Receive Control Prerequisite Determination from Business Combinations Engine",
        },
        {
            "port_id": "common_control_carryover.decision",
            "target_topic": "ASC_805_50",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 805-50-30-5",
            "label": "Carve Out Common-Control Initial VIE Consolidation to Carryover Basis",
        },
        {
            "port_id": "deconsolidation_customer_contract.decision",
            "target_topic": "ASC_606",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 810-10-40-4",
            "label": "Route Deconsolidation Within Customer Contract Scope to Revenue Engine",
        },
        {
            "port_id": "nonfinancial_transfer.decision",
            "target_topic": "ASC_610_20",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 610-20-15-2",
            "label": "Route Nonfinancial Asset Deconsolidation Transfer to Noncustomer Guidance",
        },
        {
            "port_id": "equity_method.decision",
            "target_topic": "ASC_323",
            "direction": "OUTBOUND",
            "authority_pointer": "ASC 323-10-15-6",
            "label": "Route Unconsolidated Significant-Influence Investment to Equity Method Stub",
        },
    ),
}


def _extract_schema_type_and_enum(
    schema_doc: Mapping[str, Any],
    json_path: str,
) -> tuple[str | None, list[Any] | None]:
    """Resolve JSON Schema type and enum values for a leaf JSON path."""
    defs = schema_doc.get("$defs", {})
    segments = [seg for seg in json_path.strip("/").split("/") if seg]
    node: Mapping[str, Any] = schema_doc

    for seg in segments:
        is_array = seg.endswith("[]")
        key = seg[:-2] if is_array else seg
        if "$ref" in node:
            ref_name = str(node["$ref"]).split("/")[-1]
            node = defs.get(ref_name, {})
        props = node.get("properties", {})
        if key not in props:
            return None, None
        node = props[key]
        if is_array:
            node = node.get("items", {})
        if "$ref" in node:
            ref_name = str(node["$ref"]).split("/")[-1]
            if ref_name in LEAF_REF_DEFS:
                if ref_name == "triStateOrLegacyBool":
                    return "tri_state", ["YES", "NO", "UNCLEAR"]
                return "tri_state|null", ["YES", "NO", "UNCLEAR", None]
            node = defs.get(ref_name, {})

    raw_type = node.get("type")
    if isinstance(raw_type, list):
        vtype = "|".join(str(t) for t in raw_type)
    elif raw_type is not None:
        vtype = str(raw_type)
    else:
        vtype = None

    enum_vals = node.get("enum")
    return vtype, (list(enum_vals) if isinstance(enum_vals, list) else None)


def _is_leaf_globally_required(
    schema_doc: Mapping[str, Any],
    json_path: str,
) -> bool:
    """Return True iff every ancestor object along ``json_path`` AND the leaf itself are required."""
    defs = schema_doc.get("$defs", {})
    segments = [seg for seg in json_path.strip("/").split("/") if seg]
    if not segments:
        return False
    node: Mapping[str, Any] = schema_doc
    for seg in segments[:-1]:
        is_array = seg.endswith("[]")
        key = seg[:-2] if is_array else seg
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
        if key not in node.get("required", []):
            return False
        node = node.get("properties", {}).get(key, {})
        if is_array:
            node = node.get("items", {})
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
    leaf_key = segments[-1].replace("[]", "")
    return leaf_key in node.get("required", [])


def _derive_value_schema(
    prop_name: str,
    vtype: str | None,
    enum_vals: list[Any] | None,
    *,
    required: bool = False,
) -> dict[str, Any]:
    """Derive canonical ``value_schema`` metadata from JSON Schema type/enum and naming."""
    raw = (vtype or "string").lower()
    nullable = "null" in raw.split("|")
    base = next((part for part in raw.split("|") if part != "null"), "string")
    clean_enums = [e for e in (enum_vals or []) if e is not None]

    if base == "tri_state":
        return {
            "kind": "TRI_STATE",
            "nullable": nullable,
            "required": required,
            "enum_values": ["YES", "NO", "UNCLEAR"],
        }
    if clean_enums:
        if set(clean_enums) == {"YES", "NO", "UNCLEAR"}:
            return {
                "kind": "TRI_STATE",
                "nullable": nullable,
                "required": required,
                "enum_values": ["YES", "NO", "UNCLEAR"],
            }
        return {
            "kind": "ENUM",
            "nullable": nullable,
            "required": required,
            "enum_values": clean_enums,
        }
    if base == "boolean":
        return {"kind": "BOOLEAN", "nullable": nullable, "required": required}
    if base == "integer":
        return {"kind": "INTEGER", "nullable": nullable, "required": required}
    if base == "number":
        lname = prop_name.lower()
        if any(k in lname for k in ("_pct", "_ratio", "_rate", "_multiplier")):
            return {"kind": "DECIMAL_PCT", "nullable": nullable, "required": required}
        return {"kind": "DECIMAL_USD", "nullable": nullable, "required": required}
    if base == "object":
        lname = prop_name.lower()
        if any(k in lname for k in ("_pct", "_ratio", "_rate")):
            return {"kind": "DECIMAL_PCT", "nullable": nullable, "required": required}
        if any(k in lname for k in ("_usd", "allocations")):
            return {"kind": "DECIMAL_USD", "nullable": nullable, "required": required}
        return {"kind": "STRING", "nullable": nullable, "required": required}
    if base == "string" and (prop_name.lower().endswith("_date") or prop_name.lower() == "as_of_date"):
        return {"kind": "DATE", "nullable": nullable, "required": required}
    return {"kind": "STRING", "nullable": nullable, "required": required}


def _format_policy_display_value(key: str, val: Any) -> tuple[str, str]:
    if isinstance(val, bool):
        return "BOOLEAN", ("Enabled" if val else "Disabled")
    if val is None:
        return "NULLABLE_STRING", "None"
    if isinstance(val, str):
        # Exact Decimal strings in asc842 policy (e.g., "0.75")
        try:
            fval = float(val)
            if "pct" in key or "ratio" in key:
                pct = fval * 100.0 if fval <= 1.0 else fval
                disp = f"{pct:g}%"
                return "DECIMAL_PCT", disp
            return "DECIMAL_USD", f"{fval:g}"
        except ValueError:
            return "STRING", val
    if isinstance(val, int):
        if "months" in key:
            return "INTEGER", f"{val} months"
        if "usd" in key:
            return "DECIMAL_USD", f"${val:,}"
        return "INTEGER", str(val)
    if isinstance(val, float):
        if "pct" in key or "ratio" in key:
            # Disambiguate 0..1 decimals (0.05 -> 5%) vs percentage points (15.0 -> 15%)
            if val <= 1.0 and not key.endswith(("ssp_corridor_pct", "ssp_tolerance_band_pct", "selling_cost_adjustment_max_pct", "substantive_termination_penalty_min_pct")):
                pct = val * 100.0
            else:
                pct = val
            return "DECIMAL_PCT", f"{pct:g}%"
        if "usd" in key:
            return "DECIMAL_USD", f"${val:,.2f}"
        if "multiplier" in key:
            return "DECIMAL_PCT", f"{val:g}x"
        return "DECIMAL_PCT", f"{val:g}"
    return "STRING", str(val)


def _build_palette_catalog(
    *,
    topic: str,
    paths: Any,
    active_leaves: list[dict[str, Any]],
) -> dict[str, Any]:
    # 1. Topic-scoped policy_keys from data/company_policy.json
    policy_doc = json.loads(paths.company_policy.read_text(encoding="utf-8"))["company_policy"]
    allowed_roots = get_topic(topic).policy_roots
    policy_keys: list[dict[str, Any]] = []

    def _walk_policy(node: Any, prefix: str) -> None:
        if isinstance(node, dict):
            for k in sorted(node.keys()):
                _walk_policy(node[k], f"{prefix}.{k}" if prefix else k)
        else:
            vtype, display = _format_policy_display_value(prefix, node)
            policy_keys.append(
                {
                    "key": prefix,
                    "label": human_label(prefix.split(".")[-1]),
                    "value_type": vtype,
                    "default_value": node,
                    "display_value": display,
                }
            )

    for root_key in allowed_roots:
        if root_key in policy_doc:
            _walk_policy(policy_doc[root_key], root_key)

    # 2. Active shared_context_paths from schemas/shared_context.schema.json
    sc_schema = json.loads(paths.shared_context_schema.read_text(encoding="utf-8"))
    shared_context_paths: list[dict[str, Any]] = []
    for section in ("entity", "transaction", "cohorts"):
        sec_props = sc_schema.get("properties", {}).get(section, {}).get("properties", {})
        for field_name in sorted(sec_props.keys()):
            fdef = sec_props[field_name]
            raw_t = fdef.get("type")
            vtype_str = "|".join(raw_t) if isinstance(raw_t, list) else (str(raw_t) if raw_t else "string")
            shared_context_paths.append(
                {
                    "path": f"shared_context.{section}.{field_name}",
                    "label": human_label(field_name),
                    "value_schema": _derive_value_schema(field_name, vtype_str, fdef.get("enum")),
                }
            )

    # 3. Topic-scoped computed_metrics
    comp_meta = (
        ASC606_COMPUTED_META
        if topic == "asc606"
        else (ASC842_COMPUTED_META if topic == "asc842" else {})
    )
    active_leaf_ids = {str(l["node_id"]) for l in active_leaves}
    seen_calcs: set[str] = set()
    computed_metrics: list[dict[str, Any]] = []
    for leaf in active_leaves:
        jp = str(leaf["json_path"])
        if not jp.startswith("/computed/"):
            continue
        calc_name = jp.split("/")[-1]
        if calc_name in seen_calcs:
            continue
        seen_calcs.add(calc_name)
        src_calc, raw_inputs = comp_meta.get(
            calc_name,
            (f"{topic}_math.computed_metric", ()),
        )
        valid_inputs = [lid for lid in raw_inputs if lid in active_leaf_ids]
        vtype_kind = "BOOLEAN" if calc_name.startswith("would_") else (
            "DECIMAL_PCT"
            if any(k in calc_name for k in ("_pct", "_ratio", "_rate"))
            else ("INTEGER" if calc_name.endswith("_months") else "DECIMAL_USD")
        )
        computed_metrics.append(
            {
                "calc": calc_name,
                "label": human_label(calc_name),
                "value_type": vtype_kind,
                "source_calculator": src_calc,
                "input_leaf_ids": valid_inputs,
            }
        )
    computed_metrics.sort(key=lambda item: item["calc"])

    # 4. Topic-scoped handoff_ports declared in rego/usgaap/meta/precedence.rego
    handoff_ports = [dict(p) for p in TOPIC_HANDOFF_PORTS.get(topic, ())]

    return {
        "policy_keys": policy_keys,
        "shared_context_paths": shared_context_paths,
        "computed_metrics": computed_metrics,
        "handoff_ports": handoff_ports,
    }


def _load_conformance_examples(examples_dir: Path) -> list[dict[str, Any]]:
    examples: list[dict[str, Any]] = []
    if not examples_dir.is_dir():
        return examples
    for ex_file in sorted(examples_dir.glob("*.json")):
        examples.append(json.loads(ex_file.read_text(encoding="utf-8")))
    return examples


def _resolve_topic_config(topic: str) -> dict[str, Any]:
    tcfg = get_topic(topic)
    if tcfg.status != "active":
        raise ValueError(
            f"Topic '{tcfg.id}' has status '{tcfg.status}' (expected 'active')."
        )
    module_to_gate, handoff_verdicts = _TOPIC_TOPOLOGY_HOOKS.get(tcfg.id, ({}, {}))
    return {
        "topic": tcfg.id,
        "namespace": tcfg.namespace,
        "node_index_path": tcfg.node_index_file,
        "gate_logic_path": tcfg.gate_logic_file,
        "descriptions_path": tcfg.descriptions_file,
        "rego_scan_dir": tcfg.policy_dir_path,
        "module_to_gate": module_to_gate,
        "examples_dir": tcfg.conformance_dir_path,
        "schema_paths": tcfg.schema_files,
        "handoff_verdicts": handoff_verdicts,
        "handoff_schema_file": tcfg.core_schema_file.name,
        "bundle_dir_name": tcfg.bundle_dir_name,
    }


def build_tree_manifest(*, topic: str = "asc606") -> dict[str, Any]:
    """Build and schema-validate an isolated immutable-ID decision tree manifest."""
    paths = get_engine_paths()
    cfg = _resolve_topic_config(topic)
    namespace: str = cfg["namespace"]
    ns_prefix = f"{namespace}-"
    node_index_path: Path = cfg["node_index_path"]

    if not node_index_path.exists():
        raise FileNotFoundError(
            f"Missing authoritative node index at {node_index_path}. "
            f"Run scripts/mint_node_ids.py --topic {cfg['topic']} first."
        )

    node_index = json.loads(node_index_path.read_text(encoding="utf-8"))
    index_schema = json.loads(paths.node_index_schema.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(node_index)

    gate_logic_path: Path = cfg["gate_logic_path"]
    if not gate_logic_path.exists():
        raise FileNotFoundError(f"Missing gate_logic registry at {gate_logic_path}.")
    gate_logic_doc = json.loads(gate_logic_path.read_text(encoding="utf-8"))
    gate_logic_schema = json.loads(paths.gate_logic_schema.read_text(encoding="utf-8"))
    Draft202012Validator(gate_logic_schema).validate(gate_logic_doc)
    gate_logic_by_id: dict[str, dict[str, Any]] = dict(gate_logic_doc["gates"])

    descriptions_path: Path = cfg["descriptions_path"]
    if not descriptions_path.exists():
        raise FileNotFoundError(f"Missing node descriptions registry at {descriptions_path}.")
    descriptions_doc = json.loads(descriptions_path.read_text(encoding="utf-8"))
    descriptions_schema = json.loads(paths.node_descriptions_schema.read_text(encoding="utf-8"))
    Draft202012Validator(descriptions_schema).validate(descriptions_doc)
    descriptions_by_id: dict[str, dict[str, Any]] = dict(descriptions_doc["nodes"])

    def _desc_fields(nid: str) -> tuple[str, str | None, dict[str, Any]]:
        if nid not in descriptions_by_id:
            raise ValueError(
                f"Missing description entry for active node '{nid}' in {descriptions_path}."
            )
        entry = descriptions_by_id[nid]
        desc_obj: dict[str, Any] = {
            "what_it_is": str(entry["what_it_is"]),
            "why_it_matters": str(entry["why_it_matters"]),
            "goal": str(entry["goal"]),
            "provenance": str(entry["provenance"]),
        }
        if "source_rego_sha256" in entry:
            desc_obj["source_rego_sha256"] = entry["source_rego_sha256"]
        return str(entry["display_label"]), entry["predicate_label"], desc_obj

    rego_meta = scan_rego_metadata(cfg["rego_scan_dir"])
    m2g = cfg["module_to_gate"]
    if isinstance(m2g, Mapping):
        stem_by_gate_path = {
            gate_path: stem for stem, (_, gate_path, _) in m2g.items()
        }
    else:
        stem_by_gate_path = {
            gate_path: stem for stem, _, gate_path, _ in m2g
        }
    examples = _load_conformance_examples(cfg["examples_dir"])
    all_example_ids = sorted(ex["example_id"] for ex in examples)

    # Build deprecated_redirects lookup map for web clients
    deprecated_redirects: dict[str, list[str]] = {}
    for collection in (node_index.get("nodes", []), node_index.get("leaves", [])):
        for rec in collection:
            if rec.get("status") == "DEPRECATED":
                targets = [str(t) for t in rec.get("superseded_by", []) if t]
                if targets:
                    deprecated_redirects[str(rec["node_id"])] = targets

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    node_by_id: dict[str, dict[str, Any]] = {}

    def _add_node(node: dict[str, Any]) -> None:
        nid = str(node["id"])
        if not nid.startswith(ns_prefix):
            raise ValueError(
                f"Cross-topic node id '{nid}' does not match expected namespace '{namespace}'."
            )
        if nid in used_ids:
            raise ValueError(f"Duplicate manifest node id: {nid}")
        used_ids.add(nid)
        nodes.append(node)
        node_by_id[nid] = node

    # Map handoff canonical slug -> handoff_gate key for verdict enum lookup
    handoff_verdicts_by_slug = {
        sanitize_segment(gate_key): (gate_key, list(verdicts))
        for gate_key, verdicts in cfg["handoff_verdicts"].items()
    }

    # 1. Emit all ACTIVE non-leaf nodes (ROOT, BRANCH, GATE, HANDOFF)
    active_non_leaf = [
        rec for rec in node_index.get("nodes", []) if rec.get("status") == "ACTIVE"
    ]
    for rec in active_non_leaf:
        nid = str(rec["node_id"])
        ntype = str(rec["node_type"])
        cpath = str(rec["canonical_path"])
        parent_id = rec.get("parent_id")

        policy_keys: list[str] = []
        linked_ex: list[str] = []
        json_schema_path: str | None = None
        value_type: str | None = None
        enum_values: list[Any] | None = None

        if ntype == "ROOT":
            linked_ex = all_example_ids
        elif ntype == "GATE":
            stem = stem_by_gate_path.get(cpath)
            rm = rego_meta.get(stem, {}) if stem else {}
            policy_keys = list(rm.get("policy_threshold_keys", []))
            pointer_set = set(rec.get("bare_asc_pointers", []))
            linked_ex = sorted(
                ex["example_id"]
                for ex in examples
                if pointer_set.intersection(ex.get("linked_asc_pointers", []))
                or (
                    stem in {"contract_modifications", "modifications"}
                    and ex.get("target_entrypoint")
                    in {"contract_modifications", "modifications"}
                )
            )
        elif ntype == "HANDOFF":
            parent_node = node_by_id.get(str(parent_id), {})
            policy_keys = list(parent_node.get("policy_threshold_keys", []))
            linked_ex = list(parent_node.get("linked_example_ids", []))
            slug = cpath.split(".handoff.")[-1]
            gate_key, verdicts = handoff_verdicts_by_slug.get(slug, (slug, []))
            json_schema_path = f"{cfg['handoff_schema_file']}#/resolved_judgments/{gate_key}"
            value_type = "verdict_enum"
            enum_values = verdicts

        display_label, predicate_label, desc_obj = _desc_fields(nid)
        node_payload: dict[str, Any] = {
            "id": nid,
            "canonical_path": cpath,
            "node_type": ntype,
            "label": str(rec["label"]),
            "display_label": display_label,
            "predicate_label": predicate_label,
            "description": desc_obj,
            "display_order": int(rec["display_order"]),
            "status": str(rec["status"]),
            "superseded_by": list(rec.get("superseded_by", [])),
            "rego_package": rec.get("rego_package"),
            "bare_asc_pointers": list(rec.get("bare_asc_pointers", [])),
            "x_epistemic_tier": None,
            "x_discovery_source": None,
            "json_schema_path": json_schema_path,
            "value_type": value_type,
            "enum_values": enum_values,
            "policy_threshold_keys": policy_keys,
            "linked_example_ids": linked_ex,
        }
        if "contagion_specs" in rec:
            node_payload["contagion_specs"] = rec["contagion_specs"]
        if ntype == "GATE":
            if nid not in gate_logic_by_id:
                raise ValueError(
                    f"Missing gate_logic entry for active GATE '{nid}' in {gate_logic_path}."
                )
            rego_pkg = rec.get("rego_package")
            if not isinstance(rego_pkg, str) or not rego_pkg.strip():
                raise ValueError(f"Active GATE '{nid}' is missing rego_package.")
            rego_rel = (Path("rego") / Path(*rego_pkg.split("."))).with_suffix(".rego")
            node_payload["rego_module"] = rego_rel.as_posix()
            node_payload["decision_logic"] = gate_logic_by_id[nid]
        _add_node(node_payload)

        if parent_id is not None:
            relation = {
                "BRANCH": "CONTAINS_BRANCH",
                "GATE": "EVALUATES_GATE",
                "HANDOFF": "EMITS_HANDOFF",
            }[ntype]
            edges.append({"source": str(parent_id), "target": nid, "relation": relation})

    # 2. Emit all ACTIVE leaves keyed by permanent topic-prefixed Lxxxx IDs & cross-check schema x-node-id
    schema_docs: dict[str, dict[str, Any]] = {}
    schema_leaves = []
    for sp in cfg["schema_paths"]:
        schema_docs[sp.name] = json.loads(sp.read_text(encoding="utf-8"))
        schema_leaves.extend(extract_schema_leaf_annotations(sp))

    schema_leaf_by_key = {
        (leaf.schema_name, leaf.json_path): leaf for leaf in schema_leaves
    }

    active_leaves = [
        rec for rec in node_index.get("leaves", []) if rec.get("status") == "ACTIVE"
    ]
    indexed_schema_keys = {
        (str(rec["schema_file"]), str(rec["json_path"])) for rec in active_leaves
    } | {
        (str(alias["schema_file"]), str(alias["json_path"]))
        for rec in active_leaves
        for alias in rec.get("alias_paths", [])
    }
    if indexed_schema_keys != set(schema_leaf_by_key.keys()):
        missing_in_index = sorted(set(schema_leaf_by_key.keys()) - indexed_schema_keys)
        extra_in_index = sorted(indexed_schema_keys - set(schema_leaf_by_key.keys()))
        raise ValueError(
            f"Node index schema-path parity mismatch for topic '{cfg['topic']}': "
            f"missing_in_index={missing_in_index[:5]}, extra_in_index={extra_in_index[:5]}. "
            f"Re-run scripts/mint_node_ids.py --topic {cfg['topic']}."
        )

    by_source: dict[str, int] = {}
    by_tier: dict[str, int] = {}

    for rec in active_leaves:
        nid = str(rec["node_id"])
        parent_gate_id = str(rec["parent_gate_id"])
        schema_file = str(rec["schema_file"])
        json_path = str(rec["json_path"])
        schema_leaf = schema_leaf_by_key.get((schema_file, json_path))
        if schema_leaf is None:
            raise ValueError(
                f"Active registry leaf {nid} ({schema_file}#{json_path}) not found in schema."
            )
        if schema_leaf.node_id != nid:
            raise ValueError(
                f"Mismatched x-node-id on {schema_file}#{json_path}: "
                f"schema has {schema_leaf.node_id!r}, registry has {nid!r}."
            )

        alias_schema_paths: list[str] = []
        for alias in rec.get("alias_paths", []):
            asf = str(alias["schema_file"])
            ajp = str(alias["json_path"])
            alias_leaf = schema_leaf_by_key.get((asf, ajp))
            if alias_leaf is None or alias_leaf.node_id != nid:
                raise ValueError(
                    f"Mismatched alias x-node-id on {asf}#{ajp}: "
                    f"expected {nid!r}, got {getattr(alias_leaf, 'node_id', None)!r}."
                )
            alias_schema_paths.append(f"{asf}#{ajp}")

        gate_node = node_by_id[parent_gate_id]
        vtype, enum_vals = _extract_schema_type_and_enum(
            schema_docs[schema_file], json_path
        )
        is_req = _is_leaf_globally_required(schema_docs[schema_file], json_path)
        value_schema = _derive_value_schema(
            schema_leaf.property_name, vtype, enum_vals, required=is_req
        )
        display_label, predicate_label, desc_obj = _desc_fields(nid)
        leaf_payload: dict[str, Any] = {
            "id": nid,
            "canonical_path": str(rec["canonical_path"]),
            "node_type": "LEAF",
            "label": human_label(schema_leaf.property_name),
            "display_label": display_label,
            "predicate_label": predicate_label,
            "description": desc_obj,
            "display_order": int(rec["display_order"]),
            "status": str(rec["status"]),
            "superseded_by": list(rec.get("superseded_by", [])),
            "rego_package": gate_node["rego_package"],
            "bare_asc_pointers": list(gate_node["bare_asc_pointers"]),
            "x_epistemic_tier": str(rec["x_epistemic_tier"]),
            "x_discovery_source": str(rec["x_discovery_source"]),
            "json_schema_path": f"{schema_file}#{json_path}",
            "value_type": vtype or schema_leaf.value_kind,
            "enum_values": enum_vals,
            "value_schema": value_schema,
            "policy_threshold_keys": list(gate_node["policy_threshold_keys"]),
            "linked_example_ids": list(gate_node["linked_example_ids"]),
        }
        if alias_schema_paths:
            leaf_payload["alias_schema_paths"] = alias_schema_paths
        _add_node(leaf_payload)
        edges.append(
            {
                "source": parent_gate_id,
                "target": nid,
                "relation": "READS_LEAF",
            }
        )
        src = str(rec["x_discovery_source"])
        tier = str(rec["x_epistemic_tier"])
        by_source[src] = by_source.get(src, 0) + 1
        by_tier[tier] = by_tier.get(tier, 0) + 1

    # 3. Verify strict tree invariants: |edges| == |nodes| - 1, 0 orphans
    if len(edges) != len(nodes) - 1:
        raise ValueError(
            f"Tree invariant violation for {namespace}: "
            f"expected {len(nodes) - 1} edges, got {len(edges)}."
        )
    edge_targets = {e["target"] for e in edges}
    for e in edges:
        if e["source"] not in used_ids or e["target"] not in used_ids:
            raise ValueError(f"Orphaned edge in {namespace}: {e}")
    roots = [n["id"] for n in nodes if n["node_type"] == "ROOT"]
    if len(roots) != 1 or len(used_ids - edge_targets - set(roots)) != 0:
        raise ValueError(f"Unreachable or duplicate root nodes detected in {namespace}.")

    # 4. Load and verify topic-scoped active public clean-room knowledge cards
    kb_loader = KnowledgeBaseLoader(node_index_path=node_index_path)
    knowledge_cards = kb_loader.get_all_active_cards(namespace=namespace)
    knowledge_by_node: dict[str, list[str]] = {}
    for card in knowledge_cards:
        target_nid = str(card["node_id"])
        if target_nid not in used_ids:
            raise ValueError(
                f"Knowledge card {card['kb_id']} references unknown/inactive node_id '{target_nid}'."
            )
        knowledge_by_node.setdefault(target_nid, []).append(str(card["kb_id"]))

    by_node_type: dict[str, int] = {}
    for n in nodes:
        nt = str(n["node_type"])
        by_node_type[nt] = by_node_type.get(nt, 0) + 1

    palette_catalog = _build_palette_catalog(
        topic=cfg["topic"],
        paths=paths,
        active_leaves=active_leaves,
    )

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "engine_version": get_engine_version(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "total_leaves": len(active_leaves),
            "total_knowledge_cards": len(knowledge_cards),
            "by_node_type": by_node_type,
            "by_discovery_source": by_source,
            "by_epistemic_tier": by_tier,
        },
        "deprecated_redirects": deprecated_redirects,
        "nodes": nodes,
        "edges": edges,
        "knowledge_cards": knowledge_cards,
        "knowledge_by_node": knowledge_by_node,
        "palette_catalog": palette_catalog,
    }

    schema_path = paths.schemas_dir / "tree_manifest.schema.json"
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema_doc).validate(manifest)
    return manifest


def export_tree_manifest(
    output_path: Path | str | None = None,
    *,
    topic: str = "asc606",
) -> Path:
    """Export and validate ``tree_manifest.json`` into ``dist/<topic>-bundle/``."""
    paths = get_engine_paths()
    cfg = _resolve_topic_config(topic)
    out = (
        Path(output_path)
        if output_path is not None
        else paths.engine_root / "dist" / cfg["bundle_dir_name"] / "tree_manifest.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    manifest = build_tree_manifest(topic=cfg["topic"])
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export immutable-ID decision tree manifests for isolated topic WASM bundles."
    )
    parser.add_argument(
        "--topic",
        choices=SUPPORTED_TOPICS,
        default="asc606",
        help="Topic manifest to export (default: asc606).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Export isolated manifests for all supported topics (asc606 and asc842).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output path (single-topic mode only; defaults to dist/<topic>-bundle/tree_manifest.json).",
    )
    args = parser.parse_args(argv)
    if args.all and args.output is not None:
        parser.error("--output cannot be combined with --all.")

    topics = SUPPORTED_TOPICS if args.all else (args.topic,)
    for topic in topics:
        out = export_tree_manifest(args.output if not args.all else None, topic=topic)
        manifest = json.loads(out.read_text(encoding="utf-8"))
        print(
            f"Exported {topic.upper()} tree manifest to {out} "
            f"({manifest['summary']['total_nodes']} nodes, "
            f"{manifest['summary']['total_edges']} edges, "
            f"{manifest['summary']['total_leaves']} leaves, "
            f"{manifest['summary']['total_knowledge_cards']} knowledge cards)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
