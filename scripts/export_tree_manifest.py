"""Canonical Decision Tree Manifest Exporter for open-gaap-rules.

Introspects ``schemas/*.json``, ``rego/**/*.rego``, ``data/company_policy.json``,
``data/asc_active_registry.json``, and ``examples/conformance/*.json`` to emit
``dist/asc606-bundle/tree_manifest.json`` and validate it against
``schemas/tree_manifest.schema.json``.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths, get_engine_version
from open_gaap_rules.verifiers.evidence_checklist import (
    LEAF_REF_DEFS,
    extract_schema_leaf_annotations,
)
from open_gaap_rules.verifiers.irac_verifier import GATE_ALLOWED_VERDICTS

MANIFEST_SCHEMA_VERSION = "1.0.0"

ASC_POINTER_RE = re.compile(r'"(ASC\s+\d{3}-\d{2}-\d{2}-\d+[A-Za-z0-9()\-]*)"')
POLICY_KEY_RE = re.compile(r"data\.company_policy\.([a-zA-Z0-9_.]+)")
PACKAGE_RE = re.compile(r"^\s*package\s+([a-zA-Z0-9_.]+)", re.MULTILINE)

# Canonical 5-step + Scope + Overlays branch hubs
BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc606.step0", "Step 0: Scope & Bifurcation", "usgaap.asc606.step0_scope"),
    ("asc606.step1", "Step 1: Contract Identification & Collectibility", "usgaap.asc606.step1_contract"),
    ("asc606.step2", "Step 2: Performance Obligations & Distinctness", "usgaap.asc606.step2_obligations"),
    ("asc606.step3", "Step 3: Transaction Price & Variable Consideration", "usgaap.asc606.step3_price"),
    ("asc606.step4", "Step 4: SSP Allocation & Exceptions", "usgaap.asc606.step4_allocation"),
    ("asc606.step5", "Step 5: Transfer of Control & IP Licensing", "usgaap.asc606.step5_recognition"),
    ("asc606.overlays", "Cross-Cutting Overlays & Contract Modifications", "usgaap.asc606.pipeline"),
)

# Map Rego module file stem -> (branch_id, gate_id, label)
REGO_MODULE_TO_GATE: dict[str, tuple[str, str, str]] = {
    "step0_scope": ("asc606.step0", "asc606.step0.scope", "Scope Exclusions & Partial Bifurcation"),
    "step1_contract": ("asc606.step1", "asc606.step1.contract", "Contract Existence, Term & Cash Deferral"),
    "enforceability": ("asc606.step1", "asc606.step1.enforceability", "Enforceability & Approval Predicate"),
    "collectibility_credit": ("asc606.step1", "asc606.step1.collectibility_credit", "Layer 0 Credit & Collectibility Rollup"),
    "step2_obligations": ("asc606.step2", "asc606.step2.obligations", "Performance Obligations Identification"),
    "distinctness": ("asc606.step2", "asc606.step2.distinctness", "Capable of Being Distinct & Context Predicate"),
    "readily_available": ("asc606.step2", "asc606.step2.readily_available", "Layer 0 Readily Available Resources Rollup"),
    "series_criteria": ("asc606.step2", "asc606.step2.series_criteria", "Layer 0 Series Cadence Rollup"),
    "context_distinctness": ("asc606.step2", "asc606.step2.context_distinctness", "Layer 0 Context Integration Rollup"),
    "step3_price": ("asc606.step3", "asc606.step3.price", "Transaction Price, Financing & Payable to Customer"),
    "pricing": ("asc606.step3", "asc606.step3.pricing", "SSP Corridor & Pricing Predicate"),
    "concession_history": ("asc606.step3", "asc606.step3.concession_history", "Layer 0 Implied Concession History Rollup"),
    "step4_allocation": ("asc606.step4", "asc606.step4.allocation", "SSP Allocation & Residual Eligibility"),
    "ssp_variability": ("asc606.step4", "asc606.step4.ssp_variability", "Layer 0 SSP Corridor Dispersion Rollup"),
    "discount_subset": ("asc606.step4", "asc606.step4.discount_subset", "Layer 0 Bundle Discount Subset Rollup"),
    "step5_recognition": ("asc606.step5", "asc606.step5.recognition", "Over-Time, Point-in-Time & Bill-and-Hold"),
    "ip_functionality": ("asc606.step5", "asc606.step5.ip_functionality", "Layer 0 IP Operational Functionality Rollup"),
    "alternative_use": ("asc606.step5", "asc606.step5.alternative_use", "Layer 0 Alternative Use & Rework Rollup"),
    "right_to_payment_margin": ("asc606.step5", "asc606.step5.right_to_payment_margin", "Layer 0 Right-to-Payment Margin Rollup"),
    "over_time_transfer": ("asc606.step5", "asc606.step5.over_time_transfer", "Layer 0 Over-Time 25-27(a)/(b) Rollup"),
    "customer_acceptance": ("asc606.step5", "asc606.step5.customer_acceptance", "Layer 0 Customer Acceptance Rollup"),
    "principal_vs_agent": ("asc606.overlays", "asc606.overlays.principal_vs_agent", "Principal vs. Agent Control Assessment"),
    "pa_inventory_and_pricing": ("asc606.overlays", "asc606.overlays.pa_inventory_and_pricing", "Layer 0 Inventory Risk & Pricing Discretion Rollup"),
    "warranties_and_rights": ("asc606.overlays", "asc606.overlays.warranties_and_rights", "Warranties & Material Rights Overlay"),
    "warranty_nature": ("asc606.overlays", "asc606.overlays.warranty_nature", "Layer 0 Warranty Nature & Duration Rollup"),
    "asc340_40_costs": ("asc606.overlays", "asc606.overlays.asc340_40_costs", "ASC 340-40 Contract Acquisition Costs"),
    "contract_modifications": ("asc606.overlays", "asc606.overlays.contract_modifications", "Contract Modifications Overlay"),
    "existing_formula": ("asc606.overlays", "asc606.overlays.existing_formula", "Existing Contract Formula Predicate"),
    "existing_formula_terms": ("asc606.overlays", "asc606.overlays.existing_formula_terms", "Layer 0 Existing Formula Terms Rollup"),
}

HANDOFF_TO_GATE: dict[str, str] = {
    "step0_scope": "asc606.step0.scope",
    "step1_enforceability": "asc606.step1.enforceability",
    "step1_rights_and_payment": "asc606.step1.contract",
    "step1_commercial_substance": "asc606.step1.contract",
    "step1_collectibility": "asc606.step1.collectibility_credit",
    "step1_termination_penalty": "asc606.step1.contract",
    "step1_contract_combination": "asc606.step1.contract",
    "step2_item_distinctness": "asc606.step2.distinctness",
    "step3_vc_constraint": "asc606.step3.price",
    "step3_concession_history": "asc606.step3.concession_history",
    "step3_financing": "asc606.step3.price",
    "step3_noncash": "asc606.step3.price",
    "step3_payable_to_customer": "asc606.step3.price",
    "step4_ssp_estimation": "asc606.step4.allocation",
    "step4_discount_exception": "asc606.step4.discount_subset",
    "step4_variable_exception": "asc606.step4.allocation",
    "step5_items": "asc606.step5.recognition",
    "principal_agent_items": "asc606.overlays.principal_vs_agent",
    "warranties_and_rights_items": "asc606.overlays.warranties_and_rights",
    "asc340_40_costs": "asc606.overlays.asc340_40_costs",
    "existing_formula": "asc606.overlays.existing_formula",
    "enforceability": "asc606.step1.enforceability",
    "pricing": "asc606.step3.pricing",
    "distinctness": "asc606.step2.distinctness",
}


def _sanitize_segment(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
    return cleaned or "leaf"


def _human_label(name: str) -> str:
    return name.replace("_", " ").strip().title()


def _route_leaf_to_gate(schema_name: str, json_path: str) -> str:
    """Assign each schema leaf deterministically to its primary Rego gate node."""
    p = json_path
    is_mod = "mod_primitives" in schema_name

    if is_mod:
        if "/existing_formula_facts/" in p:
            return "asc606.overlays.existing_formula_terms"
        if "/existing_formula/" in p:
            return "asc606.overlays.existing_formula"
        if "/enforceability/" in p:
            return "asc606.step1.enforceability"
        if "/concession_history_facts/" in p:
            return "asc606.step3.concession_history"
        if "/pricing/" in p:
            return "asc606.step3.pricing"
        if "/readily_available_facts/" in p:
            return "asc606.step2.readily_available"
        if "/context_integration_facts/" in p:
            return "asc606.step2.context_distinctness"
        if "/remaining_obligations[]" in p:
            return "asc606.step2.distinctness"
        return "asc606.overlays.contract_modifications"

    # Contract Core schema routing
    if p.startswith("/facts/scope/"):
        return "asc606.step0.scope"
    if "/collectibility_credit_facts/" in p or "/collectibility/" in p:
        return "asc606.step1.collectibility_credit"
    if "/enforceability/" in p:
        return "asc606.step1.enforceability"
    if p.startswith("/facts/contract_terms/"):
        return "asc606.step1.contract"
    if "/operational_facts/" in p:
        return "asc606.step5.ip_functionality"
    if "/alternative_use_facts/" in p or "alternative_use_rework_ratios" in p:
        return "asc606.step5.alternative_use"
    if "/payment_margin_facts/" in p:
        return "asc606.step5.right_to_payment_margin"
    if "/over_time_ab_facts/" in p:
        return "asc606.step5.over_time_transfer"
    if "/acceptance_facts/" in p:
        return "asc606.step5.customer_acceptance"
    if "/ip_license_terms/" in p or "/over_time_facts/" in p or "/point_in_time_facts/" in p:
        return "asc606.step5.recognition"
    if "/inventory_and_pricing_facts/" in p:
        return "asc606.overlays.pa_inventory_and_pricing"
    if "/principal_agent/" in p:
        return "asc606.overlays.principal_vs_agent"
    if "/warranty_facts/" in p:
        return "asc606.overlays.warranty_nature"
    if "/warranty_and_option_terms/" in p or "incremental_option_discounts" in p:
        return "asc606.overlays.warranties_and_rights"
    if "/readily_available_facts/" in p:
        return "asc606.step2.readily_available"
    if "/series_facts/" in p:
        return "asc606.step2.series_criteria"
    if "/context_integration_facts/" in p:
        return "asc606.step2.context_distinctness"
    if p.startswith("/facts/promised_items[]/"):
        return "asc606.step2.obligations"
    if "/concession_history_facts/" in p or "concession_frequency_pct" in p:
        return "asc606.step3.concession_history"
    if p.startswith("/facts/pricing_terms/"):
        return "asc606.step3.price"
    if "/ssp_variability_facts/" in p or "ssp_corridor_coverage_pct" in p or "ssp_min_max_ratio" in p:
        return "asc606.step4.ssp_variability"
    if "/erp_subset_facts/" in p or "subset_discount_variance_pct" in p:
        return "asc606.step4.discount_subset"
    if p.startswith("/facts/allocation_terms/"):
        return "asc606.step4.allocation"
    if p.startswith("/facts/contract_costs/") or "commission_rate_spread" in p:
        return "asc606.overlays.asc340_40_costs"
    if p.startswith("/computed/"):
        if "termination_penalty" in p or "cash_received" in p:
            return "asc606.step1.contract"
        if "ssp" in p or "discount" in p or "allocated" in p or "residual" in p:
            return "asc606.step4.allocation"
        return "asc606.step3.price"
    return "asc606.overlays.contract_modifications"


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


def _scan_rego_metadata(rego_dir: Path) -> dict[str, dict[str, Any]]:
    meta_by_stem: dict[str, dict[str, Any]] = {}
    for rego_file in sorted(rego_dir.rglob("*.rego")):
        text = rego_file.read_text(encoding="utf-8")
        pkg_match = PACKAGE_RE.search(text)
        pkg = pkg_match.group(1) if pkg_match else None
        pointers = sorted(set(ASC_POINTER_RE.findall(text)))
        policy_keys = sorted(set(POLICY_KEY_RE.findall(text)))
        meta_by_stem[rego_file.stem] = {
            "rego_package": pkg,
            "bare_asc_pointers": pointers,
            "policy_threshold_keys": policy_keys,
        }
    return meta_by_stem


def _load_conformance_examples(examples_dir: Path) -> list[dict[str, Any]]:
    examples: list[dict[str, Any]] = []
    if not examples_dir.is_dir():
        return examples
    for ex_file in sorted(examples_dir.glob("*.json")):
        examples.append(json.loads(ex_file.read_text(encoding="utf-8")))
    return examples


def build_tree_manifest() -> dict[str, Any]:
    """Build and schema-validate the canonical ASC 606 decision tree manifest."""
    paths = get_engine_paths()
    rego_meta = _scan_rego_metadata(paths.rego_dir)
    examples = _load_conformance_examples(paths.engine_root / "examples" / "conformance")

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    used_ids: set[str] = set()

    def _add_node(node: dict[str, Any]) -> None:
        nid = node["id"]
        if nid in used_ids:
            raise ValueError(f"Duplicate manifest node id generated: {nid}")
        used_ids.add(nid)
        nodes.append(node)

    # 1. ROOT node
    all_example_ids = sorted(ex["example_id"] for ex in examples)
    _add_node(
        {
            "id": "asc606",
            "node_type": "ROOT",
            "label": "U.S. GAAP ASC 606 & ASC 340-40 Neuro-Symbolic Engine",
            "rego_package": "usgaap.asc606.pipeline",
            "bare_asc_pointers": ["ASC 606-10-05-4", "ASC 340-40-25-1"],
            "x_epistemic_tier": None,
            "x_discovery_source": None,
            "json_schema_path": None,
            "value_type": None,
            "enum_values": None,
            "policy_threshold_keys": [],
            "linked_example_ids": all_example_ids,
        }
    )

    # 2. BRANCH hubs
    for branch_id, branch_label, branch_pkg in BRANCH_SPECS:
        _add_node(
            {
                "id": branch_id,
                "node_type": "BRANCH",
                "label": branch_label,
                "rego_package": branch_pkg,
                "bare_asc_pointers": [],
                "x_epistemic_tier": None,
                "x_discovery_source": None,
                "json_schema_path": None,
                "value_type": None,
                "enum_values": None,
                "policy_threshold_keys": [],
                "linked_example_ids": [],
            }
        )
        edges.append(
            {
                "source": "asc606",
                "target": branch_id,
                "relation": "CONTAINS_BRANCH",
            }
        )

    # 3. GATE nodes (from Rego v1 modules)
    gate_node_by_id: dict[str, dict[str, Any]] = {}
    for stem, (branch_id, gate_id, label) in REGO_MODULE_TO_GATE.items():
        rm = rego_meta.get(stem, {})
        pointers = rm.get("bare_asc_pointers", [])
        pointer_set = set(pointers)
        linked_ex = sorted(
            ex["example_id"]
            for ex in examples
            if pointer_set.intersection(ex.get("linked_asc_pointers", []))
            or (stem == "contract_modifications" and ex.get("target_entrypoint") == "contract_modifications")
        )
        gate_node = {
            "id": gate_id,
            "node_type": "GATE",
            "label": label,
            "rego_package": rm.get("rego_package"),
            "bare_asc_pointers": pointers,
            "x_epistemic_tier": None,
            "x_discovery_source": None,
            "json_schema_path": None,
            "value_type": None,
            "enum_values": None,
            "policy_threshold_keys": rm.get("policy_threshold_keys", []),
            "linked_example_ids": linked_ex,
        }
        _add_node(gate_node)
        gate_node_by_id[gate_id] = gate_node
        edges.append(
            {
                "source": branch_id,
                "target": gate_id,
                "relation": "EVALUATES_GATE",
            }
        )

    # 4. LEAF nodes (all 256 annotated leaves from both Layer 1 schemas)
    schema_docs = {
        paths.contract_core_schema.name: json.loads(
            paths.contract_core_schema.read_text(encoding="utf-8")
        ),
        paths.mod_primitives_schema.name: json.loads(
            paths.mod_primitives_schema.read_text(encoding="utf-8")
        ),
    }

    all_leaves = [
        *extract_schema_leaf_annotations(paths.contract_core_schema),
        *extract_schema_leaf_annotations(paths.mod_primitives_schema),
    ]
    by_source: dict[str, int] = {}
    by_tier: dict[str, int] = {}

    for leaf in all_leaves:
        gate_id = _route_leaf_to_gate(leaf.schema_name, leaf.json_path)
        gate_node = gate_node_by_id[gate_id]
        prop_seg = _sanitize_segment(leaf.property_name)
        is_mod = "mod_primitives" in leaf.schema_name
        candidate_id = f"{gate_id}.{prop_seg}"
        if candidate_id in used_ids:
            parent_segs = [
                _sanitize_segment(s.rstrip("[]"))
                for s in leaf.json_path.strip("/").split("/")[:-1]
                if s not in ("facts",)
            ]
            prefix = "mod_" if is_mod else ""
            disambig = f"{prefix}{parent_segs[-1]}" if parent_segs else ("mod" if is_mod else "core")
            candidate_id = f"{gate_id}.{disambig}.{prop_seg}"
        if candidate_id in used_ids:
            # Ultimate full-path disambiguator if needed
            full_seg = "_".join(
                _sanitize_segment(s.rstrip("[]"))
                for s in leaf.json_path.strip("/").split("/")
                if s not in ("facts",)
            )
            prefix = "mod_" if is_mod else "core_"
            candidate_id = f"{gate_id}.{prefix}{full_seg}"

        vtype, enum_vals = _extract_schema_type_and_enum(
            schema_docs[leaf.schema_name], leaf.json_path
        )
        schema_pointer = f"{leaf.schema_name}#{leaf.json_path}"

        _add_node(
            {
                "id": candidate_id,
                "node_type": "LEAF",
                "label": _human_label(leaf.property_name),
                "rego_package": gate_node["rego_package"],
                "bare_asc_pointers": list(gate_node["bare_asc_pointers"]),
                "x_epistemic_tier": leaf.epistemic_tier,
                "x_discovery_source": leaf.discovery_source,
                "json_schema_path": schema_pointer,
                "value_type": vtype or leaf.value_kind,
                "enum_values": enum_vals,
                "policy_threshold_keys": list(gate_node["policy_threshold_keys"]),
                "linked_example_ids": list(gate_node["linked_example_ids"]),
            }
        )
        edges.append(
            {
                "source": gate_id,
                "target": candidate_id,
                "relation": "READS_LEAF",
            }
        )
        if leaf.discovery_source:
            by_source[leaf.discovery_source] = by_source.get(leaf.discovery_source, 0) + 1
        if leaf.epistemic_tier:
            by_tier[leaf.epistemic_tier] = by_tier.get(leaf.epistemic_tier, 0) + 1

    # 5. HANDOFF nodes (Pass-2 judgment gates)
    for handoff_gate, verdicts in sorted(GATE_ALLOWED_VERDICTS.items()):
        parent_gate_id = HANDOFF_TO_GATE.get(handoff_gate, "asc606.overlays.contract_modifications")
        parent_node = gate_node_by_id[parent_gate_id]
        handoff_id = f"{parent_gate_id}.handoff.{_sanitize_segment(handoff_gate)}"
        _add_node(
            {
                "id": handoff_id,
                "node_type": "HANDOFF",
                "label": f"Pass-2 Handoff: {_human_label(handoff_gate)}",
                "rego_package": parent_node["rego_package"],
                "bare_asc_pointers": list(parent_node["bare_asc_pointers"]),
                "x_epistemic_tier": None,
                "x_discovery_source": None,
                "json_schema_path": f"asc606_contract_core.schema.json#/resolved_judgments/{handoff_gate}",
                "value_type": "verdict_enum",
                "enum_values": list(verdicts),
                "policy_threshold_keys": list(parent_node["policy_threshold_keys"]),
                "linked_example_ids": list(parent_node["linked_example_ids"]),
            }
        )
        edges.append(
            {
                "source": parent_gate_id,
                "target": handoff_id,
                "relation": "EMITS_HANDOFF",
            }
        )

    by_node_type: dict[str, int] = {}
    for n in nodes:
        nt = n["node_type"]
        by_node_type[nt] = by_node_type.get(nt, 0) + 1

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "engine_version": get_engine_version(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "total_leaves": len(all_leaves),
            "by_node_type": by_node_type,
            "by_discovery_source": by_source,
            "by_epistemic_tier": by_tier,
        },
        "nodes": nodes,
        "edges": edges,
    }

    schema_path = paths.schemas_dir / "tree_manifest.schema.json"
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema_doc).validate(manifest)
    return manifest


def export_tree_manifest(output_path: Path | str | None = None) -> Path:
    """Export and validate ``tree_manifest.json`` into ``dist/asc606-bundle/``."""
    paths = get_engine_paths()
    out = (
        Path(output_path)
        if output_path is not None
        else paths.engine_root / "dist" / "asc606-bundle" / "tree_manifest.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    manifest = build_tree_manifest()
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export canonical ASC 606 decision tree manifest for web/WASM bundles."
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output path (default: dist/asc606-bundle/tree_manifest.json).",
    )
    args = parser.parse_args(argv)
    out = export_tree_manifest(args.output)
    manifest = json.loads(out.read_text(encoding="utf-8"))
    print(
        f"Exported tree manifest to {out} "
        f"({manifest['summary']['total_nodes']} nodes, "
        f"{manifest['summary']['total_edges']} edges, "
        f"{manifest['summary']['total_leaves']} leaves)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
