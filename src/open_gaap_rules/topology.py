"""Canonical ASC 606 decision tree topology and leaf-to-gate routing rules.

Shared single source of truth used by ``scripts/mint_node_ids.py`` and
``scripts/export_tree_manifest.py`` so immutable node IDs, Rego gate mappings,
and derived ``canonical_path`` slugs never drift.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

ASC_POINTER_RE = re.compile(r'"(ASC\s+\d{3}-\d{2}-\d{2}-\d+[A-Za-z0-9()\-]*)"')
POLICY_KEY_RE = re.compile(r"data\.company_policy\.([a-zA-Z0-9_.]+)")
PACKAGE_RE = re.compile(r"^\s*package\s+([a-zA-Z0-9_.]+)", re.MULTILINE)

ROOT_CANONICAL_PATH = "asc606"
ROOT_LABEL = "U.S. GAAP ASC 606 & ASC 340-40 Neuro-Symbolic Engine"
ROOT_PACKAGE = "usgaap.asc606.pipeline"
ROOT_ASC_POINTERS: tuple[str, ...] = ("ASC 606-10-05-4", "ASC 340-40-25-1")

# 7 Decision Branch Hubs preserving the exact 317-node tree:
# (canonical_path, label, rego_package)
BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc606.step0", "Step 0: Scope & Bifurcation", "usgaap.asc606.step0_scope"),
    ("asc606.step1", "Step 1: Contract Identification & Collectibility", "usgaap.asc606.step1_contract"),
    ("asc606.step2", "Step 2: Performance Obligations & Distinctness", "usgaap.asc606.step2_obligations"),
    ("asc606.step3", "Step 3: Transaction Price & Variable Consideration", "usgaap.asc606.step3_price"),
    ("asc606.step4", "Step 4: SSP Allocation & Exceptions", "usgaap.asc606.step4_allocation"),
    ("asc606.step5", "Step 5: Transfer of Control & IP Licensing", "usgaap.asc606.step5_recognition"),
    ("asc606.overlays", "Cross-Cutting Overlays & Contract Modifications", "usgaap.asc606.pipeline"),
)

# 29 Rego Step / Predicate / Overlay Gates:
# stem -> (branch_canonical_path, gate_canonical_path, label)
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

# 24 Pass-2 Handoff gates -> emitting Rego gate canonical path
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


def sanitize_segment(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
    return cleaned or "leaf"


def human_label(name: str) -> str:
    return name.replace("_", " ").strip().title()


def route_leaf_to_gate_path(schema_name: str, json_path: str) -> str:
    """Assign each schema leaf deterministically to its primary Rego gate canonical path."""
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


def scan_rego_metadata(rego_dir: Path) -> dict[str, dict[str, Any]]:
    """Extract package name, bare ASC pointers, and policy keys from each Rego module."""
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


def derive_unique_leaf_canonical_path(
    *,
    gate_path: str,
    schema_name: str,
    json_path: str,
    property_name: str,
    used_paths: set[str],
) -> str:
    """Derive a stable, collision-free human-readable canonical_path slug for a leaf."""
    prop_seg = sanitize_segment(property_name)
    is_mod = "mod_primitives" in schema_name
    candidate = f"{gate_path}.{prop_seg}"
    if candidate not in used_paths:
        return candidate
    parent_segs = [
        sanitize_segment(s.rstrip("[]"))
        for s in json_path.strip("/").split("/")[:-1]
        if s not in ("facts",)
    ]
    prefix = "mod_" if is_mod else ""
    disambig = f"{prefix}{parent_segs[-1]}" if parent_segs else ("mod" if is_mod else "core")
    candidate = f"{gate_path}.{disambig}.{prop_seg}"
    if candidate not in used_paths:
        return candidate
    full_seg = "_".join(
        sanitize_segment(s.rstrip("[]"))
        for s in json_path.strip("/").split("/")
        if s not in ("facts",)
    )
    prefix_full = "mod_" if is_mod else "core_"
    return f"{gate_path}.{prefix_full}{full_seg}"
