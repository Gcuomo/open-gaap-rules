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


# ---------------------------------------------------------------------------
# ASC 842 Lessee Wave 1 Topology (Strictly Isolated From ASC 606)
# ---------------------------------------------------------------------------

ASC842_ROOT_CANONICAL_PATH = "asc842"
ASC842_ROOT_LABEL = "U.S. GAAP ASC 842 Lessee, Lessor & Overlays Engine (Wave 2)"
ASC842_ROOT_PACKAGE = "usgaap.asc842.pipeline"
ASC842_ROOT_ASC_POINTERS: tuple[str, ...] = ("ASC 842-10-15-2", "ASC 842-20-30-1", "ASC 842-30-25-1")

# 7 Decision Branch Hubs (ASC842-B001..B007)
ASC842_BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc842.step0", "Step 0: Scope, Lease Identification & Common Control", "usgaap.asc842.step0_scope_and_id"),
    ("asc842.step1", "Step 1: Lessee & Lessor Component Separation & Allocation", "usgaap.asc842.step1_components"),
    ("asc842.step2", "Step 2: Lease Term, Payments & Discount Rate", "usgaap.asc842.step2_term_and_rate"),
    ("asc842.step3", "Step 3: Lessee & Lessor Lease Classification (incl. ASU 2021-05)", "usgaap.asc842.step3_classification"),
    ("asc842.step4", "Step 4: Initial Measurement, Lessor Net Inv & Common-Control LHI", "usgaap.asc842.step4_measurement"),
    ("asc842.modifications", "Branch B006: Lease Modifications, Partial Terminations & Reassessments", "usgaap.asc842.overlays.modifications"),
    ("asc842.overlays", "Branch B007: Build-to-Suit, Sale-Leaseback & Subleases", "usgaap.asc842.pipeline"),
)

# 9 Active Wave 1 + Wave 2 Rego Gates (ASC842-G001..G009)
ASC842_REGO_MODULE_TO_GATE: dict[str, tuple[str, str, str]] = {
    "step0_scope_and_id": (
        "asc842.step0",
        "asc842.step0.scope_and_id",
        "Scope, Identification, Substitution & ASU 2023-01 Written Terms",
    ),
    "step1_components": (
        "asc842.step1",
        "asc842.step1.components",
        "Component Separation, 15-40A Non-Components, 15-37 & Lessor 15-38/15-42A",
    ),
    "step2_term_and_rate": (
        "asc842.step2",
        "asc842.step2.term_and_rate",
        "Lease Term, Short-Term Expedient & Discount Rate Hierarchy",
    ),
    "step3_classification": (
        "asc842.step3",
        "asc842.step3.classification",
        "Lessee & Lessor Classification (842-10-25-2/3), ASU 2021-05 & 25% Exemption",
    ),
    "step4_measurement": (
        "asc842.step4",
        "asc842.step4.measurement",
        "Initial ROU/Liability, Lessor Net Investment & Common-Control LHI",
    ),
    "modifications": (
        "asc842.modifications",
        "asc842.modifications.modifications",
        "Lessee & Lessor Lease Modifications, Partial Terminations & Reassessments",
    ),
    "build_to_suit": (
        "asc842.overlays",
        "asc842.overlays.build_to_suit",
        "Build-to-Suit Construction Control Overlay (842-40-55-1..55-7)",
    ),
    "sale_leaseback": (
        "asc842.overlays",
        "asc842.overlays.sale_leaseback",
        "Sale-Leaseback Control Transfer & Off-Market Overlay (842-40-25/30)",
    ),
    "subleases": (
        "asc842.overlays",
        "asc842.overlays.subleases",
        "Sublease Underlying-Asset Classification Overlay (842-10-25-1)",
    ),
}

# Ordered Pass-2 Handoffs (Wave 1 H001..H005 + Wave 2 H006, H007 + pinned H023, H024)
ASC842_HANDOFF_ORDER: tuple[str, ...] = (
    "asc842_scope_id",
    "asc842_components",
    "asc842_lease_term",
    "asc842_classification",
    "asc842_wave2_overlay",
    "asc842_modifications",
    "asc842_slb_control",
    "asc842_bts_catchall",
    "asc842_bts_55_4_costs",
)

ASC842_HANDOFF_TO_GATE: dict[str, str] = {
    "asc842_scope_id": "asc842.step0.scope_and_id",
    "asc842_components": "asc842.step1.components",
    "asc842_lease_term": "asc842.step2.term_and_rate",
    "asc842_classification": "asc842.step3.classification",
    "asc842_wave2_overlay": "asc842.step0.scope_and_id",
    "asc842_modifications": "asc842.modifications.modifications",
    "asc842_slb_control": "asc842.overlays.sale_leaseback",
    "asc842_bts_catchall": "asc842.overlays.build_to_suit",
    "asc842_bts_55_4_costs": "asc842.overlays.build_to_suit",
}

ASC842_GATE_ALLOWED_VERDICTS: dict[str, tuple[str, ...]] = {
    "asc842_scope_id": ("CONTAINS_LEASE", "NO_LEASE", "OUT_OF_SCOPE"),
    "asc842_components": ("SEPARATE_AND_ALLOCATE", "COMBINE_LEASE_AND_NONLEASE"),
    "asc842_lease_term": (
        "INCLUDE_RENEWAL_OPTION",
        "EXCLUDE_RENEWAL_OPTION",
        "EXERCISE_TERMINATION_OPTION",
    ),
    "asc842_classification": ("FINANCE_LEASE", "OPERATING_LEASE", "SALES_TYPE_LEASE", "DIRECT_FINANCING_LEASE"),
    "asc842_wave2_overlay": ("WAVE2_DEFERRED_TO_OVERLAY", "PROCEED_STANDARD_LESSEE"),
    "asc842_modifications": (
        "SEPARATE_CONTRACT_842_10_25_8",
        "REMEASURE_MODIFIED_LEASE",
        "PARTIAL_TERMINATION_GAIN_LOSS",
    ),
    "asc842_slb_control": ("QUALIFYING_SALE_LEASEBACK", "FAILED_SALE_FINANCING"),
    "asc842_bts_catchall": (
        "LESSEE_CONTROLS_DURING_CONSTRUCTION",
        "LESSEE_DOES_NOT_CONTROL_DURING_CONSTRUCTION",
    ),
    "asc842_bts_55_4_costs": (
        "ASC360_LEASEHOLD_IMPROVEMENT",
        "ASC842_PREPAID_RENT_OR_INCENTIVE",
    ),
}

ASC842_GATE_TO_HANDOFF_NODE_ID: dict[str, str] = {
    "asc842_scope_id": "ASC842-H001",
    "asc842_components": "ASC842-H002",
    "asc842_lease_term": "ASC842-H003",
    "asc842_classification": "ASC842-H004",
    "asc842_wave2_overlay": "ASC842-H005",
    "asc842_modifications": "ASC842-H006",
    "asc842_slb_control": "ASC842-H007",
    "asc842_bts_catchall": "ASC842-H023",
    "asc842_bts_55_4_costs": "ASC842-H024",
}

ASC842_PINNED_HANDOFF_IDS: dict[str, str] = {
    "asc842_bts_catchall": "ASC842-H023",
    "asc842_bts_55_4_costs": "ASC842-H024",
}


def route_asc842_leaf_to_gate_path(json_path: str, schema_name: str = "") -> str:
    """Assign each ASC 842 schema leaf deterministically to its primary Rego gate path."""
    p = json_path
    if "mod_primitives" in schema_name or p.startswith("/facts/modification/") or "partial_termination_" in p or "post_mod_" in p:
        return "asc842.modifications.modifications"
    if p.startswith("/facts/build_to_suit/") or p.startswith("/computed/bts_"):
        return "asc842.overlays.build_to_suit"
    if p.startswith("/facts/sale_leaseback/") or p.startswith("/computed/slb_"):
        return "asc842.overlays.sale_leaseback"
    if p.startswith("/facts/sublease/"):
        return "asc842.overlays.subleases"
    if p.startswith("/facts/lessor/"):
        if any(
            k in p
            for k in (
                "elects_lessor_combine",
                "fails_15_42a",
                "nonlease_component",
                "timing_and_pattern",
                "lessor_component_ssp_schedule",
                "total_contract_consideration_usd",
            )
        ):
            return "asc842.step1.components"
        return "asc842.step3.classification"
    if p.startswith("/facts/header/") or p.startswith("/facts/scope_and_id/"):
        return "asc842.step0.scope_and_id"
    if p.startswith("/facts/components/") or p.startswith("/computed/allocated_"):
        return "asc842.step1.components"
    if p.startswith("/facts/term_and_rate/") or p in {
        "/computed/effective_lease_term_months",
        "/computed/selected_discount_rate_pct",
        "/computed/pv_lease_payments_usd",
        "/computed/option_compulsion_cost_ratio",
    }:
        return "asc842.step2.term_and_rate"
    if p.startswith("/facts/classification/") or p in {
        "/computed/pv_to_fair_value_ratio",
        "/computed/term_to_economic_life_ratio",
        "/computed/remaining_life_at_commencement_ratio",
        "/computed/reconfiguration_to_end_fv_ratio",
        "/computed/lessor_pv_with_third_party_rvg_to_fv_ratio",
        "/computed/lessor_day1_selling_profit_loss_usd",
        "/computed/would_recognize_day1_selling_loss",
    }:
        return "asc842.step3.classification"
    return "asc842.step4.measurement"


# ---------------------------------------------------------------------------
# ASC 718 Share-Based Payment v0.1 Topology (Strictly Isolated Topic #3)
# 6 Branches (B001..B006), 10 Deterministic Gates (G001..G010), 5 Handoffs
# ---------------------------------------------------------------------------

ASC718_ROOT_CANONICAL_PATH = "asc718"
ASC718_ROOT_LABEL = "U.S. GAAP ASC 718 Share-Based Payment Engine (v0.1)"
ASC718_ROOT_PACKAGE = "usgaap.asc718.main"
ASC718_ROOT_ASC_POINTERS: tuple[str, ...] = (
    "ASC 718-10-15-3",
    "ASC 718-10-25-2",
    "ASC 718-10-35-2",
)

# 6 Decision Branch Hubs (ASC718-B001..B006)
ASC718_BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc718.scope", "Branch 1: Scope, Profits Interest & Counterparty Routing", "usgaap.asc718.scope"),
    ("asc718.grant_date", "Branch 2: Grant-Date Establishment & Pre-Grant Service", "usgaap.asc718.grant_date"),
    ("asc718.classification", "Branch 3: Equity vs. Liability Classification", "usgaap.asc718.classification"),
    ("asc718.conditions", "Branch 4: Vesting Conditions, Attribution & Forfeitures", "usgaap.asc718.conditions"),
    ("asc718.modifications", "Branch 5: Modifications & Reclassification Matrix", "usgaap.asc718.modifications"),
    ("asc718.private_entity", "Branch 6: Non-PBE Practical Expedients", "usgaap.asc718.private_entity"),
)

# 10 Deterministic Gates (ASC718-G001..G010)
# Tuple of (rego_module_stem, branch_canonical_path, gate_canonical_path, label)
ASC718_GATE_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "scope",
        "asc718.scope",
        "asc718.scope.profits_interest_and_scope",
        "Scope & Profits Interest (ASU 2024-01 vs. ASC 710/480/815)",
    ),
    (
        "scope",
        "asc718.scope",
        "asc718.scope.counterparty_and_hooks",
        "Counterparty Classification & Cross-Topic Hooks (incl. ASU 2025-04)",
    ),
    (
        "grant_date",
        "asc718.grant_date",
        "asc718.grant_date.establishment",
        "Grant-Date Establishment & Pre-Grant Service Remeasurement",
    ),
    (
        "classification",
        "asc718.classification",
        "asc718.classification.cash_and_repurchase",
        "Cash Settlement, ASC 480 & Immature-Share Repurchase Features",
    ),
    (
        "classification",
        "asc718.classification",
        "asc718.classification.fixed_monetary_indexation_withholding",
        "Fixed Monetary, Non-Standard Indexation & Tax Withholding",
    ),
    (
        "conditions",
        "asc718.conditions",
        "asc718.conditions.vesting_taxonomy",
        "Vesting Condition Taxonomy (Service, Performance, Market, Other)",
    ),
    (
        "conditions",
        "asc718.conditions",
        "asc718.conditions.attribution_and_forfeiture",
        "Attribution Schedule & Forfeiture Policy (incl. ASU 2025-04)",
    ),
    (
        "modifications",
        "asc718.modifications",
        "asc718.modifications.scope_exception",
        "Modification Scope Exception (3-Part Unchanged Test)",
    ),
    (
        "modifications",
        "asc718.modifications",
        "asc718.modifications.type_matrix_and_reclassification",
        "Type I-IV Modification & Equity/Liability Reclassification Matrix",
    ),
    (
        "private_entity",
        "asc718.private_entity",
        "asc718.private_entity.non_pbe_expedients",
        "Non-PBE Practical Expedients (Intrinsic Value, Calc Value, 409A)",
    ),
)

ASC718_HANDOFF_ORDER: tuple[str, ...] = (
    "asc718_scope_profits_interest",
    "asc718_grant_date",
    "asc718_classification",
    "asc718_vesting_conditions",
    "asc718_modifications",
)

ASC718_HANDOFF_TO_GATE: dict[str, str] = {
    "asc718_scope_profits_interest": "asc718.scope.profits_interest_and_scope",
    "asc718_grant_date": "asc718.grant_date.establishment",
    "asc718_classification": "asc718.classification.cash_and_repurchase",
    "asc718_vesting_conditions": "asc718.conditions.vesting_taxonomy",
    "asc718_modifications": "asc718.modifications.type_matrix_and_reclassification",
}

ASC718_GATE_ALLOWED_VERDICTS: dict[str, tuple[str, ...]] = {
    "asc718_scope_profits_interest": (
        "IN_SCOPE_ASC718",
        "ROUTE_TO_ASC710_CASH_BONUS",
        "ROUTE_TO_ASC480",
        "ROUTE_TO_ASC815",
        "OUT_OF_SCOPE",
    ),
    "asc718_grant_date": (
        "GRANT_DATE_ESTABLISHED",
        "PRE_GRANT_SERVICE_INCEPTION_REMEASURE",
        "NO_GRANT_DATE_NO_RECOGNITION",
    ),
    "asc718_classification": ("EQUITY_CLASSIFIED", "LIABILITY_CLASSIFIED"),
    "asc718_vesting_conditions": (
        "SERVICE_ONLY",
        "PERFORMANCE_CONDITION",
        "MARKET_CONDITION",
        "COMBINED_PERFORMANCE_AND_MARKET",
        "OTHER_CONDITION_LIABILITY_OVERRIDE",
    ),
    "asc718_modifications": (
        "TYPE_I_PROBABLE_TO_PROBABLE",
        "TYPE_II_PROBABLE_TO_IMPROBABLE",
        "TYPE_III_IMPROBABLE_TO_PROBABLE",
        "TYPE_IV_IMPROBABLE_TO_IMPROBABLE",
    ),
}


def route_asc718_leaf_to_gate_path(json_path: str, schema_name: str = "") -> str:
    """Assign each ASC 718 schema leaf deterministically to its primary Rego gate path."""
    del schema_name
    p = json_path
    if p in {
        "/facts/header/policy_effective_asu_2025_04",
        "/facts/header/is_replacement_award_in_business_combination",
        "/facts/header/has_tax_deduction_book_tax_difference",
        "/facts/header/has_dilutive_share_impact",
        "/facts/scope/counterparty_type",
        "/facts/scope/customer_award_for_distinct_good_or_service",
        "/facts/scope/counterparty_receives_equity_for_financing_or_dividend",
    }:
        return "asc718.scope.counterparty_and_hooks"
    if p == "/facts/header/has_modification_event":
        return "asc718.modifications.scope_exception"
    if p.startswith("/facts/header/") or p.startswith("/facts/scope/"):
        return "asc718.scope.profits_interest_and_scope"
    if p.startswith("/facts/grant_date/") or p.startswith("/facts/valuation_inputs/"):
        return "asc718.grant_date.establishment"
    if p in {
        "/facts/classification/predominantly_fixed_monetary_amount_known_at_inception",
        "/facts/classification/indexed_to_factor_beyond_service_perf_market",
        "/facts/classification/indexation_qualifies_for_currency_exception",
        "/facts/classification/has_net_share_tax_withholding_feature",
        "/facts/classification/tax_withholding_exceeds_max_statutory_rate",
    }:
        return "asc718.classification.fixed_monetary_indexation_withholding"
    if p.startswith("/facts/classification/"):
        return "asc718.classification.cash_and_repurchase"
    if p in {
        "/facts/conditions/vesting_schedule_type",
        "/facts/conditions/elects_straight_line_attribution_for_graded_service",
        "/facts/conditions/elects_account_for_forfeitures_as_incurred",
    }:
        return "asc718.conditions.attribution_and_forfeiture"
    if p.startswith("/facts/conditions/"):
        return "asc718.conditions.vesting_taxonomy"
    if p in {
        "/facts/modifications/mod_fair_value_unchanged",
        "/facts/modifications/mod_vesting_conditions_unchanged",
        "/facts/modifications/mod_classification_unchanged",
    }:
        return "asc718.modifications.scope_exception"
    if p.startswith("/facts/modifications/"):
        return "asc718.modifications.type_matrix_and_reclassification"
    return "asc718.private_entity.non_pbe_expedients"


# ---------------------------------------------------------------------------
# ASC 805 Business Combinations v0.1 Topology (Strictly Isolated Topic #4)
# 6 Branches (B001..B006), 10 Deterministic Gates (G001..G010), 5 Handoffs
# ---------------------------------------------------------------------------

ASC805_ROOT_CANONICAL_PATH = "asc805"
ASC805_ROOT_LABEL = "U.S. GAAP ASC 805 Business Combinations Engine (v0.1)"
ASC805_ROOT_PACKAGE = "usgaap.asc805.main"
ASC805_ROOT_ASC_POINTERS: tuple[str, ...] = (
    "ASC 805-10-15-4",
    "ASC 805-10-25-1",
    "ASC 805-20-25-1",
)

# 6 Decision Branch Hubs (ASC805-B001..B006)
ASC805_BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc805.scope_business", "Branch 1: Scope, Carve-Outs & Business Definition", "usgaap.asc805.scope_business"),
    ("asc805.acquirer", "Branch 2: Accounting Acquirer & VIE Override", "usgaap.asc805.acquirer"),
    ("asc805.consideration", "Branch 3: Consideration, Earnouts & Replacement Awards", "usgaap.asc805.consideration"),
    ("asc805.recognition_exceptions", "Branch 4: Intangibles, Goodwill & Recognition Exceptions", "usgaap.asc805.recognition_exceptions"),
    ("asc805.measurement_period", "Branch 5: Measurement Period Cutoff & Pushdown Election", "usgaap.asc805.measurement_period"),
    ("asc805.private_entity", "Branch 6: Non-PBE Intangible Accounting Alternative", "usgaap.asc805.private_entity"),
)

# 10 Deterministic Gates (ASC805-G001..G010)
# Tuple of (rego_module_stem, branch_canonical_path, gate_canonical_path, label)
ASC805_GATE_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "scope_business",
        "asc805.scope_business",
        "asc805.scope_business.scope_and_carveouts",
        "Scope & Carve-Outs (Control, Common Control, JV ASU 2023-05, NFP)",
    ),
    (
        "scope_business",
        "asc805.scope_business",
        "asc805.scope_business.screen_test_and_substantive_process",
        "Screen Test & Substantive Process (ASU 2017-01 vs. ASC 805-50)",
    ),
    (
        "acquirer",
        "asc805.acquirer",
        "asc805.acquirer.accounting_acquirer_and_vie",
        "Accounting Acquirer & VIE Override (incl. ASU 2025-03)",
    ),
    (
        "consideration",
        "asc805.consideration",
        "asc805.consideration.separate_transactions_and_earnout",
        "Separate Transactions, Acquisition Costs & Contingent Consideration",
    ),
    (
        "consideration",
        "asc805.consideration",
        "asc805.consideration.replacement_share_based_awards",
        "Replacement Share-Based Awards (Obligated Split vs. Voluntary ASC 718)",
    ),
    (
        "recognition_exceptions",
        "asc805.recognition_exceptions",
        "asc805.recognition_exceptions.intangibles_goodwill_and_bargain",
        "Identifiable Intangibles, Goodwill, Step Acquisition & Bargain Purchase",
    ),
    (
        "recognition_exceptions",
        "asc805.recognition_exceptions",
        "asc805.recognition_exceptions.acquired_leases_asc842",
        "Acquired Leases Recognition Exception (ASC 842)",
    ),
    (
        "recognition_exceptions",
        "asc805.recognition_exceptions",
        "asc805.recognition_exceptions.acquired_revenue_asu2021_08",
        "Acquired Revenue Contracts Exception (ASU 2021-08 / ASC 606)",
    ),
    (
        "measurement_period",
        "asc805.measurement_period",
        "asc805.measurement_period.cutoff_and_pushdown",
        "Measurement Period 12-Month Cutoff & Pushdown Election",
    ),
    (
        "private_entity",
        "asc805.private_entity",
        "asc805.private_entity.pcc_intangible_alternative",
        "Non-PBE PCC Intangible Accounting Alternative (ASC 350-20 Pairing)",
    ),
)

# 5 Ordered Handoffs: H001->ASC718, H002->ASC842, H003->ASC606, H004->ASC805-50, H005->Downstream/PPA
ASC805_HANDOFF_ORDER: tuple[str, ...] = (
    "asc805_to_asc718_replacement_awards",
    "asc805_to_asc842_acquired_leases",
    "asc805_to_asc606_acquired_revenue",
    "asc805_to_asc805_50_asset_or_carryover",
    "asc805_downstream_and_ppa_judgment",
)

ASC805_HANDOFF_TO_GATE: dict[str, str] = {
    "asc805_to_asc718_replacement_awards": "asc805.consideration.replacement_share_based_awards",
    "asc805_to_asc842_acquired_leases": "asc805.recognition_exceptions.acquired_leases_asc842",
    "asc805_to_asc606_acquired_revenue": "asc805.recognition_exceptions.acquired_revenue_asu2021_08",
    "asc805_to_asc805_50_asset_or_carryover": "asc805.scope_business.screen_test_and_substantive_process",
    "asc805_downstream_and_ppa_judgment": "asc805.recognition_exceptions.intangibles_goodwill_and_bargain",
}

ASC805_GATE_ALLOWED_VERDICTS: dict[str, tuple[str, ...]] = {
    "asc805_to_asc718_replacement_awards": (
        "OBLIGATED_SPLIT_CONSIDERATION_AND_ASC718",
        "VOLUNTARY_100PCT_POST_COMBO_ASC718",
        "NO_REPLACEMENT_AWARDS",
    ),
    "asc805_to_asc842_acquired_leases": (
        "RETAIN_CLASSIFICATION_REMEASURE_ACQUIRER_IBR",
        "SHORT_TERM_LEASE_EXEMPTION_APPLIED",
        "MODIFIED_LEASE_REASSESS_UNDER_ASC842",
        "NO_ACQUIRED_LEASES",
    ),
    "asc805_to_asc606_acquired_revenue": (
        "MEASURE_CONTRACT_BALANCES_UNDER_ASC606_ASU2021_08",
        "NO_ACQUIRED_REVENUE_CONTRACTS",
    ),
    "asc805_to_asc805_50_asset_or_carryover": (
        "BUSINESS_COMBINATION_IN_SCOPE",
        "ROUTE_ASSET_ACQUISITION_ASC805_50",
    ),
    "asc805_downstream_and_ppa_judgment": (
        "RECOGNIZE_GOODWILL_RESIDUAL",
        "RECOGNIZE_BARGAIN_PURCHASE_GAIN_AFTER_REASSESSMENT",
        "BARGAIN_PURCHASE_REASSESSMENT_REQUIRED",
    ),
}


def route_asc805_leaf_to_gate_path(json_path: str, schema_name: str = "") -> str:
    """Assign each ASC 805 schema leaf deterministically to its primary Rego gate path."""
    del schema_name
    p = json_path
    if p == "/facts/header/policy_effective_asu_2025_03":
        return "asc805.acquirer.accounting_acquirer_and_vie"
    if p == "/facts/header/elects_short_term_acquired_lease_policy":
        return "asc805.recognition_exceptions.acquired_leases_asc842"
    if p == "/facts/header/has_measurement_period_adjustment_event":
        return "asc805.measurement_period.cutoff_and_pushdown"
    if p in {
        "/facts/header/has_acquisition_deferred_tax_impact",
        "/facts/header/triggers_asc810_consolidation_entry",
        "/facts/header/meets_sec_reg_sx_rule_3_05_significance",
    }:
        return "asc805.recognition_exceptions.intangibles_goodwill_and_bargain"
    if p in {
        "/facts/header/transaction_id",
        "/facts/header/transaction_date_iso",
        "/facts/scope_business/acquirer_obtains_control_over_target",
        "/facts/scope_business/entities_under_common_control_transfer",
        "/facts/scope_business/is_joint_venture_formation_entity",
        "/facts/scope_business/is_not_for_profit_combination",
    }:
        return "asc805.scope_business.scope_and_carveouts"
    if p.startswith("/facts/scope_business/"):
        return "asc805.scope_business.screen_test_and_substantive_process"
    if p.startswith("/facts/acquirer/"):
        return "asc805.acquirer.accounting_acquirer_and_vie"
    if p in {
        "/facts/consideration/has_replacement_share_based_awards",
        "/facts/consideration/acquirer_obligated_to_replace_acquiree_awards",
        "/facts/consideration/replacement_award_has_pre_combination_service_portion",
        "/facts/consideration/replacement_award_fv_exceeds_acquiree_award_fv",
    }:
        return "asc805.consideration.replacement_share_based_awards"
    if p.startswith("/facts/consideration/"):
        return "asc805.consideration.separate_transactions_and_earnout"
    if p in {
        "/facts/recognition/has_acquired_leases",
        "/facts/recognition/acquired_lease_role",
        "/facts/recognition/acquired_lease_modified_at_acquisition",
        "/facts/recognition/acquired_lease_remaining_term_12m_or_less",
        "/facts/recognition/acquired_lease_has_off_market_terms",
    }:
        return "asc805.recognition_exceptions.acquired_leases_asc842"
    if p in {
        "/facts/recognition/has_acquired_customer_revenue_contracts",
        "/facts/recognition/elects_asu_2021_08_aggregate_modifications_expedient",
        "/facts/recognition/elects_asu_2021_08_acquisition_date_ssp_expedient",
    }:
        return "asc805.recognition_exceptions.acquired_revenue_asu2021_08"
    if p.startswith("/facts/recognition/"):
        return "asc805.recognition_exceptions.intangibles_goodwill_and_bargain"
    if p.startswith("/facts/measurement_period/"):
        return "asc805.measurement_period.cutoff_and_pushdown"
    return "asc805.private_entity.pcc_intangible_alternative"


# ---------------------------------------------------------------------------
# ASC 810 Consolidation v0.1 Topology (Strictly Isolated Topic #6)
# 6 Branches (B001..B006), 10 Deterministic Gates (G001..G010), 5 Handoffs
# ---------------------------------------------------------------------------

ASC810_ROOT_CANONICAL_PATH = "asc810"
ASC810_ROOT_LABEL = "U.S. GAAP ASC 810 Consolidation Engine (VIE & VOE Models, v0.1)"
ASC810_ROOT_PACKAGE = "usgaap.asc810.main"
ASC810_ROOT_ASC_POINTERS: tuple[str, ...] = (
    "ASC 810-10-15-10",
    "ASC 810-10-15-14",
    "ASC 810-10-25-38A",
    "ASC 810-10-40-4",
)

# 6 Decision Branch Hubs (ASC810-B001..B006)
ASC810_BRANCH_SPECS: tuple[tuple[str, str, str], ...] = (
    ("asc810.scope", "Branch 1: General Scope & VIE Subsection Exceptions", "usgaap.asc810.scope"),
    ("asc810.vie_qualification", "Branch 2: Variable Interest, Decision-Maker Fee & VIE Qualification", "usgaap.asc810.vie_qualification"),
    ("asc810.primary_beneficiary", "Branch 3: Primary Beneficiary, Related-Party Tiebreaker & Silos", "usgaap.asc810.primary_beneficiary"),
    ("asc810.voting_model", "Branch 4: Voting Interest Control Gate (Corp & LP Kick-Out)", "usgaap.asc810.voting_model"),
    ("asc810.changes_and_deconsolidation", "Branch 5: Initial Consolidation, Ownership Changes & Deconsolidation", "usgaap.asc810.changes_and_deconsolidation"),
    ("asc810.private_entity", "Branch 6: Non-PBE Common-Control VIE Alternative (ASU 2018-17)", "usgaap.asc810.private_entity"),
)

# 10 Deterministic Gates (ASC810-G001..G010)
ASC810_GATE_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "scope",
        "asc810.scope",
        "asc810.scope.general_scope_exceptions",
        "General ASC 810 Scope Exceptions (Legal Entity, EBP, ASC 946, Govt, MMF)",
    ),
    (
        "scope",
        "asc810.scope",
        "asc810.scope.vie_subsection_exceptions",
        "VIE Subsection Scope Exceptions (Business Scope, NFP, Pre-2004, Non-PBE)",
    ),
    (
        "vie_qualification",
        "asc810.vie_qualification",
        "asc810.vie_qualification.variable_interest_and_fee_gate",
        "Variable Interest & Decision-Maker Fee Exemption (ASU 2018-17)",
    ),
    (
        "vie_qualification",
        "asc810.vie_qualification",
        "asc810.vie_qualification.vie_characteristics",
        "VIE Qualification Characteristics (Equity, Power, LP Kick-Out & Anti-Abuse)",
    ),
    (
        "primary_beneficiary",
        "asc810.primary_beneficiary",
        "asc810.primary_beneficiary.dual_prong_power_and_economics",
        "Primary Beneficiary Dual-Prong Test (Unilateral Power + Significant Economics)",
    ),
    (
        "primary_beneficiary",
        "asc810.primary_beneficiary",
        "asc810.primary_beneficiary.related_party_tiebreaker_and_silo",
        "Related-Party Common-Control Tiebreaker & Silo Consolidation",
    ),
    (
        "voting_model",
        "asc810.voting_model",
        "asc810.voting_model.voting_interest_control_gate",
        "Voting Interest Control Gate (Corp >50% & LP Single-LP Kick-Out, ASU 2015-02)",
    ),
    (
        "changes_and_deconsolidation",
        "asc810.changes_and_deconsolidation",
        "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805",
        "Initial VIE Consolidation & ASC 805 / ASU 2025-03 Handoff",
    ),
    (
        "changes_and_deconsolidation",
        "asc810.changes_and_deconsolidation",
        "asc810.changes_and_deconsolidation.ownership_changes_and_deconsolidation",
        "Ownership Changes (APIC Equity Transaction) & Deconsolidation",
    ),
    (
        "private_entity",
        "asc810.private_entity",
        "asc810.private_entity.non_pbe_common_control_vie_alternative",
        "Private Company Common-Control VIE Alternative (ASU 2018-17 4-Part Gate)",
    ),
)

# 5 Ordered Handoffs: H001->ASC805, H002->ASC805-50, H003->ASC606/610-20, H004->ASC323/321, H005->ASC946/842
ASC810_HANDOFF_ORDER: tuple[str, ...] = (
    "asc810_to_asc805_initial_vie_and_acquirer",
    "asc810_to_asc805_50_common_control_carryover",
    "asc810_to_asc606_or_610_20_deconsolidation",
    "asc810_to_asc323_or_321_unconsolidated_investment",
    "asc810_to_asc946_or_842_scope_and_lease_stubs",
)

ASC810_HANDOFF_TO_GATE: dict[str, str] = {
    "asc810_to_asc805_initial_vie_and_acquirer": "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805",
    "asc810_to_asc805_50_common_control_carryover": "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805",
    "asc810_to_asc606_or_610_20_deconsolidation": "asc810.changes_and_deconsolidation.ownership_changes_and_deconsolidation",
    "asc810_to_asc323_or_321_unconsolidated_investment": "asc810.voting_model.voting_interest_control_gate",
    "asc810_to_asc946_or_842_scope_and_lease_stubs": "asc810.scope.general_scope_exceptions",
}

ASC810_GATE_ALLOWED_VERDICTS: dict[str, tuple[str, ...]] = {
    "asc810_to_asc805_initial_vie_and_acquirer": (
        "INITIAL_VIE_BUSINESS_EQUITY_EXCHANGE_ASU2025_03_ASC805",
        "INITIAL_VIE_BUSINESS_ACQUISITION_METHOD_ASC805",
        "INITIAL_VIE_NONBUSINESS_NO_GOODWILL_GAIN_LOSS",
    ),
    "asc810_to_asc805_50_common_control_carryover": (
        "INITIAL_VIE_COMMON_CONTROL_CARRYOVER_ASC805_50",
    ),
    "asc810_to_asc606_or_610_20_deconsolidation": (
        "DECONSOLIDATE_ROUTE_ASC606_CUSTOMER_CONTRACT",
        "DECONSOLIDATE_ROUTE_ASC610_20_NONFINANCIAL_TRANSFER",
        "DECONSOLIDATE_REMEASURE_RETAINED_FV_PNL",
    ),
    "asc810_to_asc323_or_321_unconsolidated_investment": (
        "DO_NOT_CONSOLIDATE",
    ),
    "asc810_to_asc946_or_842_scope_and_lease_stubs": (
        "SCOPE_EXCEPTION_INVESTMENT_COMPANY_ASC946",
        "IN_SCOPE_EVALUATE_VIE_EXCEPTIONS",
    ),
}


def route_asc810_leaf_to_gate_path(json_path: str, schema_name: str = "") -> str:
    """Assign each ASC 810 schema leaf deterministically to its primary Rego gate path."""
    del schema_name
    p = json_path
    if p == "/facts/header/policy_effective_asu_2025_03":
        return "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805"
    if p == "/facts/header/is_initial_consolidation_event":
        return "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805"
    if p == "/facts/header/entity_legal_form":
        return "asc810.vie_qualification.vie_characteristics"
    if p.startswith("/facts/header/"):
        return "asc810.scope.general_scope_exceptions"
    if p in {
        "/facts/scope/investee_is_legal_entity",
        "/facts/scope/investee_is_employee_benefit_plan",
        "/facts/scope/reporting_entity_is_investment_company_asc946",
        "/facts/scope/investee_is_governmental_entity",
        "/facts/scope/investee_is_money_market_fund",
    }:
        return "asc810.scope.general_scope_exceptions"
    if p.startswith("/facts/scope/"):
        return "asc810.scope.vie_subsection_exceptions"
    if p in {
        "/facts/vie_qualification/holds_contractual_or_ownership_variable_interest",
        "/facts/vie_qualification/is_decision_maker_or_service_provider",
        "/facts/vie_qualification/decision_maker_fee_is_commensurate_and_at_market",
        "/facts/vie_qualification/other_interests_including_proportional_cc_related_party_are_insignificant",
    }:
        return "asc810.vie_qualification.variable_interest_and_fee_gate"
    if p.startswith("/facts/vie_qualification/"):
        return "asc810.vie_qualification.vie_characteristics"
    if p in {
        "/facts/primary_beneficiary/has_unilateral_power_over_most_significant_activities",
        "/facts/primary_beneficiary/power_is_shared_requiring_mutual_consent_deadlock",
        "/facts/primary_beneficiary/has_potentially_significant_loss_obligation_or_benefit_right",
    }:
        return "asc810.primary_beneficiary.dual_prong_power_and_economics"
    if p.startswith("/facts/primary_beneficiary/"):
        return "asc810.primary_beneficiary.related_party_tiebreaker_and_silo"
    if p.startswith("/facts/voting_model/"):
        return "asc810.voting_model.voting_interest_control_gate"
    if p in {
        "/facts/changes_and_deconsolidation/initial_vie_under_common_control_carryover",
        "/facts/changes_and_deconsolidation/initial_vie_is_a_business_asc805",
        "/facts/changes_and_deconsolidation/initial_vie_business_exchanged_primarily_for_equity_interests",
        "/facts/changes_and_deconsolidation/initial_vie_nonbusiness_fv_differs_from_consideration_and_nci",
    }:
        return "asc810.changes_and_deconsolidation.initial_consolidation_and_asc805"
    if p.startswith("/facts/changes_and_deconsolidation/"):
        return "asc810.changes_and_deconsolidation.ownership_changes_and_deconsolidation"
    return "asc810.private_entity.non_pbe_common_control_vie_alternative"
