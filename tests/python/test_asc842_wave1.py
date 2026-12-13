"""Comprehensive Wave 1 verification suite for ASC 842 Lessee Engine & Topic-Parameterized Proofs."""

from __future__ import annotations

import copy
import json
from decimal import Decimal
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc842_math import (
    compute_initial_rou_and_liability,
    compute_pv_lease_payments,
    compute_pv_to_fair_value_ratio,
    compute_relative_standalone_allocation,
    compute_remaining_life_at_commencement_ratio,
    compute_term_to_economic_life_ratio,
    populate_asc842_computed_fields,
)
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs.compiler import compile_proof
from open_gaap_rules.proofs.verifier import verify_proof

PATHS = get_engine_paths()
ASC842_EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance" / "asc842"


# ---------------------------------------------------------------------------
# 1. Strict Topic Isolation (Zero Cross-Topic Rego Imports)
# ---------------------------------------------------------------------------


def test_asc842_rego_has_zero_asc606_imports() -> None:
    asc842_dir = PATHS.rego_dir / "usgaap" / "asc842"
    rego_files = sorted(asc842_dir.rglob("*.rego"))
    assert len(rego_files) >= 11, "Expected standalone ASC 842 Rego v1 modules (Wave 1 + Wave 2)."
    for rf in rego_files:
        text = rf.read_text(encoding="utf-8")
        assert "data.usgaap.asc606" not in text.lower(), (
            f"Strict topic isolation violated: {rf.name} references data.usgaap.asc606."
        )
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("import "):
                assert "asc606" not in stripped.lower(), (
                    f"Strict topic isolation violated: {rf.name} imports asc606."
                )


# ---------------------------------------------------------------------------
# 2. Exact Decimal Financial Math Engine (asc842_math.py)
# ---------------------------------------------------------------------------


def test_asc842_math_rejects_raw_floats_and_booleans() -> None:
    with pytest.raises(TypeError):
        compute_pv_lease_payments(10000.0, 60, "0.06")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compute_pv_lease_payments("10000", 60, 0.06)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compute_pv_to_fair_value_ratio(True, "100000")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compute_relative_standalone_allocation("100000", 50000.5, "50000")  # type: ignore[arg-type]


def test_asc842_math_pv_arrears_advance_zero_rate_and_lump_sum() -> None:
    # 60 monthly payments of $10,000 at 6% APR (0.5%/mo) in arrears
    pv_arr = compute_pv_lease_payments("10000", 60, "0.06", periods_per_year=12, payment_timing="ARREARS")
    assert pv_arr == Decimal("517255.61")

    # Same lease paid in advance (annuity due = arrears * 1.005)
    pv_adv = compute_pv_lease_payments("10000", 60, "0.06", periods_per_year=12, payment_timing="ADVANCE")
    assert pv_adv == Decimal("519841.89")
    assert pv_adv > pv_arr

    # Zero-rate lease with end lump sum
    pv_zero = compute_pv_lease_payments("5000", 12, "0", periods_per_year=12, end_lump_sum="2500")
    assert pv_zero == Decimal("62500.00")

    # Ordinary annuity with end lump sum discounted at 6% APR over 48 months
    pv_with_rvg = compute_pv_lease_payments(
        "10000", 48, "0.06", periods_per_year=12, payment_timing="ARREARS", end_lump_sum="20000"
    )
    pv_no_rvg = compute_pv_lease_payments(
        "10000", 48, "0.06", periods_per_year=12, payment_timing="ARREARS", end_lump_sum="0"
    )
    assert pv_with_rvg > pv_no_rvg


def test_asc842_math_ratios_allocation_and_initial_rou() -> None:
    assert compute_pv_to_fair_value_ratio("430000", "450000") == Decimal("0.9556")
    assert compute_term_to_economic_life_ratio(48, 60) == Decimal("0.8000")
    assert compute_remaining_life_at_commencement_ratio(12, 60) == Decimal("0.2000")

    # Penny-exact relative standalone allocation on ugly repeating thirds
    alloc_lease, alloc_nonlease = compute_relative_standalone_allocation("100000.00", "2", "1")
    assert alloc_lease == Decimal("66666.67")
    assert alloc_nonlease == Decimal("33333.33")
    assert alloc_lease + alloc_nonlease == Decimal("100000.00")

    liab, rou = compute_initial_rou_and_liability(
        pv_lease_payments="517255.61",
        prepaid_payments="10000",
        initial_direct_costs="3000",
        lease_incentives="5000",
    )
    assert liab == Decimal("517255.61")
    assert rou == Decimal("525255.61")


# ---------------------------------------------------------------------------
# 3. Immutable ASC842-* Node Index Parity & Reserved Wave 2 Branches
# ---------------------------------------------------------------------------


def test_asc842_node_index_parity_and_reserved_wave2_branches() -> None:
    index_schema = json.loads(PATHS.node_index_schema.read_text(encoding="utf-8"))
    node_index = json.loads(PATHS.asc842_node_index_path.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(node_index)

    assert node_index["namespace"] == "ASC842"
    nodes_by_id = {n["node_id"]: n for n in node_index["nodes"]}
    assert "ASC842-R001" in nodes_by_id
    for b_idx in range(1, 8):
        assert f"ASC842-B00{b_idx}" in nodes_by_id
    # Reserved Wave 2 branches B006 (Modifications) and B007 (Lessor/SLB/BTS/Subleases)
    assert nodes_by_id["ASC842-B006"]["canonical_path"] == "asc842.modifications"
    assert nodes_by_id["ASC842-B007"]["canonical_path"] == "asc842.overlays"

    # Every leaf across ASC 842 schemas has a 1:1 matching ASC842-Lxxxx record
    lease_schema = json.loads(PATHS.asc842_lease_core_schema.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(lease_schema)
    active_leaves = [l for l in node_index["leaves"] if l["status"] == "ACTIVE"]
    assert len(active_leaves) >= 75
    leaf_ids = [l["node_id"] for l in active_leaves]
    assert len(set(leaf_ids)) == len(leaf_ids)
    assert all(lid.startswith("ASC842-L") for lid in leaf_ids)


# ---------------------------------------------------------------------------
# 4. Conformance Examples, Topic-Parameterized Proofs & Tamper Detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "filename",
    [
        "lessee_operating_office.json",
        "lessee_finance_equipment.json",
        "lessee_private_common_control_asu2023_01.json",
    ],
)
def test_asc842_conformance_examples_schema_and_proof_e2e(filename: str) -> None:
    ex_path = ASC842_EXAMPLES_DIR / filename
    assert ex_path.exists()
    ex = json.loads(ex_path.read_text(encoding="utf-8"))

    # Validate input against asc842_lease_core.schema.json & shared_context against shared_context.schema.json
    lease_schema = json.loads(PATHS.asc842_lease_core_schema.read_text(encoding="utf-8"))
    sc_schema = json.loads(PATHS.shared_context_schema.read_text(encoding="utf-8"))
    bal_schema = json.loads(PATHS.balance_metadata_schema.read_text(encoding="utf-8"))
    Draft202012Validator(lease_schema).validate(ex["input"])
    Draft202012Validator(sc_schema).validate(ex["shared_context"])

    # Compile and independently verify ProofCertificate with topic="asc842"
    cert = compile_proof(
        ex["input"],
        topic="asc842",
        shared_context=ex["shared_context"],
    )
    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    ledger = cert["completeness_ledger"]
    node_index = json.loads(PATHS.asc842_node_index_path.read_text(encoding="utf-8"))
    expected_active = len([n for n in node_index["nodes"] if n["status"] == "ACTIVE"]) + len(
        [l for l in node_index["leaves"] if l["status"] == "ACTIVE"]
    )
    assert ledger["total_active_nodes"] == expected_active
    assert ledger["unaccounted_nodes"] == 0
    assert ledger["unresolved_blocking"] == 0
    assert "ASC842-B006" in ledger["explicitly_pruned_ids"]
    assert "ASC842-B007" in ledger["explicitly_pruned_ids"]

    decision = cert["conclusion"]
    expected = ex["expected_outcome"]
    assert decision["pipeline_status"] == expected["pipeline_status"]
    assert decision["lease_classification"] == expected["lease_classification"]
    assert decision["selected_discount_rate_source"] == expected["selected_discount_rate_source"]
    if "initial_lease_liability_usd" in expected:
        assert decision["initial_lease_liability_usd"] == expected["initial_lease_liability_usd"]
        assert decision["initial_rou_asset_usd"] == expected["initial_rou_asset_usd"]
    if "triggered_finance_criteria" in expected:
        assert decision["triggered_finance_criteria"] == expected["triggered_finance_criteria"]
    if "common_control_written_terms_expedient_applied" in expected:
        assert (
            decision["common_control_written_terms_expedient_applied"]
            is expected["common_control_written_terms_expedient_applied"]
        )
        assert (
            decision["common_control_lhi_amortization"]["amortization_period_months"]
            == expected["common_control_lhi_amortization_months"]
        )

    # Balance metadata tags conform to schemas/balance_metadata.schema.json
    Draft202012Validator(bal_schema).validate(decision["balance_metadata_tags"])

    # Zero-LLM independent verification succeeds
    ver = verify_proof(
        cert,
        ex["input"],
        topic="asc842",
        shared_context=ex["shared_context"],
    )
    assert ver.valid is True, f"Verification failed: {ver.errors}"


def test_asc842_proof_counterfactual_sensitivity_and_tamper_detection() -> None:
    ex = json.loads((ASC842_EXAMPLES_DIR / "lessee_operating_office.json").read_text(encoding="utf-8"))
    ambig_input = copy.deepcopy(ex["input"])
    ambig_input["facts"]["term_and_rate"]["renewal_option_months"] = 36
    ambig_input["facts"]["term_and_rate"]["renewal_option_reasonably_certain"] = "UNCLEAR"
    resolved = {
        "asc842_lease_term": {
            "verdict": "INCLUDE_RENEWAL_OPTION",
            "memo_id": "MEMO-ASC842-TERM-01",
            "verified_gates_passed": True,
        }
    }
    cert = compile_proof(
        ambig_input,
        resolved_judgments=resolved,
        topic="asc842",
        shared_context=ex["shared_context"],
    )
    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    assert cert["conclusion"]["effective_lease_term_months"] == 96
    assert len(cert["judgment_sensitivity"]) == 1
    sens = cert["judgment_sensitivity"][0]
    assert sens["node_id"] == "ASC842-H003"
    assert sens["impact"] == "LOAD_BEARING"

    # Tamper detection: mutate lease_classification in conclusion
    tampered = copy.deepcopy(cert)
    tampered["conclusion"]["lease_classification"] = "FINANCE_LEASE"
    ver_bad = verify_proof(
        tampered,
        ambig_input,
        topic="asc842",
        shared_context=ex["shared_context"],
    )
    assert ver_bad.valid is False
    assert any("TAMPER_DETECTED" in e for e in ver_bad.errors)
