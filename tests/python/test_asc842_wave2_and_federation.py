"""Wave 2 ASC 842 & Live Federated ASC 842 <-> ASC 606 Dual-Graph Proof Tests."""

from __future__ import annotations

import copy
import json
from decimal import Decimal

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc842_math import (
    compute_bts_reconfiguration_ratio,
    compute_land_lease_to_improvements_life_ratio,
    compute_lessor_net_investment_and_day1_pnl,
    compute_partial_termination_gain_loss,
    compute_slb_off_market_adjustment,
)
from open_gaap_rules.federation.handoff_guard import validate_handoff_envelope
from open_gaap_rules.federation.orchestrator import (
    compile_federated_proof,
    verify_federated_proof,
)
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs.compiler import canonical_sha256, compile_proof
from open_gaap_rules.proofs.verifier import verify_proof

PATHS = get_engine_paths()
ASC842_EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance" / "asc842"


# ---------------------------------------------------------------------------
# 1. Wave 2 Exact Decimal Calculators
# ---------------------------------------------------------------------------


def test_wave2_decimal_calculators_exact_and_reject_floats() -> None:
    with pytest.raises(TypeError):
        compute_land_lease_to_improvements_life_ratio(180.0, 360)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compute_slb_off_market_adjustment(950000.0, "1000000")  # type: ignore[arg-type]

    # Lessor Net Investment & Day-1 P&L (ASU 2021-05 loss trigger)
    ni_loss = compute_lessor_net_investment_and_day1_pnl(
        pv_lease_payments="103451.12",
        unguaranteed_residual_fv="0",
        carrying_amount="350000",
        annual_rate_pct="0.06",
        lease_term_months=60,
    )
    assert ni_loss["would_recognize_day1_selling_loss"] is True
    assert ni_loss["day1_selling_profit_loss_usd"] == Decimal("-246548.88")

    # Land lease / improvements life ratio (842-40-55-5(d)/(e))
    assert compute_land_lease_to_improvements_life_ratio(180, 360) == Decimal("0.5000")
    assert compute_bts_reconfiguration_ratio("120000", "100000") == Decimal("1.2000")

    # Sale-leaseback off-market adjustments (842-40-30-2)
    prepaid, fin = compute_slb_off_market_adjustment("1950000", "2000000")
    assert prepaid == Decimal("50000.00")
    assert fin == Decimal("0.00")
    prepaid2, fin2 = compute_slb_off_market_adjustment("2075000", "2000000")
    assert prepaid2 == Decimal("0.00")
    assert fin2 == Decimal("75000.00")

    # Partial termination gain/loss (842-10-25-13)
    rou_red, gl = compute_partial_termination_gain_loss(
        pre_rou_usd="480000",
        pre_liab_usd="500000",
        scope_reduction_ratio_pct="0.40",
        post_liab_usd="290000",
        method="PROPORTIONAL_REDUCTION",
    )
    assert rou_red == Decimal("192000.00")
    assert gl == Decimal("18000.00")


# ---------------------------------------------------------------------------
# 2. Full ASC 842 Wave 2 Node Index Parity & Pinned H023 / H024
# ---------------------------------------------------------------------------


def test_asc842_wave2_node_index_parity_and_pinned_handoffs() -> None:
    index_schema = json.loads(PATHS.node_index_schema.read_text(encoding="utf-8"))
    node_index = json.loads(PATHS.asc842_node_index_path.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(node_index)

    nodes_by_id = {n["node_id"]: n for n in node_index["nodes"]}
    for g in range(1, 10):
        assert f"ASC842-G00{g}" in nodes_by_id
    assert "ASC842-H023" in nodes_by_id
    assert "ASC842-H024" in nodes_by_id
    assert nodes_by_id["ASC842-H023"]["parent_id"] == "ASC842-G007"
    assert nodes_by_id["ASC842-H024"]["parent_id"] == "ASC842-G007"

    # Both ASC 842 schemas validate cleanly as Draft 2020-12
    Draft202012Validator.check_schema(
        json.loads(PATHS.asc842_lease_core_schema.read_text(encoding="utf-8"))
    )
    Draft202012Validator.check_schema(
        json.loads(PATHS.asc842_mod_primitives_schema.read_text(encoding="utf-8"))
    )
    active_leaves = [l for l in node_index["leaves"] if l["status"] == "ACTIVE"]
    deprecated_leaves = [l for l in node_index["leaves"] if l["status"] == "DEPRECATED"]
    assert len(active_leaves) == 154
    assert len(deprecated_leaves) == 20
    assert len(node_index["nodes"]) + len(active_leaves) == 180


# ---------------------------------------------------------------------------
# 3. Live Federated Port 1: Lessor 15-38 SSP -> ASC 606 Step 4 + ASU 2021-05
# ---------------------------------------------------------------------------


def test_federated_port1_lessor_15_38_ssp_and_asu2021_05_override() -> None:
    ex = json.loads(
        (ASC842_EXAMPLES_DIR / "lessor_bundled_ssp_and_asu2021_05.json").read_text(encoding="utf-8")
    )
    lease_schema = json.loads(PATHS.asc842_lease_core_schema.read_text(encoding="utf-8"))
    Draft202012Validator(lease_schema).validate(ex["input"])

    fed = compile_federated_proof(
        "asc842",
        ex["input"],
        shared_context=ex["shared_context"],
    )
    assert fed["federated_status"] == "FEDERATED_PROOF_VALID_COMPLETE"
    assert len(fed["handoff_trace"]) == 1
    ho = fed["handoff_trace"][0]
    assert ho["envelope"]["callee_port"] == "allocate_lessor_components_ssp"
    assert ho["injected_response"]["allocated_lease_consideration_usd"] == 375000.0
    assert ho["injected_response"]["allocated_nonlease_consideration_usd"] == 125000.0

    p_dec = fed["primary_proof"]["conclusion"]
    assert p_dec["pipeline_status"] == "RESOLVED_END_TO_END"
    assert p_dec["lease_classification"] == "OPERATING_LEASE"
    assert p_dec["asu_2021_05_override_applied"] is True
    assert fed["primary_proof"]["completeness_ledger"]["unaccounted_nodes"] == 0

    ver = verify_federated_proof(fed, ex["input"], shared_context=ex["shared_context"])
    assert ver.valid is True, ver.errors

    # Cross-graph tamper test: mutate returned ASC 606 SSP number
    tampered = copy.deepcopy(fed)
    tampered["handoff_trace"][0]["injected_response"]["allocated_lease_consideration_usd"] = 400000.0
    t_ver = verify_federated_proof(tampered, ex["input"], shared_context=ex["shared_context"])
    assert t_ver.valid is False
    assert any("TAMPER_DETECTED" in e for e in t_ver.errors)


# ---------------------------------------------------------------------------
# 4. Live Federated Port 2: Lessor 15-42A/15-42B Predominance & META-H001
# ---------------------------------------------------------------------------


def test_federated_port2_lessor_15_42a_predominance_yes_no_and_meta_h001() -> None:
    ex = json.loads(
        (ASC842_EXAMPLES_DIR / "lessor_combined_15_42a_predominance.json").read_text(encoding="utf-8")
    )
    # 2a. Predominant non-lease -> 100% ASC 606 with full ASC 606 callee ProofCertificate
    fed_yes = compile_federated_proof("asc842", ex["input"], shared_context=ex["shared_context"])
    assert fed_yes["federated_status"] == "FEDERATED_PROOF_VALID_COMPLETE"
    assert fed_yes["primary_proof"]["conclusion"]["pipeline_status"] == "ROUTED_TO_ASC606_15_42B"
    assert fed_yes["callee_proofs"][0]["execution_kind"] == "FULL_TOPIC_PROOF"
    assert fed_yes["callee_proofs"][0]["callee_proof"]["proof_status"] == "PROOF_VALID_COMPLETE"
    assert verify_federated_proof(fed_yes, ex["input"], shared_context=ex["shared_context"]).valid is True

    # 2b. Predominant lease ("NO") -> stays 100% in ASC 842 Operating
    inp_no = copy.deepcopy(ex["input"])
    inp_no["facts"]["lessor"]["nonlease_component_is_predominant"] = "NO"
    fed_no = compile_federated_proof("asc842", inp_no, shared_context=ex["shared_context"])
    assert fed_no["federated_status"] == "FEDERATED_PROOF_VALID_COMPLETE"
    assert fed_no["primary_proof"]["conclusion"]["lease_classification"] == "OPERATING_LEASE"
    assert verify_federated_proof(fed_no, inp_no, shared_context=ex["shared_context"]).valid is True

    # 2c. Predominance UNCLEAR -> META-H001 collision escalation
    inp_unc = copy.deepcopy(ex["input"])
    inp_unc["facts"]["lessor"]["nonlease_component_is_predominant"] = "UNCLEAR"
    fed_unc = compile_federated_proof("asc842", inp_unc, shared_context=ex["shared_context"])
    assert fed_unc["meta_precedence_decisions"][0]["meta_decision"]["handoff_id"] == "META-H001"
    assert fed_unc["primary_proof"]["conclusion"]["pipeline_status"] == "PENDING_JUDGMENT"


# ---------------------------------------------------------------------------
# 5. Live Federated Port 3: BTS 842-40-55-5(e) -> SLB -> ASC 606 Control Check
# ---------------------------------------------------------------------------


def test_federated_port3_bts_to_slb_qualifying_vs_failed_repurchase_and_tamper() -> None:
    ex = json.loads(
        (ASC842_EXAMPLES_DIR / "bts_ground_sublease_to_slb.json").read_text(encoding="utf-8")
    )
    lease_schema = json.loads(PATHS.asc842_lease_core_schema.read_text(encoding="utf-8"))
    Draft202012Validator(lease_schema).validate(ex["input"])

    # 3a. Qualifying sale-leaseback calling live ASC 606 Step 1/5
    fed = compile_federated_proof("asc842", ex["input"], shared_context=ex["shared_context"])
    assert fed["federated_status"] == "FEDERATED_PROOF_VALID_COMPLETE"
    p_dec = fed["primary_proof"]["conclusion"]
    assert p_dec["bts_outcome"]["effective_status"] == "PHASE2_TEMPORAL_HANDOFF_TO_SALE_LEASEBACK"
    assert p_dec["sale_leaseback_outcome"]["effective_status"] == "QUALIFYING_SALE_LEASEBACK"
    assert p_dec["sale_leaseback_outcome"]["slb_prepaid_rent_adjustment_usd"] == 50000.0
    assert fed["callee_proofs"][0]["callee_proof"]["completeness_ledger"]["unaccounted_nodes"] == 0
    assert verify_federated_proof(fed, ex["input"], shared_context=ex["shared_context"]).valid is True

    # 3b. Cross-graph tamper test: flip control_transferred from YES to NO
    tampered = copy.deepcopy(fed)
    tampered["handoff_trace"][0]["injected_response"]["control_transferred"] = "NO"
    t_ver = verify_federated_proof(tampered, ex["input"], shared_context=ex["shared_context"])
    assert t_ver.valid is False
    assert any("TAMPER_DETECTED" in e for e in t_ver.errors)

    # 3c. Repurchase option on real estate -> FAILED_SALE_FINANCING (no ASC 606 call needed)
    rep_inp = copy.deepcopy(ex["input"])
    rep_inp["facts"]["sale_leaseback"]["has_repurchase_option"] = "YES"
    rep_inp["facts"]["sale_leaseback"]["repurchase_option_is_at_fair_value_at_exercise"] = "YES"
    rep_inp["facts"]["sale_leaseback"]["alternative_assets_readily_available_in_marketplace"] = "YES"
    fed_fail = compile_federated_proof("asc842", rep_inp, shared_context=ex["shared_context"])
    assert fed_fail["primary_proof"]["conclusion"]["sale_leaseback_outcome"]["effective_status"] == "FAILED_SALE_FINANCING"
    assert len(fed_fail["handoff_trace"]) == 0


# ---------------------------------------------------------------------------
# 6. B006 Partial Termination Conformance & Cycle/Depth Guard Rejections
# ---------------------------------------------------------------------------


def test_b006_partial_termination_conformance_proof() -> None:
    ex = json.loads(
        (ASC842_EXAMPLES_DIR / "lessee_modification_partial_termination.json").read_text(encoding="utf-8")
    )
    cert = compile_proof(ex["input"], topic="asc842", shared_context=ex["shared_context"])
    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    assert cert["completeness_ledger"]["unaccounted_nodes"] == 0
    mod_out = cert["conclusion"]["modification_outcome"]
    assert mod_out["effective_status"] == "PARTIAL_TERMINATION_GAIN_LOSS"
    assert mod_out["partial_termination_rou_reduction_usd"] == 192000.0
    assert verify_proof(cert, ex["input"], topic="asc842", shared_context=ex["shared_context"]).valid is True


def test_handoff_guard_blocks_cycles_and_depth_exceeded() -> None:
    cyclic_env = {
        "handoff_id": "HO-CYCLE-01",
        "handoff_type": "SUBROUTINE_DELEGATION",
        "authority_pointer": "ASC 842-10-15-38",
        "caller_topic": "ASC_842",
        "caller_node_id": "ASC842-G002",
        "callee_topic": "ASC_606",
        "callee_port": "allocate_lessor_components_ssp",
        "unit_of_account_id": "LSE-01",
        "call_stack": [
            {"topic": "ASC_842", "port": "pipeline.decision", "unit_of_account_id": "LSE-01"},
            {"topic": "ASC_606", "port": "allocate_lessor_components_ssp", "unit_of_account_id": "LSE-01"},
        ],
        "call_depth": 2,
        "max_call_depth": 3,
        "context_overrides": {},
        "payload_sha256": canonical_sha256({}),
    }
    res_cyc = validate_handoff_envelope(cyclic_env)
    assert res_cyc.valid is False
    assert res_cyc.error_code == "CYCLE_DETECTED_ERROR"

    deep_env = copy.deepcopy(cyclic_env)
    deep_env["call_depth"] = 4
    res_deep = validate_handoff_envelope(deep_env)
    assert res_deep.valid is False
    assert res_deep.error_code == "MAX_DEPTH_EXCEEDED_ERROR"
