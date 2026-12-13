"""End-to-end tests for Wave A2 ProofCertificate compiler, counterfactual sensitivity, and verifier."""

from __future__ import annotations

import copy
import json

from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs import compile_proof, verify_proof
from open_gaap_rules.verifiers.ip_linter import lint_document

PATHS = get_engine_paths()
EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance"


def _load_ex01_input() -> dict:
    ex01 = json.loads((EXAMPLES_DIR / "ex01_saas_pcs_baseline.json").read_text(encoding="utf-8"))
    return ex01["input"]


def test_proof_deterministic_saas_baseline_complete_317_of_317_and_verified() -> None:
    raw = _load_ex01_input()
    cert = compile_proof(raw)

    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    assert cert["ip_provenance"] == "ORIGINAL_CPA_AUTHORED"
    assert lint_document(cert) == []

    ledger = cert["completeness_ledger"]
    assert ledger["total_active_nodes"] == 320
    assert ledger["unaccounted_nodes"] == 0
    assert ledger["unresolved_blocking"] == 0
    assert ledger["evaluated_deterministic"] > 0
    assert ledger["explicitly_pruned"] > 0
    assert "ASC606-G017" in ledger["explicitly_pruned_ids"]  # Non-IP contract pruned IP gate
    assert cert["judgment_sensitivity"] == []

    ver = verify_proof(cert, raw)
    assert ver.valid is True, ver.errors
    assert "CRYPTOGRAPHIC_PROVENANCE" in ver.checks_passed
    assert "INDEPENDENT_REPLAY" in ver.checks_passed
    assert "CLOSED_WORLD_COMPLETENESS" in ver.checks_passed


def test_proof_load_bearing_principal_agent_judgment_flips_conclusion() -> None:
    raw = copy.deepcopy(_load_ex01_input())
    # Turn SAAS-1 into a mixed-indicator third-party resale requiring Pass-2 P/A judgment
    item0 = raw["facts"]["promised_items"][0]
    item0["involves_third_party_supplier"] = True
    item0["principal_agent"] = {
        "entity_is_sole_contracting_party": True,
        "third_party_controls_core_fulfillment": "UNCLEAR",
        "third_party_hosts_and_operates_infrastructure": "YES",
        "entity_can_direct_third_party_without_customer_consent": "UNCLEAR",
        "entity_owns_tier1_sla_remediation": "YES",
        "entity_holds_pre_sale_inventory_risk": False,
        "pass_through_refund_on_cancellation": False,
        "entity_has_pricing_discretion": True,
        "entity_bears_customer_credit_risk": True,
        "entity_can_unilaterally_substitute_supplier": False,
        "proposed_role": None,
        "proposed_relies_on_credit_risk": False,
        "proposed_uses_indicator_counting_only": False,
    }
    rj = {
        "principal_agent_items": {
            "SAAS-1": {
                "verdict": "AGENT_NET",
                "memo_id": "MEMO-PA-001",
                "verified_gates_passed": True,
            }
        }
    }
    gate_certs = {"principal_agent_items:SAAS-1": {"verified_gates_passed": True}}
    cert = compile_proof(raw, resolved_judgments=rj, gate_certs=gate_certs)

    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    assert cert["conclusion"]["principal_agent_outcomes"]["SAAS-1"] == "AGENT_NET"
    assert "ASC606-H006" in cert["completeness_ledger"]["evaluated_judgment_ids"]

    assert len(cert["judgment_sensitivity"]) == 1
    sens = cert["judgment_sensitivity"][0]
    assert sens["node_id"] == "ASC606-H006"
    assert sens["impact"] == "LOAD_BEARING"
    assert any(
        cf["flipped_to"] == "PRINCIPAL_GROSS"
        and cf["decision_changed"] is True
        and "principal_agent_outcomes" in cf["conclusion_delta"]
        for cf in sens["counterfactuals"]
    )

    ver = verify_proof(cert, raw, gate_certs=gate_certs)
    assert ver.valid is True, ver.errors


def test_proof_moot_judgment_when_deterministic_25_27a_dominates() -> None:
    raw = copy.deepcopy(_load_ex01_input())
    # SAAS-1 already satisfies 25-27(a) deterministically (simultaneously receives & consumes = YES),
    # so supplying an extraneous Pass-2 step5_items override does NOT change OPA's deterministic verdict.
    rj = {
        "step5_items": {
            "SAAS-1": {
                "verdict": "OVER_TIME_25_27C",
                "memo_id": "MEMO-MOOT-001",
                "verified_gates_passed": True,
            }
        }
    }
    cert = compile_proof(raw, resolved_judgments=rj)

    assert cert["proof_status"] == "PROOF_VALID_COMPLETE"
    assert cert["conclusion"]["item_recognition_outcomes"]["SAAS-1"] == "OVER_TIME_25_27A"
    assert len(cert["judgment_sensitivity"]) == 1
    sens = cert["judgment_sensitivity"][0]
    assert sens["node_id"] == "ASC606-H023"
    assert sens["impact"] == "MOOT"
    assert all(cf["decision_changed"] is False for cf in sens["counterfactuals"])
    assert "ASC606-G016" in sens["dominating_node_ids"]

    ver = verify_proof(cert, raw)
    assert ver.valid is True, ver.errors


def test_proof_blocking_ambiguity_returns_incomplete_blocked_with_zero_unaccounted() -> None:
    raw = copy.deepcopy(_load_ex01_input())
    raw["facts"]["contract_terms"]["collectibility"]["customer_credit_tier"] = "MIXED_OR_UNVERIFIED"

    cert = compile_proof(raw)
    assert cert["proof_status"] == "PROOF_INCOMPLETE_BLOCKED"
    ledger = cert["completeness_ledger"]
    assert ledger["total_active_nodes"] == 320
    assert ledger["unaccounted_nodes"] == 0
    assert ledger["unresolved_blocking"] > 0
    assert "ASC606-H008" in ledger["unresolved_blocking_ids"]

    ver = verify_proof(cert, raw)
    assert ver.valid is True, ver.errors


def test_verify_proof_detects_fact_tampering_and_conclusion_tampering() -> None:
    raw = _load_ex01_input()
    cert = compile_proof(raw)

    # 1. Tamper with raw input facts
    tampered_facts = copy.deepcopy(raw)
    tampered_facts["facts"]["pricing_terms"]["fixed_consideration_usd"] = 999999
    ver_facts = verify_proof(cert, tampered_facts)
    assert ver_facts.valid is False
    assert any("input_facts_sha256" in e for e in ver_facts.errors)

    # 2. Tamper with conclusion field inside certificate
    tampered_cert = copy.deepcopy(cert)
    tampered_cert["conclusion"]["cost_treatment"] = "CAPITALIZE_AND_AMORTIZE"
    ver_cert = verify_proof(tampered_cert, raw)
    assert ver_cert.valid is False
    assert any("certificate_sha256" in e for e in ver_cert.errors)
    assert any("REPLAY_DIVERGENCE" in e for e in ver_cert.errors)
