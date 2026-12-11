"""Sprint 1A verification tests for Layer 1 JSON Schema and IP Provenance Linter."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.verifiers.ip_linter import (
    FORBIDDEN_METADATA_TEXT_FIELDS,
    lint_document,
    lint_file,
    lint_paths,
    lint_record,
    main as ip_linter_main,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "schemas" / "asc606_mod_primitives.schema.json"
DATA_DIR = REPO_ROOT / "data"
POLICY_PATH = DATA_DIR / "company_policy.json"
REGISTRY_PATH = DATA_DIR / "asc_active_registry.json"


def _sample_valid_fixture() -> dict:
    return {
        "case_id": "CASE-606-MOD-001",
        "as_of_date": "2026-06-30",
        "reporting_framework": "US_GAAP",
        "entity_type": "PBE",
        "facts": {
            "existing_formula": {
                "triggered_by_existing_contract_clause": False,
                "pricing_formula_specified_in_original_contract": False,
                "exercise_adds_uncontemplated_scope_or_terms": True,
                "clause_type": "RENEGOTIATED_AMENDMENT",
                "requires_mutual_renegotiation": True,
            },
            "enforceability": {
                "approval_form": "EXECUTED_WRITTEN_AMENDMENT",
                "parties_have_approved_scope_change": True,
                "parties_have_approved_price_change": True,
                "customary_business_practice_history": False,
                "legal_enforceability_disputed": False,
                "price_determination_status": "FIXED_IN_AMENDMENT",
            },
            "pricing": {
                "mechanism": "OBSERVABLE_CATALOG_SSP",
                "discount_rationale": "NONE",
                "price_change_is_zero": False,
            },
            "modification_scope": {
                "adds_goods_or_services": True,
                "modifies_remaining_goods_or_services": False,
                "existing_performance_obligations_partially_satisfied": True,
                "remaining_obligations": [
                    {
                        "obligation_id": "OB-ADD-01",
                        "description": "Standalone reporting module license",
                        "is_added_by_modification": True,
                        "sold_standalone_in_catalog": True,
                        "customer_can_benefit_with_readily_available_resources": True,
                        "requires_significant_integration_service": False,
                        "significantly_modifies_or_customizes_existing_items": False,
                        "highly_interdependent_or_interrelated": False,
                        "part_of_single_series_under_25_14b": False,
                    }
                ],
            },
            "proposed_treatment_code": "NONE",
        },
        "evidence_map": [
            {
                "fact_path": "/facts/enforceability/approval_form",
                "source_doc_id": "AMD-2026-01",
                "section_or_page": "Signature Block, p. 4",
                "verbatim_quote": "Signed by CFO (Vendor) and VP Procurement (Customer) on June 30, 2026.",
            }
        ],
        "computed": {
            "incremental_price_usd": 80000,
            "incremental_ssp_usd": 82000,
            "ssp_variance_pct": -2.44,
            "estimated_catchup_impact_usd": 0,
            "cumulative_contract_value_usd": 580000,
        },
        "resolved_judgments": {},
    }


@pytest.fixture(scope="module")
def mod_validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


# ---------------------------------------------------------------------------
# JSON Schema Draft 2020-12 Tests
# ---------------------------------------------------------------------------


def test_schema_accepts_valid_pass1_fixture(mod_validator: Draft202012Validator) -> None:
    fixture = _sample_valid_fixture()
    mod_validator.validate(fixture)


def test_schema_accepts_valid_pass2_resolved_fixture(
    mod_validator: Draft202012Validator,
) -> None:
    fixture = _sample_valid_fixture()
    fixture["facts"]["pricing"]["mechanism"] = "CUSTOM_DISCOUNTED_BUNDLE"
    fixture["facts"]["pricing"]["discount_rationale"] = "UNDOCUMENTED_OR_MIXED"
    fixture["resolved_judgments"] = {
        "pricing": {
            "verdict": "REFLECTS_SSP",
            "verified_gates_passed": True,
            "memo_ref": "IRAC-MEMO-2026-01",
            "verifier_run_id": "VER-001",
        }
    }
    mod_validator.validate(fixture)


@pytest.mark.parametrize(
    ("section", "derived_key"),
    [
        ("enforceability", "price_is_determined"),
        ("pricing", "reflects_ssp"),
        ("modification_scope", "is_distinct"),
    ],
)
def test_schema_rejects_derived_gaap_booleans_in_facts(
    mod_validator: Draft202012Validator,
    section: str,
    derived_key: str,
) -> None:
    fixture = copy.deepcopy(_sample_valid_fixture())
    fixture["facts"][section][derived_key] = True
    with pytest.raises(ValidationError):
        mod_validator.validate(fixture)


def test_schema_rejects_malformed_evidence_json_pointer(
    mod_validator: Draft202012Validator,
) -> None:
    fixture = copy.deepcopy(_sample_valid_fixture())
    fixture["evidence_map"][0]["fact_path"] = "facts.enforceability.approval_form"
    with pytest.raises(ValidationError):
        mod_validator.validate(fixture)


def test_schema_rejects_empty_evidence_map(mod_validator: Draft202012Validator) -> None:
    fixture = copy.deepcopy(_sample_valid_fixture())
    fixture["evidence_map"] = []
    with pytest.raises(ValidationError):
        mod_validator.validate(fixture)


def test_schema_rejects_invalid_resolved_judgment_verdict(
    mod_validator: Draft202012Validator,
) -> None:
    fixture = copy.deepcopy(_sample_valid_fixture())
    fixture["resolved_judgments"] = {
        "pricing": {
            "verdict": "SUPPORTS_PREFERRED",
            "verified_gates_passed": True,
        }
    }
    with pytest.raises(ValidationError):
        mod_validator.validate(fixture)


# ---------------------------------------------------------------------------
# Seed Data & IP Provenance Linter Tests
# ---------------------------------------------------------------------------


def test_seed_data_files_pass_ip_linter() -> None:
    assert lint_file(POLICY_PATH) == []
    assert lint_file(REGISTRY_PATH) == []
    assert lint_paths([DATA_DIR]) == []
    assert ip_linter_main([str(DATA_DIR)]) == 0


def test_asc_active_registry_has_active_606_and_superseded_605_bare_pointers() -> None:
    payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    registry = payload["asc_active_registry"]
    assert registry["ip_provenance"] == "METADATA_POINTER_ONLY"

    records = registry["records"]
    active_606 = {
        r["standard_code"]
        for r in records
        if r["topic"] == "606" and r["status"] == "ACTIVE"
    }
    superseded_605 = {
        r["standard_code"]
        for r in records
        if r["topic"] == "605" and r["status"] == "SUPERSEDED"
    }

    assert {"ASC 606-10-25-10", "ASC 606-10-25-12(b)", "ASC 606-10-25-13(b)"} <= active_606
    assert {"ASC 605-10-25-1", "ASC 605-45-45-19"} <= superseded_605

    for record in records:
        assert record["ip_provenance"] == "METADATA_POINTER_ONLY"
        assert set(record.keys()).isdisjoint(FORBIDDEN_METADATA_TEXT_FIELDS)


@pytest.mark.parametrize(
    "forbidden_field",
    ["verbatim_text", "excerpt", "distilled_summary", "full_text", "paraphrase"],
)
def test_ip_linter_rejects_metadata_pointer_only_with_text_excerpt(
    forbidden_field: str,
) -> None:
    dirty_record = {
        "standard_code": "ASC 606-10-25-12",
        "status": "ACTIVE",
        "ip_provenance": "METADATA_POINTER_ONLY",
        forbidden_field: "Simulated unauthorized text excerpt.",
    }
    violations = lint_record(dirty_record)
    assert len(violations) == 1
    assert violations[0].code == "METADATA_POINTER_PROSE_FORBIDDEN"
    assert forbidden_field in violations[0].path


def test_ip_linter_rejects_nested_dirty_registry_record(tmp_path: Path) -> None:
    dirty_registry = {
        "asc_active_registry": {
            "ip_provenance": "METADATA_POINTER_ONLY",
            "records": [
                {
                    "standard_code": "ASC 606-10-25-10",
                    "ip_provenance": "METADATA_POINTER_ONLY",
                    "distilled_summary": "Unauthorized summary text.",
                }
            ],
        }
    }
    target = tmp_path / "dirty_registry.json"
    target.write_text(json.dumps(dirty_registry), encoding="utf-8")

    violations = lint_file(target)
    assert len(violations) == 1
    assert violations[0].code == "METADATA_POINTER_PROSE_FORBIDDEN"
    assert ip_linter_main([str(target)]) == 1


def test_ip_linter_allows_public_domain_and_original_cpa_prose() -> None:
    sec_speech = {
        "document_id": "SEC-OCA-2025-01",
        "ip_provenance": "PUBLIC_DOMAIN_US_GOV",
        "verbatim_text": "Public-domain U.S. government speech excerpt.",
    }
    synthetic_policy = {
        "policy_id": "POL-SYNTH-01",
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "excerpt": "Original synthetic internal policy wording.",
    }
    assert lint_document(sec_speech) == []
    assert lint_document(synthetic_policy) == []


def test_ip_linter_rejects_missing_or_invalid_ip_provenance() -> None:
    missing = {"standard_code": "ASC 606-10-25-10"}
    invalid = {"standard_code": "ASC 606-10-25-10", "ip_provenance": "SCRAPED_WEB"}

    missing_violations = lint_record(missing)
    invalid_violations = lint_record(invalid)

    assert len(missing_violations) == 1
    assert missing_violations[0].code == "MISSING_IP_PROVENANCE"
    assert len(invalid_violations) == 1
    assert invalid_violations[0].code == "INVALID_IP_PROVENANCE"


def test_ip_linter_commercial_license_allows_text_ref_only() -> None:
    clean_adapter = {
        "standard_code": "ASC 606-10-25-10",
        "ip_provenance": "COMMERCIAL_LICENSE_BOUND",
        "text_ref": "enterprise://fasb-licensed-store/606-10-25-10",
    }
    dirty_adapter = {
        "standard_code": "ASC 606-10-25-10",
        "ip_provenance": "COMMERCIAL_LICENSE_BOUND",
        "verbatim_text": "Should never be committed inline in repo.",
    }
    assert lint_record(clean_adapter) == []
    violations = lint_record(dirty_adapter)
    assert len(violations) == 1
    assert violations[0].code == "COMMERCIAL_LICENSE_INLINE_TEXT_FORBIDDEN"
