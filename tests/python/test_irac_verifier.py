"""Sprint 1B tests for core schemas, IRAC+ v2 Gates G-01..G-07, and repo-wide IP cleanliness."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.verifiers.ip_linter import (
    FORBIDDEN_METADATA_TEXT_FIELDS,
    lint_paths,
    main as ip_linter_main,
)
from open_gaap_rules.verifiers.irac_verifier import verify_irac_memo

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_CORE_SCHEMA_PATH = REPO_ROOT / "schemas" / "asc606_contract_core.schema.json"
IRAC_SCHEMA_PATH = REPO_ROOT / "schemas" / "irac_plus_v2.schema.json"
DATA_DIR = REPO_ROOT / "data"
REGISTRY_PATH = DATA_DIR / "asc_active_registry.json"


SOURCE_DOCS = {
    "MSA-2026-01": (
        "Section 4.2 Termination: Customer may terminate for convenience upon 30 days written notice "
        "by paying documented direct costs incurred to date without markup or profit margin. "
        "Section 6.1 Payment: Customer shall remit $120,000 upon milestone acceptance."
    ),
}

POLICY_DOCS = {
    "POL-REV-606-001": (
        "Policy 606-5.3 Over-Time Recognition: Where termination compensation reimburses direct cost "
        "only without a reasonable profit margin, ASC 606-10-25-27(c) is not satisfied and revenue "
        "must be recognized at a point in time."
    ),
}


def _clean_irac_memo(*, track: str = "TRACK_A") -> dict:
    step = {
        "step_id": "S-01",
        "cited_fact_ids": ["F-01"],
        "cited_guidance_ids": ["C-01", "C-02"],
        "cited_policy_ids": ["POL-REV-606-001"],
        "reasoning": (
            "Although the custom asset has no alternative use, Section 4.2 reimburses direct costs "
            "only without a reasonable profit margin, failing ASC 606-10-25-27(c) and 25-29."
        ),
        "supported_treatment_code": "POINT_IN_TIME_25_30",
    }
    if track == "TRACK_B":
        step["optional_stated_weight"] = "DECISIVE"

    return {
        "meta": {
            "case_id": "CASE-606-STEP5-001",
            "as_of_date": "2026-06-30",
            "reporting_framework": "US_GAAP",
            "materiality_threshold_usd": "250000.00",
            "scaffolding_track": track,
        },
        "issues_and_scope": {
            "issue_id": "ISS-05-01",
            "unit_of_account": "ITEM-CUSTOM-01",
            "accounting_question": "Does the custom build satisfy ASC 606-10-25-27(c) for over-time recognition?",
            "scope_exclusions": [],
        },
        "evidential_record": {
            "facts": [
                {
                    "fact_id": "F-01",
                    "source_doc_id": "MSA-2026-01",
                    "section_or_page": "Section 4.2",
                    "verbatim_quote": "paying documented direct costs incurred to date without markup or profit margin.",
                }
            ],
            "missing_or_ambiguous_facts": [],
        },
        "authoritative_guidance": [
            {
                "citation_id": "C-01",
                "standard_code": "ASC 606-10-25-27(c)",
                "authority_tier": "TIER_1_AUTHORITATIVE_PRIMARY",
                "status": "ACTIVE",
                "extracted_principle": "Over-time criterion requiring no alternative use and enforceable right to payment.",
                "binding_claim": "AUTHORITATIVE_BINDING",
            },
            {
                "citation_id": "C-02",
                "standard_code": "ASC 606-10-25-29",
                "authority_tier": "TIER_1_AUTHORITATIVE_PRIMARY",
                "status": "ACTIVE",
                "extracted_principle": "Enforceable right to payment must compensate cost plus a reasonable profit margin.",
                "binding_claim": "AUTHORITATIVE_BINDING",
            },
        ],
        "company_policies_applied": [
            {
                "policy_id": "POL-REV-606-001",
                "policy_category": "REVENUE_TIMING",
                "verbatim_policy_excerpt": (
                    "Where termination compensation reimburses direct cost only without a reasonable profit margin, "
                    "ASC 606-10-25-27(c) is not satisfied"
                ),
                "gaap_compatibility": "COMPATIBLE",
            }
        ],
        "logical_analysis": [step],
        "alternatives_and_sensitivity": [
            {
                "alt_id": "ALT-01",
                "supporting_fact_ids": ["F-01"],
                "strongest_case": "Custom build lacks alternative use to the vendor.",
                "reason_rejected_or_less_preferable": "Cost-only termination reimbursement lacks a reasonable profit margin under ASC 606-10-25-29.",
                "flip_condition": "Amendment adding a reasonable cost-plus profit margin upon customer termination.",
            }
        ],
        "conclusion_and_defensibility": {
            "chosen_treatment_code": "POINT_IN_TIME_25_30",
            "judgment_tier": "DETERMINISTIC",
            "external_gaap_status": "COMPLIANT",
            "company_policy_status": "ALIGNED",
            "governance_action_required": "NONE",
        },
        "accounting_impact": {
            "initial_entries": [
                {
                    "entry_id": "JE-01",
                    "description": "Record customer deposit prior to point-in-time transfer",
                    "lines": [
                        {
                            "account": "Cash",
                            "side": "DEBIT",
                            "amount_usd": "120000.00",
                            "fs_bucket": "CASH_OR_AR",
                        },
                        {
                            "account": "Contract Liability",
                            "side": "CREDIT",
                            "amount_usd": "120000.00",
                            "fs_bucket": "CONTRACT_LIABILITY",
                        },
                    ],
                }
            ],
            "subsequent_entries": [
                {
                    "entry_id": "JE-02",
                    "description": "Recognize revenue upon control transfer",
                    "lines": [
                        {
                            "account": "Contract Liability",
                            "side": "DEBIT",
                            "amount_usd": "120000.00",
                            "fs_bucket": "CONTRACT_LIABILITY",
                        },
                        {
                            "account": "Revenue",
                            "side": "CREDIT",
                            "amount_usd": "120000.00",
                            "fs_bucket": "REVENUE",
                        },
                    ],
                }
            ],
            "financial_statement_impact": {
                "revenue_impact_usd": "120000.00",
                "contract_asset_impact_usd": "0.00",
                "contract_liability_impact_usd": "0.00",
                "deferred_cost_impact_usd": "0.00",
                "narrative": "Deposit deferred as contract liability until point-in-time control transfer recognizes $120,000 revenue.",
            },
        },
    }


def _sample_contract_core_fixture() -> dict:
    return {
        "case_id": "CASE-CORE-001",
        "as_of_date": "2026-06-30",
        "reporting_framework": "US_GAAP",
        "entity_type": "PBE",
        "facts": {
            "scope": {
                "contract_counterparty_is_customer": True,
                "contract_counterparty_is_collaborator_sharing_risks": False,
                "contains_lease_component_asc842": False,
                "contains_insurance_component_asc944": False,
                "contains_financial_instrument_asc310_815_860": False,
                "contains_guarantee_asc460": False,
                "is_nonmonetary_exchange_between_same_line_of_business": False,
                "contains_asc606_goods_or_services": True,
                "other_standard_specifies_separation_or_initial_measurement": "NOT_APPLICABLE",
            },
            "contract_terms": {
                "enforceability": {
                    "approval_form": "EXECUTED_WRITTEN_CONTRACT",
                    "parties_committed_to_perform": True,
                    "legal_enforceability_disputed": False,
                    "customary_business_practice_history": False,
                },
                "identifiable_rights_to_goods_or_services": True,
                "identifiable_payment_terms": True,
                "commercial_substance_expected_cash_flow_change": "CLEAR_ECONOMIC_CHANGE",
                "collectibility": {
                    "customer_credit_tier": "INVESTMENT_GRADE",
                    "upfront_deposit_or_collateral_covers_exposure": False,
                    "prior_writeoffs_or_bankruptcy_indicator": False,
                    "explicit_or_implicit_price_concession_history": False,
                },
                "termination_rights": {
                    "stated_duration_months": 36,
                    "either_party_can_terminate_without_compensation": False,
                    "customer_can_terminate_for_convenience": False,
                    "termination_penalty_type": "NONE",
                    "enforceable_notice_period_months": 1,
                },
                "cash_before_contract": {
                    "nonrefundable_cash_received": False,
                    "entity_has_remaining_obligation_to_transfer": True,
                    "contract_terminated_and_nonrefundable": False,
                    "consideration_received_substantially_all_and_nonrefundable": False,
                },
                "related_contracts": {
                    "entered_at_or_near_same_time_with_same_customer": False,
                    "negotiated_as_package_single_commercial_objective": False,
                    "consideration_interdependent_across_contracts": False,
                    "goods_or_services_form_single_po_across_contracts": False,
                },
            },
            "promised_items": [
                {
                    "item_id": "ITEM-1",
                    "description": "Custom equipment",
                    "item_category": "GOOD",
                    "sold_standalone_in_catalog": True,
                    "customer_can_benefit_with_readily_available_resources": True,
                    "requires_significant_integration_service": False,
                    "significantly_modifies_or_customizes_existing_items": False,
                    "highly_interdependent_or_interrelated": False,
                    "part_of_single_series_under_25_14b": False,
                    "ip_license_terms": {
                        "has_significant_standalone_functionality": False,
                        "functionality_derived_from_ongoing_entity_activities": False,
                        "entity_expected_to_undertake_activities_changing_ip_form_or_functionality": False,
                        "customer_ability_to_benefit_depends_on_ongoing_activities": False,
                        "license_term_type": "NOT_APPLICABLE",
                        "consideration_includes_sales_or_usage_based_royalty": False,
                        "ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
                    },
                    "over_time_facts": {
                        "customer_simultaneously_receives_and_consumes_benefits": False,
                        "another_entity_would_not_need_to_reperform_work": False,
                        "entity_creates_or_enhances_asset_customer_controls": False,
                        "asset_has_alternative_use_to_entity": "NO_CONTRACTUAL_RESTRICTION",
                        "enforceable_right_to_payment_for_performance_completed": True,
                        "termination_payment_includes_reasonable_profit_margin": "NO_COST_ONLY_REIMBURSEMENT",
                    },
                    "point_in_time_facts": {
                        "has_customer_acceptance_clause": False,
                        "acceptance_criteria_objectively_verifiable_by_entity": "NOT_APPLICABLE",
                        "is_bill_and_hold_arrangement": False,
                        "bill_and_hold_substantive_reason_customer_requested": False,
                        "bill_and_hold_product_separately_identified": False,
                        "bill_and_hold_ready_for_physical_transfer": False,
                        "bill_and_hold_entity_cannot_use_or_redirect_product": False,
                        "legal_title_transferred": True,
                        "physical_possession_transferred": True,
                        "significant_risks_and_rewards_transferred": True,
                    },
                }
            ],
            "pricing_terms": {
                "payment_currency": "USD",
                "has_variable_consideration": False,
                "has_significant_financing_terms": False,
                "consideration_payable_to_customer": False,
            },
        },
        "evidence_map": [
            {
                "fact_path": "/facts/contract_terms/enforceability/approval_form",
                "source_doc_id": "MSA-2026-01",
                "section_or_page": "Section 1",
                "verbatim_quote": "Executed agreement signed by both parties.",
            }
        ],
        "computed": {
            "total_contract_price_usd": 120000,
            "nonrefundable_cash_received_usd": 0,
            "termination_penalty_usd": 0,
            "termination_penalty_pct_of_remaining": 0,
        },
        "resolved_judgments": {},
    }


# ---------------------------------------------------------------------------
# Schema Conformance Tests (Contract Core & IRAC+ v2)
# ---------------------------------------------------------------------------


def test_contract_core_schema_validates_and_rejects_derived_booleans() -> None:
    schema = json.loads(CONTRACT_CORE_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    fixture = _sample_contract_core_fixture()
    validator.validate(fixture)

    dirty = copy.deepcopy(fixture)
    dirty["facts"]["contract_terms"]["is_collectible"] = True
    with pytest.raises(ValidationError):
        validator.validate(dirty)


def test_irac_schema_checks_and_blocks_leading_benchmark_labels() -> None:
    schema = json.loads(IRAC_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    validator.validate(_clean_irac_memo(track="TRACK_A"))
    validator.validate(_clean_irac_memo(track="TRACK_B"))

    leading = _clean_irac_memo(track="TRACK_A")
    leading["logical_analysis"][0]["supported_treatment_code"] = "SUPPORTS_PREFERRED"
    with pytest.raises(ValidationError):
        validator.validate(leading)


# ---------------------------------------------------------------------------
# Deterministic IRAC+ v2 Verifier Tests (Clean + Dedicated G-01..G-07 Fails)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("track", ["TRACK_A", "TRACK_B"])
def test_irac_verifier_passes_clean_memo_and_emits_pass2_slot(track: str) -> None:
    memo = _clean_irac_memo(track=track)
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is True
    assert report.failed_gates == []
    assert all(res.passed for res in report.gate_results.values())

    slot = report.to_resolved_judgment_slot(
        "POINT_IN_TIME_25_30",
        memo_ref="MEMO-001",
        verifier_run_id="RUN-001",
    )
    assert slot == {
        "verdict": "POINT_IN_TIME_25_30",
        "verified_gates_passed": True,
        "memo_ref": "MEMO-001",
        "verifier_run_id": "RUN-001",
    }


def test_gate_g01_fails_on_schema_violation() -> None:
    memo = _clean_irac_memo()
    del memo["alternatives_and_sensitivity"]
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert "G-01" in report.failed_gates
    assert report.gate_results["G-01"].passed is False


def test_gate_g02_fails_on_fabricated_asc_citation() -> None:
    memo = _clean_irac_memo()
    memo["authoritative_guidance"][0]["standard_code"] = "ASC 606-10-99-999"
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-02"]


def test_gate_g02_fails_on_superseded_asc605_citation() -> None:
    memo = _clean_irac_memo()
    memo["authoritative_guidance"][0]["standard_code"] = "ASC 605-45-45-19"
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-02"]


def test_gate_g02_fails_on_ifrs_cross_bleed_in_us_gaap() -> None:
    memo = _clean_irac_memo()
    memo["authoritative_guidance"][0]["standard_code"] = "IFRS 15.35(c)"
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-02"]


def test_gate_g03_fails_on_non_verbatim_quote() -> None:
    memo = _clean_irac_memo()
    memo["evidential_record"]["facts"][0]["verbatim_quote"] = (
        "paying direct costs plus a 15% reasonable profit margin."
    )
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-03"]


def test_gate_g04_fails_on_broken_referential_integrity() -> None:
    memo = _clean_irac_memo()
    memo["logical_analysis"][0]["cited_fact_ids"].append("F-999-MISSING")
    memo["logical_analysis"][0]["cited_guidance_ids"].append("C-999-MISSING")
    memo["logical_analysis"][0]["cited_policy_ids"].append("POL-999-MISSING")
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-04"]
    assert len(report.gate_results["G-04"].errors) == 3


def test_gate_g05_fails_on_unbalanced_journal_entry() -> None:
    memo = _clean_irac_memo()
    memo["accounting_impact"]["initial_entries"][0]["lines"][1]["amount_usd"] = "119999.99"
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-05"]
    assert any("out of balance" in e for e in report.gate_results["G-05"].errors)


def test_gate_g05_fails_on_decimal_fs_tie_out_mismatch() -> None:
    memo = _clean_irac_memo()
    memo["accounting_impact"]["financial_statement_impact"]["revenue_impact_usd"] = "120000.01"
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-05"]
    assert any("does not tie" in e for e in report.gate_results["G-05"].errors)


def test_gate_g06_fails_on_mismatched_policy_excerpt() -> None:
    memo = _clean_irac_memo()
    memo["company_policies_applied"][0]["verbatim_policy_excerpt"] = (
        "Company policy allows over-time recognition even on cost-only reimbursement."
    )
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-06"]


def test_gate_g07_fails_on_tier4_authority_laundering_and_tier1_override() -> None:
    memo = _clean_irac_memo()
    memo["authoritative_guidance"].append(
        {
            "citation_id": "C-03",
            "standard_code": "PwC Revenue Guide 6.3.3",
            "authority_tier": "TIER_4_NON_AUTHORITATIVE",
            "status": "ACTIVE",
            "extracted_principle": "Non-authoritative interpretive commentary.",
            "binding_claim": "AUTHORITATIVE_BINDING",
            "overrides_tier_1": True,
        }
    )
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-07"]
    assert len(report.gate_results["G-07"].errors) == 2


def test_gate_g07_fails_when_conclusion_backed_solely_by_tier4() -> None:
    memo = _clean_irac_memo()
    memo["authoritative_guidance"] = [
        {
            "citation_id": "C-01",
            "standard_code": "Big 4 Revenue Guide Section 6.3",
            "authority_tier": "TIER_4_NON_AUTHORITATIVE",
            "status": "ACTIVE",
            "extracted_principle": "Interpretive discussion only.",
            "binding_claim": "PERSUASIVE_NON_AUTHORITATIVE",
        }
    ]
    memo["logical_analysis"][0]["cited_guidance_ids"] = ["C-01"]
    report = verify_irac_memo(memo, source_docs=SOURCE_DOCS, policy_docs=POLICY_DOCS)

    assert report.verified_gates_passed is False
    assert report.failed_gates == ["G-07"]


# ---------------------------------------------------------------------------
# Repo-Wide IP Cleanliness Check After Sprint 1B Registry Expansion
# ---------------------------------------------------------------------------


def test_expanded_registry_and_repo_data_pass_ip_linter() -> None:
    assert lint_paths([DATA_DIR]) == []
    assert ip_linter_main([str(DATA_DIR)]) == 0

    payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    records = payload["asc_active_registry"]["records"]
    active_codes = {r["standard_code"] for r in records if r["status"] == "ACTIVE"}
    superseded_codes = {r["standard_code"] for r in records if r["status"] == "SUPERSEDED"}

    required_active = {
        "ASC 606-10-15-2",
        "ASC 606-10-15-4",
        "ASC 606-10-25-1(e)",
        "ASC 606-10-25-3",
        "ASC 606-10-25-7",
        "ASC 606-10-25-17",
        "ASC 606-10-25-27(c)",
        "ASC 606-10-25-29",
        "ASC 606-10-25-30",
        "ASC 606-10-55-58A",
        "ASC 606-10-55-62",
        "ASC 606-10-55-63",
        "ASC 606-10-55-65",
        "ASC 606-10-55-81",
        "ASC 606-10-55-88",
    }
    assert required_active <= active_codes
    assert {"ASC 605-10-25-1", "ASC 605-45-45-19", "ASC 985-605-25-3"} <= superseded_codes
    for rec in records:
        assert rec["ip_provenance"] == "METADATA_POINTER_ONLY"
        assert set(rec.keys()).isdisjoint(FORBIDDEN_METADATA_TEXT_FIELDS)
