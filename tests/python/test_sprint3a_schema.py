"""Sprint 3A schema conformance and IP cleanliness tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.verifiers.ip_linter import FORBIDDEN_METADATA_TEXT_FIELDS, lint_paths, main as ip_linter_main

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_CORE_SCHEMA_PATH = REPO_ROOT / "schemas" / "asc606_contract_core.schema.json"
DATA_DIR = REPO_ROOT / "data"
REGISTRY_PATH = DATA_DIR / "asc_active_registry.json"


def _sample_sprint3a_fixture() -> dict:
    return {
        "case_id": "CASE-S3A-FULL-001",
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
                    "stated_duration_months": 24,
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
                    "item_id": "CLOUD-PA-1",
                    "description": "Resold cloud security subscription with Tier 1 support",
                    "item_category": "SERVICE",
                    "sold_standalone_in_catalog": True,
                    "customer_can_benefit_with_readily_available_resources": True,
                    "requires_significant_integration_service": False,
                    "significantly_modifies_or_customizes_existing_items": False,
                    "highly_interdependent_or_interrelated": False,
                    "part_of_single_series_under_25_14b": True,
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
                        "customer_simultaneously_receives_and_consumes_benefits": True,
                        "another_entity_would_not_need_to_reperform_work": True,
                        "entity_creates_or_enhances_asset_customer_controls": False,
                        "asset_has_alternative_use_to_entity": "YES",
                        "enforceable_right_to_payment_for_performance_completed": False,
                        "termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
                    },
                    "point_in_time_facts": {
                        "has_customer_acceptance_clause": False,
                        "acceptance_criteria_objectively_verifiable_by_entity": "NOT_APPLICABLE",
                        "is_bill_and_hold_arrangement": False,
                        "bill_and_hold_substantive_reason_customer_requested": False,
                        "bill_and_hold_product_separately_identified": False,
                        "bill_and_hold_ready_for_physical_transfer": False,
                        "bill_and_hold_entity_cannot_use_or_redirect_product": False,
                        "legal_title_transferred": False,
                        "physical_possession_transferred": False,
                        "significant_risks_and_rewards_transferred": False,
                    },
                    "involves_third_party_supplier": True,
                    "principal_agent": {
                        "entity_is_sole_contracting_party": True,
                        "third_party_controls_core_fulfillment": True,
                        "entity_holds_pre_sale_inventory_risk": False,
                        "pass_through_refund_on_cancellation": False,
                        "entity_has_pricing_discretion": True,
                        "entity_bears_customer_credit_risk": True,
                        "entity_can_unilaterally_substitute_supplier": False,
                        "proposed_role": None,
                        "proposed_relies_on_credit_risk": False,
                        "proposed_uses_indicator_counting_only": False,
                    },
                },
                {
                    "item_id": "WAR-1",
                    "description": "1-year standard defect warranty",
                    "item_category": "WARRANTY",
                    "sold_standalone_in_catalog": False,
                    "customer_can_benefit_with_readily_available_resources": False,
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
                        "asset_has_alternative_use_to_entity": "YES",
                        "enforceable_right_to_payment_for_performance_completed": False,
                        "termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
                    },
                    "point_in_time_facts": {
                        "has_customer_acceptance_clause": False,
                        "acceptance_criteria_objectively_verifiable_by_entity": "NOT_APPLICABLE",
                        "is_bill_and_hold_arrangement": False,
                        "bill_and_hold_substantive_reason_customer_requested": False,
                        "bill_and_hold_product_separately_identified": False,
                        "bill_and_hold_ready_for_physical_transfer": False,
                        "bill_and_hold_entity_cannot_use_or_redirect_product": False,
                        "legal_title_transferred": False,
                        "physical_possession_transferred": False,
                        "significant_risks_and_rewards_transferred": False,
                    },
                    "warranty_and_option_terms": {
                        "customer_can_purchase_warranty_separately": False,
                        "warranty_provides_service_beyond_spec_assurance": False,
                        "grants_future_discount_option": False,
                        "option_discount_is_incremental_to_similar_customers": False,
                    },
                },
            ],
            "pricing_terms": {
                "payment_currency": "USD",
                "has_variable_consideration": False,
                "has_significant_financing_terms": False,
                "consideration_payable_to_customer": False,
                "fixed_consideration_usd": 240000,
            },
            "contract_costs": {
                "incremental_acquisition_cost_usd": 14400,
                "would_be_incurred_without_contract": False,
                "amortization_period_months": 24,
                "has_anticipated_renewals": True,
                "renewal_commission_commensurate": False,
                "proposed_cost_treatment": None,
            },
        },
        "evidence_map": [
            {
                "fact_path": "/facts/contract_costs/incremental_acquisition_cost_usd",
                "source_doc_id": "COMM-PLAN-2026",
                "section_or_page": "Section 3.1",
                "verbatim_quote": "Account executive earns 6% incremental commission upon signed contract.",
            }
        ],
        "computed": {
            "total_contract_price_usd": 240000,
            "nonrefundable_cash_received_usd": 0,
            "termination_penalty_usd": 0,
            "termination_penalty_pct_of_remaining": 0,
        },
        "resolved_judgments": {
            "principal_agent_items": {
                "CLOUD-PA-1": {
                    "verdict": "AGENT_NET",
                    "verified_gates_passed": True,
                    "memo_ref": "MEMO-PA-001",
                }
            },
            "asc340_40_costs": {
                "verdict": "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
                "verified_gates_passed": True,
                "memo_ref": "MEMO-COST-001",
            },
        },
    }


def test_sprint3a_schema_validates_and_rejects_derived_conclusions() -> None:
    schema = json.loads(CONTRACT_CORE_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    fixture = _sample_sprint3a_fixture()
    validator.validate(fixture)

    dirty = copy.deepcopy(fixture)
    dirty["facts"]["promised_items"][0]["principal_agent"]["is_principal"] = True
    with pytest.raises(ValidationError):
        validator.validate(dirty)


def test_sprint3a_registry_and_policy_pass_ip_linter() -> None:
    assert lint_paths([DATA_DIR]) == []
    assert ip_linter_main([str(DATA_DIR)]) == 0

    payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    records = payload["asc_active_registry"]["records"]
    active_codes = {r["standard_code"] for r in records if r["status"] == "ACTIVE"}
    superseded_codes = {r["standard_code"] for r in records if r["status"] == "SUPERSEDED"}

    required_active = {
        "ASC 606-10-25-14",
        "ASC 606-10-25-22",
        "ASC 606-10-55-30",
        "ASC 606-10-55-32",
        "ASC 606-10-55-36A",
        "ASC 606-10-55-37",
        "ASC 606-10-55-37A",
        "ASC 606-10-55-39(a)",
        "ASC 606-10-55-39A",
        "ASC 606-10-55-42",
        "ASC 340-40-25-1",
        "ASC 340-40-25-2",
        "ASC 340-40-25-4",
        "ASC 340-40-35-1",
        "ASC 340-40-50-5",
    }
    assert required_active <= active_codes
    assert {"ASC 605-45-45-4", "ASC 605-45-45-12", "ASC 605-45-45-15", "ASC 605-45-45-19"} <= superseded_codes
    for rec in records:
        assert rec["ip_provenance"] == "METADATA_POINTER_ONLY"
        assert set(rec.keys()).isdisjoint(FORBIDDEN_METADATA_TEXT_FIELDS)
