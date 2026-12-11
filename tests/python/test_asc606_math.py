"""Sprint 2 unit tests for Python Decimal math engine, Step 3/4 schema extension, and IP cleanliness."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc606_math import (
    compute_discount_subset_allocation,
    compute_modification_catch_up,
    compute_prospective_blended_rate,
    compute_relative_ssp_allocation,
    compute_residual_allocation,
    compute_variable_consideration,
)
from open_gaap_rules.verifiers.ip_linter import FORBIDDEN_METADATA_TEXT_FIELDS, lint_paths, main as ip_linter_main

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_CORE_SCHEMA_PATH = REPO_ROOT / "schemas" / "asc606_contract_core.schema.json"
DATA_DIR = REPO_ROOT / "data"
REGISTRY_PATH = DATA_DIR / "asc_active_registry.json"


# ---------------------------------------------------------------------------
# Relative SSP Allocation & Penny Reconciliation Tests
# ---------------------------------------------------------------------------


def test_relative_ssp_allocation_ugly_repeating_thirds_exact_tie_out() -> None:
    allocated = compute_relative_ssp_allocation(
        "100000.00",
        {"PO-A": "50000.00", "PO-B": "50000.00", "PO-C": "50000.00"},
    )
    assert allocated == {
        "PO-A": Decimal("33333.34"),
        "PO-B": Decimal("33333.33"),
        "PO-C": Decimal("33333.33"),
    }
    assert sum(allocated.values(), Decimal("0.00")) == Decimal("100000.00")


def test_relative_ssp_allocation_sevenths_and_asymmetric_pennies() -> None:
    ssps = {f"PO-{i}": "100.00" for i in range(1, 8)}
    allocated = compute_relative_ssp_allocation("100.00", ssps)
    assert sum(allocated.values(), Decimal("0.00")) == Decimal("100.00")
    assert all(val in {Decimal("14.28"), Decimal("14.29")} for val in allocated.values())

    asymmetric = compute_relative_ssp_allocation(
        "99999.99",
        {"A": "17333.33", "B": "41111.11", "C": "29555.56"},
    )
    assert sum(asymmetric.values(), Decimal("0.00")) == Decimal("99999.99")


def test_math_engine_strictly_rejects_raw_floats_and_bools() -> None:
    with pytest.raises(TypeError):
        compute_relative_ssp_allocation(100000.0, {"A": "50000"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compute_relative_ssp_allocation("100000.00", {"A": 50000.5})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        compute_variable_consideration(
            [{"amount": "1000", "probability": 1.0}],  # type: ignore[dict-item]
            "EXPECTED_VALUE",
        )


# ---------------------------------------------------------------------------
# Variable Consideration Tests
# ---------------------------------------------------------------------------


def test_variable_consideration_expected_value_and_most_likely_amount() -> None:
    scenarios = [
        {"amount": "100000.00", "probability": "0.60"},
        {"amount": "75000.00", "probability": "0.30"},
        {"amount": "0.00", "probability": "0.10"},
    ]
    assert compute_variable_consideration(scenarios, "EXPECTED_VALUE") == Decimal("82500.00")
    assert compute_variable_consideration(scenarios, "MOST_LIKELY_AMOUNT") == Decimal("100000.00")


def test_variable_consideration_rejects_invalid_probability_sum_and_exact_ties() -> None:
    bad_sum = [
        {"amount": "50000", "probability": "0.60"},
        {"amount": "20000", "probability": "0.35"},
    ]
    with pytest.raises(ValueError, match="sum to exactly 1"):
        compute_variable_consideration(bad_sum, "EXPECTED_VALUE")

    tied = [
        {"amount": "50000", "probability": "0.50"},
        {"amount": "20000", "probability": "0.50"},
    ]
    with pytest.raises(ValueError, match="tied"):
        compute_variable_consideration(tied, "MOST_LIKELY_AMOUNT")


# ---------------------------------------------------------------------------
# Residual & Discount Subset Allocation Tests
# ---------------------------------------------------------------------------


def test_residual_allocation_valid_ineligible_and_negative_rejection() -> None:
    valid = compute_residual_allocation(
        "120000.00",
        {"PO-A": "50000.00", "PO-B": "40000.00"},
        "PO-C",
        residual_eligible=True,
    )
    assert valid == {
        "PO-A": Decimal("50000.00"),
        "PO-B": Decimal("40000.00"),
        "PO-C": Decimal("30000.00"),
    }
    assert sum(valid.values(), Decimal("0.00")) == Decimal("120000.00")

    with pytest.raises(ValueError, match="prohibited"):
        compute_residual_allocation(
            "120000.00",
            {"PO-A": "50000.00"},
            "PO-B",
            residual_eligible=False,
        )

    with pytest.raises(ValueError, match="negative"):
        compute_residual_allocation(
            "80000.00",
            {"PO-A": "50000.00", "PO-B": "40000.00"},
            "PO-C",
            residual_eligible=True,
        )


def test_discount_subset_allocation_32_37_exact_tie_out() -> None:
    # Classic ASC 606 Example 34 pattern: A=40, B=55, C=45 (total SSP 140), TP=100 (discount 40)
    # B & C regularly sold together for 60 (discount 40) -> allocate entire 40 discount to B & C.
    allocated = compute_discount_subset_allocation(
        "100.00",
        {"A": "40.00", "B": "55.00", "C": "45.00"},
        ["B", "C"],
        qualifies_32_37=True,
    )
    assert allocated == {
        "A": Decimal("40.00"),
        "B": Decimal("33.00"),
        "C": Decimal("27.00"),
    }
    assert sum(allocated.values(), Decimal("0.00")) == Decimal("100.00")

    with pytest.raises(ValueError, match="32-37"):
        compute_discount_subset_allocation(
            "100.00",
            {"A": "40.00", "B": "55.00", "C": "45.00"},
            ["B", "C"],
            qualifies_32_37=False,
        )


# ---------------------------------------------------------------------------
# Modification Blended Rate & Cumulative Catch-Up Tests
# ---------------------------------------------------------------------------


def test_prospective_blended_rate_and_cumulative_catch_up_tie_outs() -> None:
    # 25-13(a): 40 remaining units @ $100 ($4,000) + 30 new units @ $80 ($2,400) = $6,400 / 70
    blended = compute_prospective_blended_rate("4000.00", "2400.00", 40, 30)
    assert blended.total_remaining_consideration_usd == Decimal("6400.00")
    assert blended.total_remaining_units == Decimal("70")
    assert blended.blended_unit_rate_exact_4dp == Decimal("91.4286")
    assert blended.blended_unit_rate_usd == Decimal("91.43")

    # 25-13(b): Updated TP $1,150,000, updated 60% complete => $690,000 cumulative vs $600,000 prior
    catchup_pos = compute_modification_catch_up("1150000.00", "0.60", "600000.00")
    assert catchup_pos.cumulative_revenue_to_date_usd == Decimal("690000.00")
    assert catchup_pos.catch_up_adjustment_usd == Decimal("90000.00")

    # Negative catch-up when scope expands and percent-complete drops
    catchup_neg = compute_modification_catch_up("1200000.00", "0.45", "600000.00")
    assert catchup_neg.cumulative_revenue_to_date_usd == Decimal("540000.00")
    assert catchup_neg.catch_up_adjustment_usd == Decimal("-60000.00")


# ---------------------------------------------------------------------------
# Sprint 2 Schema & Registry IP Cleanliness Checks
# ---------------------------------------------------------------------------


def test_contract_core_schema_accepts_step3_and_step4_extensions() -> None:
    schema = json.loads(CONTRACT_CORE_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    fixture = {
        "case_id": "CASE-SPRINT2-001",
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
                    "stated_duration_months": 12,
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
            "promised_items": [],
            "pricing_terms": {
                "payment_currency": "USD",
                "has_variable_consideration": True,
                "has_significant_financing_terms": True,
                "consideration_payable_to_customer": False,
                "fixed_consideration_usd": 100000,
                "sales_taxes_collected_from_customer": True,
                "proposed_sales_tax_treatment": "EXCLUDE_FROM_TP",
                "proposed_financing_treatment": "APPLY_1YR_EXPEDIENT",
                "variable_consideration_items": [
                    {
                        "vc_id": "VC-1",
                        "description": "Volume rebate",
                        "vc_type": "VOLUME_REBATE",
                        "outcome_structure": "CONTINUOUS_OR_MANY_OUTCOMES",
                        "volatility_and_external_factors_high": False,
                        "limited_predictive_experience": False,
                        "broad_range_of_possible_amounts": False,
                        "long_resolution_period": False,
                        "constrained_amount_deterministically_zero": False,
                    }
                ],
                "financing_component_terms": {
                    "months_between_transfer_and_payment": 9,
                    "payment_timing_reason": "EXPLICIT_FINANCING_BENEFIT",
                    "stated_interest_rate_differs_materially_from_market": True,
                },
            },
            "allocation_terms": {
                "ssp_observations": [
                    {
                        "item_id": "PO-A",
                        "has_observable_standalone_sales": True,
                        "observable_ssp_usd": 60000,
                        "standalone_price_variability": "NARROW_CORRIDOR",
                        "proposed_estimation_method": "OBSERVABLE_SSP",
                    }
                ],
                "bundle_discount_terms": {
                    "has_bundle_discount": False,
                    "regularly_sells_each_distinct_item_standalone": True,
                    "regularly_sells_subset_at_discount": False,
                    "subset_item_ids": [],
                    "discount_substantially_same_as_standalone_subset_discount": "NOT_APPLICABLE",
                },
                "variable_allocation_terms": {
                    "has_variable_consideration_to_allocate": False,
                    "variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
                    "target_item_ids": [],
                    "allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
                },
            },
        },
        "evidence_map": [
            {
                "fact_path": "/facts/pricing_terms/fixed_consideration_usd",
                "source_doc_id": "MSA-2026-02",
                "section_or_page": "Schedule A",
                "verbatim_quote": "Fixed fee shall be $100,000 payable within nine months.",
            }
        ],
        "computed": {
            "total_contract_price_usd": 100000,
            "nonrefundable_cash_received_usd": 0,
            "termination_penalty_usd": 0,
            "termination_penalty_pct_of_remaining": 0,
            "computed_variable_consideration_usd": 82500,
            "computed_transaction_price_usd": 182500,
            "computed_ssp_allocations": {"PO-A": 182500},
        },
        "resolved_judgments": {},
    }
    validator.validate(fixture)


def test_sprint2_registry_and_policy_pass_ip_linter() -> None:
    assert lint_paths([DATA_DIR]) == []
    assert ip_linter_main([str(DATA_DIR)]) == 0

    payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    records = payload["asc_active_registry"]["records"]
    active_codes = {r["standard_code"] for r in records if r["status"] == "ACTIVE"}

    required_32 = {
        "ASC 606-10-32-2",
        "ASC 606-10-32-2A",
        "ASC 606-10-32-8",
        "ASC 606-10-32-11",
        "ASC 606-10-32-12",
        "ASC 606-10-32-15",
        "ASC 606-10-32-17",
        "ASC 606-10-32-18",
        "ASC 606-10-32-21",
        "ASC 606-10-32-25",
        "ASC 606-10-32-28",
        "ASC 606-10-32-32",
        "ASC 606-10-32-34(c)",
        "ASC 606-10-32-37",
        "ASC 606-10-32-40",
        "ASC 606-10-32-41",
    }
    assert required_32 <= active_codes
    for rec in records:
        assert rec["ip_provenance"] == "METADATA_POINTER_ONLY"
        assert set(rec.keys()).isdisjoint(FORBIDDEN_METADATA_TEXT_FIELDS)
