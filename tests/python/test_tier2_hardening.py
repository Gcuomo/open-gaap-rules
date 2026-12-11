"""Engine-scoped Tier 2 hardening tests (Decimal spreads, 100% schema annotations, checklist)."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest

from open_gaap_rules.calculators.asc606_math import (
    compute_commission_rate_spread,
    compute_incremental_option_discount,
)
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.verifiers.evidence_checklist import (
    VALID_DISCOVERY_SOURCES,
    VALID_EPISTEMIC_TIERS,
    build_grouped_checklist,
    extract_schema_leaf_annotations,
    render_checklist_json,
    render_checklist_markdown,
)

PATHS = get_engine_paths()


def test_commission_rate_spread_exact_decimal_and_guardrails() -> None:
    assert compute_commission_rate_spread("0.10", "0.095") == Decimal("0.0050")
    assert compute_commission_rate_spread("0.10", "0.06") == Decimal("0.0400")
    # Renewal >= initial rate floors spread at 0 (fully commensurate)
    assert compute_commission_rate_spread("0.05", "0.08") == Decimal("0.0000")
    assert compute_commission_rate_spread("0.00", "0.00") == Decimal("0.0000")

    with pytest.raises(TypeError, match="float"):
        compute_commission_rate_spread(0.10, "0.08")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="bool"):
        compute_commission_rate_spread(True, "0.08")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        compute_commission_rate_spread("-0.01", "0.05")


def test_incremental_option_discount_exact_decimal_and_guardrails() -> None:
    assert compute_incremental_option_discount("0.05", "0.065") == Decimal("0.0150")
    assert compute_incremental_option_discount("0.05", "0.20") == Decimal("0.1500")
    assert compute_incremental_option_discount("0.15", "0.10") == Decimal("0.0000")

    with pytest.raises(TypeError, match="float"):
        compute_incremental_option_discount("0.05", 0.20)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        compute_incremental_option_discount("0.05", "1.25")


@pytest.mark.parametrize(
    "schema_path",
    [PATHS.contract_core_schema, PATHS.mod_primitives_schema],
    ids=["asc606_contract_core", "asc606_mod_primitives"],
)
def test_100_percent_schema_leaf_annotation_coverage(schema_path) -> None:
    leaves = extract_schema_leaf_annotations(schema_path)
    assert len(leaves) > 0
    missing = [
        f"{leaf.json_path} (tier={leaf.epistemic_tier!r}, source={leaf.discovery_source!r})"
        for leaf in leaves
        if leaf.epistemic_tier not in VALID_EPISTEMIC_TIERS
        or leaf.discovery_source not in VALID_DISCOVERY_SOURCES
    ]
    assert missing == [], f"Unannotated leaves in {schema_path.name}:\n" + "\n".join(missing)


def test_evidence_checklist_exports_grouped_markdown_and_json() -> None:
    checklist = build_grouped_checklist()
    assert checklist["unannotated_count"] == 0
    assert checklist["total_leaves"] >= 256
    assert checklist["tier2_quasi_subjective_count"] >= 60

    md = render_checklist_markdown(checklist)
    assert "# CPA Evidence-Gathering Checklist" in md
    assert "CONTRACT_TEXT" in md
    assert "ERP_CATALOG_OR_BILLING" in md
    assert "ENGINEERING_OR_OPS_INQUIRY" in md

    parsed = json.loads(render_checklist_json(checklist))
    assert parsed["total_leaves"] == checklist["total_leaves"]
