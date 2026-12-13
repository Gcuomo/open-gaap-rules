"""Engine-scoped Layer 0 tests: Decimal math, 256-leaf checklist, IP clean, and conformance examples."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc606_math import (
    compute_concession_frequency_pct,
    compute_discount_variance_pct,
    compute_rework_cost_ratio,
    compute_ssp_corridor_coverage,
    compute_ssp_min_max_ratio,
)
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.verifiers.evidence_checklist import (
    build_grouped_checklist,
    render_checklist_markdown,
)
from open_gaap_rules.verifiers.ip_linter import lint_paths

PATHS = get_engine_paths()
EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance"


def test_layer0_wave1_and_wave2_decimal_math() -> None:
    assert compute_rework_cost_ratio("30000", "100000") == Decimal("0.3000")
    assert compute_rework_cost_ratio("2500", "100000") == Decimal("0.0250")
    assert compute_concession_frequency_pct(3, 50) == Decimal("0.0600")
    assert compute_concession_frequency_pct(0, 20) == Decimal("0.0000")
    assert compute_ssp_corridor_coverage(16, 20) == Decimal("0.8000")
    assert compute_ssp_min_max_ratio("40000", "100000") == Decimal("2.5000")
    assert compute_discount_variance_pct("0.15", "0.14") == Decimal("0.0100")

    with pytest.raises(TypeError, match="float"):
        compute_rework_cost_ratio(30000.0, "100000")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="strictly positive"):
        compute_ssp_corridor_coverage(1, 0)
    with pytest.raises(ValueError, match="cannot be less than"):
        compute_ssp_min_max_ratio("100", "50")


def test_256_leaf_checklist_and_ip_clean_engine() -> None:
    checklist = build_grouped_checklist()
    assert checklist["unannotated_count"] == 0
    assert checklist["total_leaves"] == 259
    md = render_checklist_markdown(checklist)
    for key in (
        "operational_facts",
        "alternative_use_facts",
        "ssp_variability_facts",
        "warranty_facts",
        "context_integration_facts",
        "existing_formula_facts",
    ):
        assert key in md

    violations = lint_paths([PATHS.data_dir, EXAMPLES_DIR])
    assert violations == []


def test_all_conformance_examples_validate_and_evaluate_cleanly() -> None:
    core_validator = Draft202012Validator(
        json.loads(PATHS.contract_core_schema.read_text(encoding="utf-8"))
    )
    mod_validator = Draft202012Validator(
        json.loads(PATHS.mod_primitives_schema.read_text(encoding="utf-8"))
    )
    runner = OPARunner()
    example_files = sorted(EXAMPLES_DIR.glob("*.json"))
    assert len(example_files) == 4

    for ex_file in example_files:
        ex = json.loads(ex_file.read_text(encoding="utf-8"))
        assert ex["ip_provenance"] == "ORIGINAL_CPA_AUTHORED"
        ep = ex["target_entrypoint"]
        payload = ex["input"]
        expected = ex["expected_outcome"]

        if ep == "contract_modifications":
            mod_validator.validate(payload)
            decision = runner.eval_contract_modifications(payload)
            assert decision["treatment"] == expected["treatment"]
            assert decision["active_judgment_handoffs"] == []
        else:
            core_validator.validate(payload)
            decision = runner.eval_pipeline(payload)
            assert decision["pipeline_status"] == expected["pipeline_status"]
            assert decision["active_judgment_handoffs"] == []
            if "cost_treatment" in expected:
                assert decision["cost_treatment"] == expected["cost_treatment"]
            for item_id, rec_code in expected.get("item_recognition_outcomes", {}).items():
                assert decision["item_recognition_outcomes"][item_id] == rec_code
