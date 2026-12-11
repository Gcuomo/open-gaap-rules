"""Tests for open_gaap_rules.opa_runner cross-directory WSL execution & zero temp files."""

from __future__ import annotations

import json
import os
from pathlib import Path

from open_gaap_rules import OPARunner, get_engine_paths

PATHS = get_engine_paths()
EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance"


def test_opa_runner_works_from_external_working_directory(tmp_path: Path, monkeypatch) -> None:
    """Confirm OPARunner sets cwd=get_engine_root() so callers in other repos work cleanly."""
    ex01 = json.loads((EXAMPLES_DIR / "ex01_saas_pcs_baseline.json").read_text(encoding="utf-8"))
    ex04 = json.loads((EXAMPLES_DIR / "ex04_contract_modification.json").read_text(encoding="utf-8"))

    # Simulate invocation from a completely separate directory (e.g., gaap-eval-harness)
    monkeypatch.chdir(tmp_path)
    assert Path.cwd() == tmp_path

    runner = OPARunner()
    assert runner.repo_root == PATHS.engine_root

    pipe_dec = runner.eval_pipeline(ex01["input"])
    assert pipe_dec["pipeline_status"] == "RESOLVED_END_TO_END"
    assert pipe_dec["cost_treatment"] == "EXPENSE_PRACTICAL_EXPEDIENT_340_40_25_4"

    mod_dec = runner.eval_contract_modifications(ex04["input"])
    assert mod_dec["treatment"] == "PROSPECTIVE_SEPARATE_CONTRACT"

    partial = runner.partial_eval(
        "data.usgaap.asc606.overlays.contract_modifications.decision",
        ex04["input"],
        unknowns=("input.resolved_judgments",),
    )
    assert "queries" in partial.get("partial", partial)


def test_opa_runner_policy_override_creates_zero_temp_files() -> None:
    ex01 = json.loads((EXAMPLES_DIR / "ex01_saas_pcs_baseline.json").read_text(encoding="utf-8"))
    before_files = set(os.listdir(PATHS.data_dir))

    runner = OPARunner()
    dec = runner.eval_pipeline(
        ex01["input"],
        company_policy_override={
            "asc340_40": {"elect_short_term_commission_expedient": False}
        },
    )
    after_files = set(os.listdir(PATHS.data_dir))
    assert before_files == after_files
    assert dec["cost_treatment"] == "CAPITALIZE_AND_AMORTIZE"
