"""Verification tests for ASC 810 v0.1 Rego Engine, Conformance Vectors, Knowledge Cards, Meta Router, & Isolated WASM Bundle."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from open_gaap_rules.knowledge.loader import KnowledgeBaseLoader
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths, get_topic
from open_gaap_rules.verifiers.ip_linter import lint_file, lint_paths

PATHS = get_engine_paths()
SCRIPTS_DIR = PATHS.engine_root / "scripts"
ASC810_ID_RE = re.compile(r"^ASC810-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_asc810_16_conformance_vectors_validate_and_match_live_opa_decisions() -> None:
    tcfg = get_topic("asc810")
    core_schema = json.loads(tcfg.core_schema_file.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(core_schema)
    validator = Draft202012Validator(core_schema)

    ex_files = sorted(tcfg.conformance_dir_path.glob("*.json"))
    assert len(ex_files) == 16

    runner = OPARunner()
    for ex_file in ex_files:
        ex = json.loads(ex_file.read_text(encoding="utf-8"))
        validator.validate(ex["input"])
        assert lint_file(ex_file) == []

        inp = copy.deepcopy(ex["input"])
        inp["shared_context"] = copy.deepcopy(ex["shared_context"])
        bundle = runner.eval_asc810_main_with_proof_trace(inp)
        dec = bundle["decision"]
        pt = bundle["proof_trace"]

        assert pt["root_id"] == "ASC810-R001"
        assert dec["exogenous_quantitative_boundary"]["quantitative_modeling_is_exogenous"] is True

        for key, expected_val in ex["expected_outcome"].items():
            assert dec[key] == expected_val, (
                f"{ex_file.name}: expected {key}={expected_val!r}, got {dec[key]!r}"
            )

        if ex_file.name == "initial_consolidation_vie_business_asc805_asu2025_03.json":
            assert dec["hooks"]["asc805_initial_business_combination"]["active"] is True
            assert any(h["handoff_id"] == "ASC810-H001" and h["callee_topic"] == "ASC_805" for h in dec["outbound_handoffs"])
        elif ex_file.name == "deconsolidation_loss_of_control_fv_gain_or_asc610_20.json":
            assert dec["hooks"]["asc606_or_610_20_deconsolidation"]["active"] is True
            assert any(h["handoff_id"] == "ASC810-H003" and h["callee_topic"] == "ASC_610_20" for h in dec["outbound_handoffs"])
        elif ex_file.name in {
            "vie_shared_power_deadlock_no_pb.json",
            "voe_corp_substantive_participating_rights_blocks_control.json",
        }:
            assert dec["hooks"]["asc323_or_321_unconsolidated_investment"]["active"] is True
            assert any(h["handoff_id"] == "ASC810-H004" and h["callee_topic"] == "ASC_323" for h in dec["outbound_handoffs"])
        elif ex_file.name == "scope_exception_investment_company_asc946.json":
            assert dec["hooks"]["asc946_investment_company_or_asc842_lease"]["active"] is True
            assert any(h["handoff_id"] == "ASC810-H005" and h["callee_topic"] == "ASC_946" for h in dec["outbound_handoffs"])
        elif ex_file.name == "non_pbe_common_control_vie_alternative_bypass.json":
            assert dec["hooks"]["asc946_investment_company_or_asc842_lease"]["related_party_lease_asc842_active"] is True
            assert any(h["handoff_id"] == "ASC810-H005" and h["callee_topic"] == "ASC_842" for h in dec["outbound_handoffs"])


def test_asc810_five_knowledge_cards_validate_link_ip_clean_and_format_hints() -> None:
    tcfg = get_topic("asc810")
    registry = json.loads(tcfg.node_index_file.read_text(encoding="utf-8"))
    active_ids = {
        *(n["node_id"] for n in registry["nodes"] if n["status"] == "ACTIVE"),
        *(l["node_id"] for l in registry["leaves"] if l["status"] == "ACTIVE"),
    }

    loader = KnowledgeBaseLoader()
    asc810_cards = loader.get_all_active_cards(namespace="ASC810")
    assert len(asc810_cards) == 5

    expected_kb_ids = {
        "KB-ASC810-R001-GENERAL-01",
        "KB-ASC810-G003-GENERAL-01",
        "KB-ASC810-G004-GENERAL-01",
        "KB-ASC810-G008-GENERAL-01",
        "KB-ASC810-G010-GENERAL-01",
    }
    assert {c["kb_id"] for c in asc810_cards} == expected_kb_ids

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(card_schema)
    for card in asc810_cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] == "AI_DRAFT_SEED"
        assert card["status"] == "ACTIVE"

    assert lint_paths([PATHS.knowledge_dir, PATHS.metadata_dir]) == []

    hints = loader.format_agent_hints(["ASC810-R001", "ASC810-G003", "ASC810-G004", "ASC810-G008", "ASC810-G010"])
    for expected_tag in ("KC-810-01", "KC-810-02", "KC-810-03", "KC-810-04", "KC-810-05"):
        assert expected_tag in hints


def test_asc810_isolated_wasm_bundle_manifest_and_static_topic_isolation(tmp_path: Path) -> None:
    asc810_dir = tmp_path / "asc810-bundle"
    meta_dir = tmp_path / "meta-router-bundle"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--topic",
            "asc810",
            "--asc810-output-dir",
            str(asc810_dir),
            "--meta-output-dir",
            str(meta_dir),
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    wasm_path = asc810_dir / "policy.wasm"
    data_path = asc810_dir / "data.json"
    manifest_path = asc810_dir / "tree_manifest.json"
    meta_path = asc810_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists() and manifest_path.exists() and meta_path.exists()

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc810"
    assert meta["entrypoints"] == [
        "usgaap/asc810/main/decision",
        "usgaap/asc810/main/proof_trace",
    ]
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    assert not re.search(r"\b(ASC606|ASC842|ASC718|ASC805|ASC350)-(R|B|G|L|H)\d{3,4}\b", raw_manifest)

    manifest = json.loads(raw_manifest)
    tree_schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(tree_schema).validate(manifest)

    assert manifest["summary"]["total_nodes"] == 84
    assert manifest["summary"]["total_edges"] == 83
    assert manifest["summary"]["total_leaves"] == 62
    assert manifest["summary"]["total_knowledge_cards"] == 5
    assert all(c["ip_provenance"] == "AI_DRAFT_SEED" for c in manifest["knowledge_cards"])
    assert all(ASC810_ID_RE.match(n["id"]) for n in manifest["nodes"])
    assert lint_file(manifest_path) == []

    # Static Rego topic isolation: zero cross-topic imports
    for rego_file in get_topic("asc810").policy_dir_path.rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc606" not in text
        assert "import data.usgaap.asc842" not in text
        assert "import data.usgaap.asc718" not in text
        assert "import data.usgaap.asc805" not in text
        assert "import data.usgaap.asc350" not in text


def test_meta_router_live_asc810_bidirectional_asc805_and_deconsolidation_routes() -> None:
    runner = OPARunner()

    standalone = runner.eval_meta_precedence(
        {
            "event": {"is_consolidation_or_vie_or_deconsolidation": True},
            "claiming_topics": ["ASC_810"],
        }
    )
    assert standalone["status"] == "RESOLVED"
    assert standalone["primary_topic"] == "ASC_810"

    from_805 = runner.eval_meta_precedence(
        {
            "event": {
                "is_acquisition_or_transfer": True,
                "acquired_item_class": "CONSOLIDATION_CONTROL_PREREQUISITE",
            },
            "claiming_topics": ["ASC_805", "ASC_810"],
        }
    )
    assert from_805["status"] == "RESOLVED_WITH_HANDOFF"
    assert from_805["primary_topic"] == "ASC_805"
    assert from_805["callee_topic"] == "ASC_810"
    assert from_805["callee_port"] == "main.decision"

    to_805 = runner.eval_meta_precedence(
        {
            "event": {"is_initial_vie_business_consolidation": True},
            "claiming_topics": ["ASC_810", "ASC_805"],
        }
    )
    assert to_805["status"] == "RESOLVED_WITH_HANDOFF"
    assert to_805["primary_topic"] == "ASC_810"
    assert to_805["callee_topic"] == "ASC_805"
    assert to_805["callee_port"] == "main.decision"
    assert "ASU 2025-03" in to_805["authority_pointers"]

    to_606 = runner.eval_meta_precedence(
        {
            "event": {"deconsolidation_in_scope_of_asc606": True},
            "claiming_topics": ["ASC_810", "ASC_606"],
        }
    )
    assert to_606["callee_topic"] == "ASC_606"
    assert to_606["callee_port"] == "pipeline.decision"

    to_610 = runner.eval_meta_precedence(
        {
            "event": {"deconsolidation_in_scope_of_asc610_20": True},
            "claiming_topics": ["ASC_810", "ASC_610_20"],
        }
    )
    assert to_610["callee_topic"] == "ASC_610_20"
