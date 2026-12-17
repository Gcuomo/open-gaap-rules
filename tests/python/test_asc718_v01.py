"""Verification tests for ASC 718 v0.1 Rego Engine, Conformance Vectors, Knowledge Cards, Meta Router, & Isolated WASM Bundle."""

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
ASC718_ID_RE = re.compile(r"^ASC718-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_asc718_14_conformance_vectors_validate_and_match_live_opa_decisions() -> None:
    tcfg = get_topic("asc718")
    core_schema = json.loads(tcfg.core_schema_file.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(core_schema)
    validator = Draft202012Validator(core_schema)

    ex_files = sorted(tcfg.conformance_dir_path.glob("*.json"))
    assert len(ex_files) == 14

    runner = OPARunner()
    for ex_file in ex_files:
        ex = json.loads(ex_file.read_text(encoding="utf-8"))
        validator.validate(ex["input"])
        assert lint_file(ex_file) == []

        inp = copy.deepcopy(ex["input"])
        inp["shared_context"] = copy.deepcopy(ex["shared_context"])
        bundle = runner.eval_asc718_main_with_proof_trace(inp)
        dec = bundle["decision"]
        pt = bundle["proof_trace"]

        assert pt["root_id"] == "ASC718-R001"
        assert dec["exogenous_valuation_boundary"]["valuation_is_exogenous"] is True

        for key, expected_val in ex["expected_outcome"].items():
            assert dec[key] == expected_val, (
                f"{ex_file.name}: expected {key}={expected_val!r}, got {dec[key]!r}"
            )

        if ex_file.name == "customer_warrant_asu2025_04_asc606.json":
            assert dec["hooks"]["asc606_customer_consideration"]["active"] is True
            assert dec["hooks"]["asc606_customer_consideration"]["variable_consideration_constraint_bypassed"] is True
            assert len(dec["outbound_handoffs"]) == 1
            assert dec["outbound_handoffs"][0]["callee_topic"] == "ASC_606"


def test_asc718_five_knowledge_cards_validate_link_ip_clean_and_format_hints() -> None:
    tcfg = get_topic("asc718")
    registry = json.loads(tcfg.node_index_file.read_text(encoding="utf-8"))
    active_ids = {
        *(n["node_id"] for n in registry["nodes"] if n["status"] == "ACTIVE"),
        *(l["node_id"] for l in registry["leaves"] if l["status"] == "ACTIVE"),
    }

    loader = KnowledgeBaseLoader()
    asc718_cards = loader.get_all_active_cards(namespace="ASC718")
    assert len(asc718_cards) == 5

    expected_kb_ids = {
        "KB-ASC718-R001-GENERAL-01",
        "KB-ASC718-R001-GENERAL-02",
        "KB-ASC718-G001-GENERAL-01",
        "KB-ASC718-G002-GENERAL-01",
        "KB-ASC718-G009-GENERAL-01",
    }
    assert {c["kb_id"] for c in asc718_cards} == expected_kb_ids

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(card_schema)
    for card in asc718_cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] == "AI_DRAFT_SEED"
        assert card["status"] == "ACTIVE"

    assert lint_paths([PATHS.knowledge_dir, PATHS.metadata_dir]) == []

    hints = loader.format_agent_hints(["ASC718-R001", "ASC718-G001", "ASC718-G002", "ASC718-G009"])
    for expected_tag in ("KC-718-01", "KC-718-02", "KC-718-03", "KC-718-04", "KC-718-05"):
        assert expected_tag in hints


def test_asc718_isolated_wasm_bundle_manifest_and_static_topic_isolation(tmp_path: Path) -> None:
    asc718_dir = tmp_path / "asc718-bundle"
    meta_dir = tmp_path / "meta-router-bundle"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--topic",
            "asc718",
            "--asc718-output-dir",
            str(asc718_dir),
            "--meta-output-dir",
            str(meta_dir),
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    wasm_path = asc718_dir / "policy.wasm"
    data_path = asc718_dir / "data.json"
    manifest_path = asc718_dir / "tree_manifest.json"
    meta_path = asc718_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists() and manifest_path.exists() and meta_path.exists()

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc718"
    assert meta["entrypoints"] == [
        "usgaap/asc718/main/decision",
        "usgaap/asc718/main/proof_trace",
    ]
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    assert "ASC606-" not in raw_manifest
    assert "ASC842-" not in raw_manifest

    manifest = json.loads(raw_manifest)
    tree_schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(tree_schema).validate(manifest)

    assert manifest["summary"]["total_nodes"] == 81
    assert manifest["summary"]["total_edges"] == 80
    assert manifest["summary"]["total_leaves"] == 59
    assert manifest["summary"]["total_knowledge_cards"] == 5
    assert all(c["ip_provenance"] == "AI_DRAFT_SEED" for c in manifest["knowledge_cards"])
    assert all(ASC718_ID_RE.match(n["id"]) for n in manifest["nodes"])
    assert lint_file(manifest_path) == []

    # Static Rego topic isolation: zero cross-topic imports
    for rego_file in get_topic("asc718").policy_dir_path.rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc606" not in text
        assert "import data.usgaap.asc842" not in text


def test_meta_router_live_asc718_and_dual_customer_routes() -> None:
    runner = OPARunner()

    standalone = runner.eval_meta_precedence(
        {
            "event": {"involves_equity_or_share_indexed_for_goods_or_services": True},
            "claiming_topics": ["ASC_718"],
        }
    )
    assert standalone["status"] == "RESOLVED"
    assert standalone["primary_topic"] == "ASC_718"

    dual_customer = runner.eval_meta_precedence(
        {
            "event": {
                "involves_equity_or_share_indexed_for_goods_or_services": True,
                "is_share_based_award_to_customer": True,
            },
            "claiming_topics": ["ASC_718", "ASC_606"],
        }
    )
    assert dual_customer["status"] == "RESOLVED_WITH_HANDOFF"
    assert dual_customer["primary_topic"] == "ASC_718"
    assert dual_customer["callee_topic"] == "ASC_606"
    assert dual_customer["handoff_type"] == "DUAL_TOPIC_MEASUREMENT_AND_PRESENTATION"

    ma_handoff = runner.eval_meta_precedence(
        {
            "event": {"is_replacement_award_in_business_combination": True},
            "claiming_topics": ["ASC_718", "ASC_805"],
        }
    )
    assert ma_handoff["status"] == "RESOLVED_WITH_HANDOFF"
    assert ma_handoff["callee_topic"] == "ASC_805"
    assert ma_handoff["callee_port"] == "main.decision"
    assert ma_handoff["handoff_type"] == "SUBROUTINE_DELEGATION"
