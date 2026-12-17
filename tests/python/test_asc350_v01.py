"""Verification tests for ASC 350 v0.1 Rego Engine, Conformance Vectors, Knowledge Cards, Meta Router, & Isolated WASM Bundle."""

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
ASC350_ID_RE = re.compile(r"^ASC350-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_asc350_16_conformance_vectors_validate_and_match_live_opa_decisions() -> None:
    tcfg = get_topic("asc350")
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
        bundle = runner.eval_asc350_main_with_proof_trace(inp)
        dec = bundle["decision"]
        pt = bundle["proof_trace"]

        assert pt["root_id"] == "ASC350-R001"
        assert dec["exogenous_valuation_boundary"]["valuation_is_exogenous"] is True

        for key, expected_val in ex["expected_outcome"].items():
            assert dec[key] == expected_val, (
                f"{ex_file.name}: expected {key}={expected_val!r}, got {dec[key]!r}"
            )

        if ex_file.name == "non_pbe_goodwill_pcc_amortization_and_asu2021_03.json":
            assert dec["hooks"]["asc805_goodwill_and_pcc_pairing"]["active"] is True
            assert any(h["handoff_id"] == "ASC350-H001" and h["callee_topic"] == "ASC_805" for h in dec["outbound_handoffs"])
        elif ex_file.name in {
            "intangible_indefinite_lived_impairment_and_reclass.json",
            "intangible_finite_lived_amortization_and_asc360_hook.json",
        }:
            assert dec["hooks"]["asc360_long_lived_impairment"]["active"] is True
            assert any(h["handoff_id"] == "ASC350-H002" and h["callee_topic"] == "ASC_360" for h in dec["outbound_handoffs"])
        elif ex_file.name == "software_carveout_external_use_asc985_20.json":
            assert dec["hooks"]["asc985_20_external_software"]["active"] is True
            assert any(h["handoff_id"] == "ASC350-H003" and h["callee_topic"] == "ASC_985_20" for h in dec["outbound_handoffs"])
        elif ex_file.name == "software_carveout_rd_pilot_asc730.json":
            assert dec["hooks"]["asc730_rd_software"]["active"] is True
            assert any(h["handoff_id"] == "ASC350-H004" and h["callee_topic"] == "ASC_730" for h in dec["outbound_handoffs"])
        elif ex_file.name == "goodwill_quantitative_impairment_capped.json":
            assert dec["hooks"]["asc740_intangible_tax_basis"]["active"] is True
            assert any(h["handoff_id"] == "ASC350-H005" and h["callee_topic"] == "ASC_740" for h in dec["outbound_handoffs"])


def test_asc350_five_knowledge_cards_validate_link_ip_clean_and_format_hints() -> None:
    tcfg = get_topic("asc350")
    registry = json.loads(tcfg.node_index_file.read_text(encoding="utf-8"))
    active_ids = {
        *(n["node_id"] for n in registry["nodes"] if n["status"] == "ACTIVE"),
        *(l["node_id"] for l in registry["leaves"] if l["status"] == "ACTIVE"),
    }

    loader = KnowledgeBaseLoader()
    asc350_cards = loader.get_all_active_cards(namespace="ASC350")
    assert len(asc350_cards) == 5

    expected_kb_ids = {
        "KB-ASC350-R001-GENERAL-01",
        "KB-ASC350-G006-GENERAL-01",
        "KB-ASC350-G007-GENERAL-01",
        "KB-ASC350-G009-GENERAL-01",
        "KB-ASC350-G010-GENERAL-01",
    }
    assert {c["kb_id"] for c in asc350_cards} == expected_kb_ids

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(card_schema)
    for card in asc350_cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] == "AI_DRAFT_SEED"
        assert card["status"] == "ACTIVE"

    assert lint_paths([PATHS.knowledge_dir, PATHS.metadata_dir]) == []

    hints = loader.format_agent_hints(["ASC350-R001", "ASC350-G006", "ASC350-G007", "ASC350-G009", "ASC350-G010"])
    for expected_tag in ("KC-350-01", "KC-350-02", "KC-350-03", "KC-350-04", "KC-350-05"):
        assert expected_tag in hints


def test_asc350_isolated_wasm_bundle_manifest_and_static_topic_isolation(tmp_path: Path) -> None:
    asc350_dir = tmp_path / "asc350-bundle"
    meta_dir = tmp_path / "meta-router-bundle"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--topic",
            "asc350",
            "--asc350-output-dir",
            str(asc350_dir),
            "--meta-output-dir",
            str(meta_dir),
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    wasm_path = asc350_dir / "policy.wasm"
    data_path = asc350_dir / "data.json"
    manifest_path = asc350_dir / "tree_manifest.json"
    meta_path = asc350_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists() and manifest_path.exists() and meta_path.exists()

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc350"
    assert meta["entrypoints"] == [
        "usgaap/asc350/main/decision",
        "usgaap/asc350/main/proof_trace",
    ]
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    for other in ("ASC606-", "ASC842-", "ASC718-", "ASC805-"):
        assert other not in raw_manifest

    manifest = json.loads(raw_manifest)
    tree_schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(tree_schema).validate(manifest)

    assert manifest["summary"]["total_nodes"] == 83
    assert manifest["summary"]["total_edges"] == 82
    assert manifest["summary"]["total_leaves"] == 61
    assert manifest["summary"]["total_knowledge_cards"] == 5
    assert all(c["ip_provenance"] == "AI_DRAFT_SEED" for c in manifest["knowledge_cards"])
    assert all(ASC350_ID_RE.match(n["id"]) for n in manifest["nodes"])
    assert lint_file(manifest_path) == []

    # Static Rego topic isolation: zero cross-topic imports
    for rego_file in get_topic("asc350").policy_dir_path.rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc606" not in text
        assert "import data.usgaap.asc842" not in text
        assert "import data.usgaap.asc718" not in text
        assert "import data.usgaap.asc805" not in text


def test_meta_router_live_asc350_bidirectional_asc805_and_carveout_stubs() -> None:
    runner = OPARunner()

    standalone = runner.eval_meta_precedence(
        {
            "event": {"is_intangible_goodwill_software_or_crypto": True},
            "claiming_topics": ["ASC_350"],
        }
    )
    assert standalone["status"] == "RESOLVED"
    assert standalone["primary_topic"] == "ASC_350"

    from_805 = runner.eval_meta_precedence(
        {
            "event": {
                "is_acquisition_or_transfer": True,
                "acquired_item_class": "ACQUIRED_GOODWILL_OR_PCC_INTANGIBLE",
            },
            "claiming_topics": ["ASC_805", "ASC_350"],
        }
    )
    assert from_805["status"] == "RESOLVED_WITH_HANDOFF"
    assert from_805["primary_topic"] == "ASC_805"
    assert from_805["callee_topic"] == "ASC_350"
    assert from_805["callee_port"] == "main.decision"

    to_805 = runner.eval_meta_precedence(
        {
            "event": {"federated_port": "pcc_goodwill_pairing.decision"},
            "claiming_topics": ["ASC_350", "ASC_805"],
        }
    )
    assert to_805["status"] == "RESOLVED_WITH_HANDOFF"
    assert to_805["primary_topic"] == "ASC_350"
    assert to_805["callee_topic"] == "ASC_805"
    assert to_805["callee_port"] == "main.decision"

    to_360 = runner.eval_meta_precedence(
        {
            "event": {"federated_port": "long_lived_asset_impairment.decision"},
            "claiming_topics": ["ASC_350", "ASC_360"],
        }
    )
    assert to_360["callee_topic"] == "ASC_360"

    to_985 = runner.eval_meta_precedence(
        {
            "event": {"software_marketed_externally": True},
            "claiming_topics": ["ASC_350", "ASC_985_20"],
        }
    )
    assert to_985["callee_topic"] == "ASC_985_20"

    to_730 = runner.eval_meta_precedence(
        {
            "event": {"software_is_rd_pilot": True},
            "claiming_topics": ["ASC_350", "ASC_730"],
        }
    )
    assert to_730["callee_topic"] == "ASC_730"
