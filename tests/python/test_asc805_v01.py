"""Verification tests for ASC 805 v0.1 Rego Engine, Conformance Vectors, Knowledge Cards, Meta Router, & Isolated WASM Bundle."""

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
ASC805_ID_RE = re.compile(r"^ASC805-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_asc805_16_conformance_vectors_validate_and_match_live_opa_decisions() -> None:
    tcfg = get_topic("asc805")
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
        bundle = runner.eval_asc805_main_with_proof_trace(inp)
        dec = bundle["decision"]
        pt = bundle["proof_trace"]

        assert pt["root_id"] == "ASC805-R001"
        assert dec["exogenous_valuation_boundary"]["valuation_is_exogenous"] is True

        for key, expected_val in ex["expected_outcome"].items():
            assert dec[key] == expected_val, (
                f"{ex_file.name}: expected {key}={expected_val!r}, got {dec[key]!r}"
            )

        if ex_file.name == "replacement_awards_obligated_asc718_split.json":
            assert dec["hooks"]["asc718_replacement_awards"]["active"] is True
            assert any(h["handoff_id"] == "ASC805-H001" and h["callee_topic"] == "ASC_718" for h in dec["outbound_handoffs"])
        elif ex_file.name == "acquired_lease_unmodified_asc842_retain_class.json":
            assert dec["hooks"]["asc842_acquired_leases"]["active"] is True
            assert any(h["handoff_id"] == "ASC805-H002" and h["callee_topic"] == "ASC_842" for h in dec["outbound_handoffs"])
        elif ex_file.name == "acquired_deferred_rev_asu2021_08_asc606.json":
            assert dec["hooks"]["asc606_acquired_revenue_contracts"]["active"] is True
            assert any(h["handoff_id"] == "ASC805-H003" and h["callee_topic"] == "ASC_606" for h in dec["outbound_handoffs"])
        elif ex_file.name == "asset_acq_screen_test_single_ip.json":
            assert any(h["handoff_id"] == "ASC805-H004" and h["callee_topic"] == "ASC_805_50" for h in dec["outbound_handoffs"])


def test_asc805_five_knowledge_cards_validate_link_ip_clean_and_format_hints() -> None:
    tcfg = get_topic("asc805")
    registry = json.loads(tcfg.node_index_file.read_text(encoding="utf-8"))
    active_ids = {
        *(n["node_id"] for n in registry["nodes"] if n["status"] == "ACTIVE"),
        *(l["node_id"] for l in registry["leaves"] if l["status"] == "ACTIVE"),
    }

    loader = KnowledgeBaseLoader()
    asc805_cards = loader.get_all_active_cards(namespace="ASC805")
    assert len(asc805_cards) == 5

    expected_kb_ids = {
        "KB-ASC805-R001-GENERAL-01",
        "KB-ASC805-G002-GENERAL-01",
        "KB-ASC805-G003-GENERAL-01",
        "KB-ASC805-G005-GENERAL-01",
        "KB-ASC805-G007-GENERAL-01",
    }
    assert {c["kb_id"] for c in asc805_cards} == expected_kb_ids

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(card_schema)
    for card in asc805_cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] == "AI_DRAFT_SEED"
        assert card["status"] == "ACTIVE"

    assert lint_paths([PATHS.knowledge_dir, PATHS.metadata_dir]) == []

    hints = loader.format_agent_hints(["ASC805-R001", "ASC805-G002", "ASC805-G003", "ASC805-G005", "ASC805-G007"])
    for expected_tag in ("KC-805-01", "KC-805-02", "KC-805-03", "KC-805-04", "KC-805-05"):
        assert expected_tag in hints


def test_asc805_isolated_wasm_bundle_manifest_and_static_topic_isolation(tmp_path: Path) -> None:
    asc805_dir = tmp_path / "asc805-bundle"
    meta_dir = tmp_path / "meta-router-bundle"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--topic",
            "asc805",
            "--asc805-output-dir",
            str(asc805_dir),
            "--meta-output-dir",
            str(meta_dir),
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    wasm_path = asc805_dir / "policy.wasm"
    data_path = asc805_dir / "data.json"
    manifest_path = asc805_dir / "tree_manifest.json"
    meta_path = asc805_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists() and manifest_path.exists() and meta_path.exists()

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc805"
    assert meta["entrypoints"] == [
        "usgaap/asc805/main/decision",
        "usgaap/asc805/main/proof_trace",
    ]
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    for other in ("ASC606-", "ASC842-", "ASC718-"):
        assert other not in raw_manifest

    manifest = json.loads(raw_manifest)
    tree_schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(tree_schema).validate(manifest)

    assert manifest["summary"]["total_nodes"] == 84
    assert manifest["summary"]["total_edges"] == 83
    assert manifest["summary"]["total_leaves"] == 62
    assert manifest["summary"]["total_knowledge_cards"] == 5
    assert all(c["ip_provenance"] == "AI_DRAFT_SEED" for c in manifest["knowledge_cards"])
    assert all(ASC805_ID_RE.match(n["id"]) for n in manifest["nodes"])
    assert lint_file(manifest_path) == []

    # Static Rego topic isolation: zero cross-topic imports
    for rego_file in get_topic("asc805").policy_dir_path.rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc606" not in text
        assert "import data.usgaap.asc842" not in text
        assert "import data.usgaap.asc718" not in text


def test_meta_router_live_asc805_and_three_topic_handoffs() -> None:
    runner = OPARunner()

    bc = runner.eval_meta_precedence(
        {
            "shared_context": {"transaction": {"entities_under_common_control": "NO"}},
            "event": {"is_acquisition_or_transfer": True, "acquired_set_is_business": "YES"},
            "claiming_topics": ["ASC_805"],
        }
    )
    assert bc["status"] == "RESOLVED"
    assert bc["primary_topic"] == "ASC_805"

    rep = runner.eval_meta_precedence(
        {
            "event": {"is_acquisition_or_transfer": True, "acquired_item_class": "REPLACEMENT_SHARE_BASED_AWARD"},
            "claiming_topics": ["ASC_805", "ASC_718"],
        }
    )
    assert rep["status"] == "RESOLVED_WITH_HANDOFF"
    assert rep["callee_topic"] == "ASC_718"
    assert rep["callee_port"] == "main.decision"

    lease = runner.eval_meta_precedence(
        {
            "event": {"is_acquisition_or_transfer": True, "acquired_item_class": "ACQUIRED_LEASE"},
            "claiming_topics": ["ASC_805", "ASC_842"],
        }
    )
    assert lease["status"] == "RESOLVED_WITH_HANDOFF"
    assert lease["primary_topic"] == "ASC_805"
    assert lease["callee_topic"] == "ASC_842"
    assert lease["callee_port"] == "pipeline.decision"

    rev = runner.eval_meta_precedence(
        {
            "event": {"is_acquisition_or_transfer": True, "acquired_item_class": "ACQUIRED_CONTRACT_ASSET_OR_LIABILITY"},
            "claiming_topics": ["ASC_805", "ASC_606"],
        }
    )
    assert rev["status"] == "RESOLVED_WITH_HANDOFF"
    assert rev["callee_topic"] == "ASC_606"
    assert rev["callee_port"] == "pipeline.decision"
