"""Wave 3 ASC 842 Verification: Asset-Class Contagion Specs, Clean-Room KB Cards, & Isolated WASM Bundle."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.knowledge.loader import KnowledgeBaseLoader
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.verifiers.ip_linter import lint_file, lint_paths

PATHS = get_engine_paths()
SCRIPTS_DIR = PATHS.engine_root / "scripts"
ASC842_ID_RE = re.compile(r"^ASC842-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_asc842_contagion_specs_integrity_and_schema_mechanism_rules() -> None:
    index_schema = json.loads(PATHS.node_index_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(index_schema)

    registry = json.loads(PATHS.asc842_node_index_path.read_text(encoding="utf-8"))
    validator.validate(registry)

    policy = json.loads(PATHS.company_policy.read_text(encoding="utf-8"))["company_policy"]
    shared_ctx_schema = json.loads(PATHS.shared_context_schema.read_text(encoding="utf-8"))
    cohort_props = shared_ctx_schema["properties"]["cohorts"]["properties"]

    active_leaf_ids = {
        str(leaf["node_id"]) for leaf in registry["leaves"] if leaf["status"] == "ACTIVE"
    }

    # Confirm contagion metadata lives strictly on GATE nodes (never on leaves)
    assert all("contagion_spec" not in l and "contagion_specs" not in l for l in registry["leaves"])

    contagion_nodes = [n for n in registry["nodes"] if "contagion_specs" in n]
    assert {n["node_id"] for n in contagion_nodes} == {"ASC842-G002", "ASC842-G003"}
    assert all(n["node_type"] == "GATE" for n in contagion_nodes)

    all_specs = [spec for n in contagion_nodes for spec in n["contagion_specs"]]
    assert len(all_specs) == 4
    assert {s["authority_pointer"] for s in all_specs} == {
        "ASC 842-10-15-37",
        "ASC 842-10-15-42A",
        "ASC 842-20-30-3",
        "ASC 842-10-30-1",
    }

    for spec in all_specs:
        # 1. Every referenced leaf ID must be ACTIVE in metadata/asc842_node_index.json
        assert spec["action_delta_leaf_id"] in active_leaf_ids
        if spec["trailing_numerator_leaf_id"] is not None:
            assert spec["trailing_numerator_leaf_id"] in active_leaf_ids
        if spec["trailing_denominator_leaf_id"] is not None:
            assert spec["trailing_denominator_leaf_id"] in active_leaf_ids
        assert len(spec["escape_hatch_leaf_ids"]) >= 1
        for eh_id in spec["escape_hatch_leaf_ids"]:
            assert eh_id in active_leaf_ids

        # 2. cohort_key_path must resolve cleanly in schemas/shared_context.schema.json
        prefix = "shared_context.cohorts."
        assert spec["cohort_key_path"].startswith(prefix)
        cohort_field = spec["cohort_key_path"][len(prefix) :]
        assert cohort_field in cohort_props

        # 3. policy_threshold_key must resolve when non-null (required for ROLLING_RATIO_CLIFF)
        if spec["mechanism"] in {"ROLLING_RATIO_CLIFF", "BEHAVIORAL_COUNT_CLIFF"}:
            assert isinstance(spec["policy_threshold_key"], str) and spec["policy_threshold_key"]
        if spec["policy_threshold_key"] is not None:
            cur = policy
            for seg in spec["policy_threshold_key"].split("."):
                assert isinstance(cur, dict) and seg in cur, (
                    f"Missing policy_threshold_key segment '{seg}' in {spec['policy_threshold_key']}"
                )
                cur = cur[seg]
            # Policy numeric values may be exact Decimal strings (e.g., "0.70") or numbers
            Decimal(str(cur))

    # Schema enforcement: ROLLING_RATIO_CLIFF and BEHAVIORAL_COUNT_CLIFF must reject null policy_threshold_key
    for mechanism in ("ROLLING_RATIO_CLIFF", "BEHAVIORAL_COUNT_CLIFF"):
        bad_reg = copy.deepcopy(registry)
        g003 = next(n for n in bad_reg["nodes"] if n["node_id"] == "ASC842-G003")
        g003["contagion_specs"][1]["mechanism"] = mechanism
        g003["contagion_specs"][1]["policy_threshold_key"] = None
        with pytest.raises(ValidationError):
            validator.validate(bad_reg)


def test_asc842_six_knowledge_cards_validate_link_ip_clean_and_format_hints() -> None:
    registry = json.loads(PATHS.asc842_node_index_path.read_text(encoding="utf-8"))
    active_ids = {
        *(n["node_id"] for n in registry["nodes"] if n["status"] == "ACTIVE"),
        *(l["node_id"] for l in registry["leaves"] if l["status"] == "ACTIVE"),
    }

    loader = KnowledgeBaseLoader()
    all_cards = loader.get_all_active_cards()
    asc606_cards = loader.get_all_active_cards(namespace="ASC606")
    asc842_cards = loader.get_all_active_cards(namespace="ASC842")

    disk_active_total = sum(
        1
        for p in (PATHS.knowledge_dir / "general").glob("*.json")
        if json.loads(p.read_text(encoding="utf-8")).get("status") == "ACTIVE"
    )
    assert len(all_cards) == disk_active_total
    assert len(asc606_cards) == 5
    assert len(asc842_cards) == 6

    expected_kb_ids = {
        "KB-ASC842-G007-GENERAL-01",
        "KB-ASC842-G002-GENERAL-01",
        "KB-ASC842-L0044-GENERAL-01",
        "KB-ASC842-L0042-GENERAL-01",
        "KB-ASC842-G008-GENERAL-01",
        "KB-ASC842-G004-GENERAL-01",
    }
    assert {c["kb_id"] for c in asc842_cards} == expected_kb_ids

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(card_schema)
    for card in asc842_cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] == "ORIGINAL_CPA_AUTHORED"
        assert card["status"] == "ACTIVE"
        assert len(card["human_discovery_playbook"]) >= 1
        assert len(card["common_traps"]) >= 1

    assert lint_paths([PATHS.knowledge_dir, PATHS.metadata_dir]) == []

    hints = loader.format_agent_hints(
        ["ASC842-G007", "ASC842-G002", "ASC842-L0044", "ASC842-L0042", "ASC842-G008", "ASC842-G004"]
    )
    for expected_node in (
        "[ASC842-G007 |",
        "[ASC842-G002 |",
        "[ASC842-L0044 |",
        "[ASC842-L0042 |",
        "[ASC842-G008 |",
        "[ASC842-G004 |",
    ):
        assert expected_node in hints


def test_export_asc842_tree_manifest_isolated_with_contagion_specs_and_kb(tmp_path: Path) -> None:
    out_file = tmp_path / "asc842_tree_manifest.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "export_tree_manifest.py"),
            "--topic",
            "asc842",
            "--output",
            str(out_file),
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert out_file.exists()

    raw_text = out_file.read_text(encoding="utf-8")
    # Zero ASC606-* IDs anywhere in the ASC 842 tree manifest
    assert "ASC606-" not in raw_text

    manifest = json.loads(raw_text)
    schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(manifest)

    assert manifest["summary"]["total_nodes"] == 180
    assert manifest["summary"]["total_edges"] == 179
    assert manifest["summary"]["total_leaves"] == 154
    assert manifest["summary"]["total_knowledge_cards"] == 6
    assert manifest["deprecated_redirects"]["ASC842-L0169"] == ["ASC842-L0134"]
    assert manifest["deprecated_redirects"]["ASC842-L0119"] == ["ASC842-L0026"]

    node_ids = [n["id"] for n in manifest["nodes"]]
    assert len(node_ids) == len(set(node_ids))
    assert all(ASC842_ID_RE.match(nid) for nid in node_ids)
    assert len(manifest["edges"]) == len(manifest["nodes"]) - 1

    # Confirm all 4 asset-class contagion_specs passed through on ASC842-G002 and ASC842-G003
    contagion_nodes = {
        n["id"]: n["contagion_specs"] for n in manifest["nodes"] if "contagion_specs" in n
    }
    assert set(contagion_nodes.keys()) == {"ASC842-G002", "ASC842-G003"}
    assert len(contagion_nodes["ASC842-G002"]) == 2
    assert len(contagion_nodes["ASC842-G003"]) == 2

    # Confirm all 6 ASC 842 knowledge cards link to active ASC842-* nodes
    assert len(manifest["knowledge_cards"]) == 6
    node_id_set = set(node_ids)
    for card in manifest["knowledge_cards"]:
        assert card["node_id"] in node_id_set
        assert card["kb_id"] in manifest["knowledge_by_node"][card["node_id"]]

    assert lint_file(out_file) == []


def test_build_isolated_asc842_wasm_bundle_and_static_topic_isolation(tmp_path: Path) -> None:
    asc606_dir = tmp_path / "asc606-bundle"
    asc842_dir = tmp_path / "asc842-bundle"
    meta_dir = tmp_path / "meta-router-bundle"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--output-dir",
            str(asc606_dir),
            "--asc842-output-dir",
            str(asc842_dir),
            "--meta-output-dir",
            str(meta_dir),
            "--topic",
            "asc606",
            "--topic",
            "asc842",
        ],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    # 1. Verify isolated ASC 842 WASM bundle
    wasm_path = asc842_dir / "policy.wasm"
    data_path = asc842_dir / "data.json"
    manifest_path = asc842_dir / "tree_manifest.json"
    meta_path = asc842_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists() and manifest_path.exists() and meta_path.exists()

    # Zero non-OPA metadata or knowledge bleed in data.json
    opa_data = json.loads(data_path.read_text(encoding="utf-8"))
    assert set(opa_data.keys()) == {"asc_active_registry", "company_policy"}
    assert "asc842_node_index" not in opa_data
    assert "asc606_node_index" not in opa_data
    assert "knowledge_cards" not in opa_data

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc842"
    assert meta["entrypoints"] == [
        "usgaap/asc842/pipeline/decision",
        "usgaap/asc842/pipeline/proof_trace",
    ]
    assert meta["wasm_bytes"] == wasm_path.stat().st_size
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)
    assert lint_file(manifest_path) == []

    # 2. Strict bidirectional bundle isolation
    asc606_manifest_text = (asc606_dir / "tree_manifest.json").read_text(encoding="utf-8")
    asc842_manifest_text = manifest_path.read_text(encoding="utf-8")
    assert "ASC842-" not in asc606_manifest_text
    assert "ASC606-" not in asc842_manifest_text

    # 3. Static Rego topic isolation (zero direct cross-topic imports)
    for rego_file in (PATHS.rego_dir / "usgaap" / "asc842").rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc606" not in text, f"Cross-topic import in {rego_file}"
    for rego_file in (PATHS.rego_dir / "usgaap" / "asc606").rglob("*.rego"):
        text = rego_file.read_text(encoding="utf-8")
        assert "import data.usgaap.asc842" not in text, f"Cross-topic import in {rego_file}"
