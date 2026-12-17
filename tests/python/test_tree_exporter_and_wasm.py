"""Verification tests for the Immutable-ID Tree Manifest Exporter and OPA WASM Bundle Builder."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.verifiers.ip_linter import lint_file

PATHS = get_engine_paths()
SCRIPTS_DIR = PATHS.engine_root / "scripts"
IMMUTABLE_ID_RE = re.compile(r"^(ASC\d{3}|IFRS\d{2})-(R|B|G|L|H)\d{3,4}$")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_export_tree_manifest_immutable_ids_256_leaves_kb_and_ip_clean(tmp_path: Path) -> None:
    out_file = tmp_path / "tree_manifest.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "export_tree_manifest.py"),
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

    manifest = json.loads(out_file.read_text(encoding="utf-8"))
    schema = json.loads(
        (PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator(schema).validate(manifest)

    # 1. Exact 298 active nodes, 297 edges, 237 canonical leaves, 5 starter knowledge cards, 22 redirects
    assert manifest["summary"]["total_nodes"] == 298
    assert manifest["summary"]["total_edges"] == 297
    assert manifest["summary"]["total_leaves"] == 237
    assert manifest["summary"]["total_knowledge_cards"] == 5
    leaf_nodes = [n for n in manifest["nodes"] if n["node_type"] == "LEAF"]
    assert len(leaf_nodes) == 237
    assert manifest["deprecated_redirects"]["ASC606-L0215"] == ["ASC606-L0062"]

    # Confirm declarative contagion_specs passed through onto the 3 rolling-window gates
    contagion_gate_ids = {
        n["id"] for n in manifest["nodes"] if "contagion_specs" in n
    }
    assert contagion_gate_ids == {"ASC606-G012", "ASC606-G014", "ASC606-G021"}

    # 2. All node IDs and edge endpoints are permanent immutable ASC606-* IDs (0 duplicates)
    node_ids = [n["id"] for n in manifest["nodes"]]
    assert len(node_ids) == len(set(node_ids))
    assert all(IMMUTABLE_ID_RE.match(nid) for nid in node_ids)
    node_id_set = set(node_ids)
    assert "ASC606-R001" in node_id_set

    # Every node carries derived canonical_path, display_order, status, superseded_by
    canonical_paths = {n["canonical_path"] for n in manifest["nodes"]}
    assert "asc606.step5.ip_functionality.operates_if_vendor_ceases_activity" in canonical_paths
    assert "asc606.step5.alternative_use.contract_prohibits_redirection" in canonical_paths
    assert "asc606.step4.ssp_variability.erp_sku_standalone_sales_count_12m" in canonical_paths
    assert isinstance(manifest["deprecated_redirects"], dict)

    # 3. Zero orphaned edges and every non-ROOT node has an incoming edge
    targets = set()
    for edge in manifest["edges"]:
        assert IMMUTABLE_ID_RE.match(edge["source"])
        assert IMMUTABLE_ID_RE.match(edge["target"])
        assert edge["source"] in node_id_set, f"Orphan source: {edge['source']}"
        assert edge["target"] in node_id_set, f"Orphan target: {edge['target']}"
        targets.add(edge["target"])
    for nid in node_id_set:
        if nid != "ASC606-R001":
            assert nid in targets, f"Unreachable node in decision tree: {nid}"

    # 4. Bundled knowledge cards link strictly to active node IDs
    assert len(manifest["knowledge_cards"]) == 5
    for card in manifest["knowledge_cards"]:
        assert card["node_id"] in node_id_set
        assert card["kb_id"] in manifest["knowledge_by_node"][card["node_id"]]

    # 5. Zero copyrighted prose leaks (IP linter passes cleanly)
    assert lint_file(out_file) == []


def test_build_wasm_bundle_emits_valid_wasm_and_verified_sha256_meta(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "asc606-bundle"
    asc842_dir = tmp_path / "asc842-bundle"
    meta_dir = tmp_path / "meta-router-bundle"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "build_wasm_bundle.py"),
            "--output-dir",
            str(bundle_dir),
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

    wasm_path = bundle_dir / "policy.wasm"
    data_path = bundle_dir / "data.json"
    manifest_path = bundle_dir / "tree_manifest.json"
    meta_path = bundle_dir / "bundle_meta.json"

    assert wasm_path.exists() and wasm_path.stat().st_size > 10_000
    assert wasm_path.read_bytes()[:4] == b"\x00asm"
    assert data_path.exists()
    assert manifest_path.exists()
    assert meta_path.exists()

    # Confirm non-OPA metadata and knowledge cards did NOT bleed into OPA data.json
    opa_data = json.loads(data_path.read_text(encoding="utf-8"))
    assert "asc606_node_index" not in opa_data
    assert "knowledge_cards" not in opa_data

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["bundle_scope"] == "usgaap.asc606"
    assert meta["wasm_bytes"] == wasm_path.stat().st_size
    assert meta["wasm_sha256"] == _sha256(wasm_path)
    assert meta["manifest_sha256"] == _sha256(manifest_path)
    assert meta["data_sha256"] == _sha256(data_path)
    assert "usgaap/asc606/pipeline/decision" in meta["entrypoints"]
    assert "usgaap/asc606/pipeline/proof_trace" in meta["entrypoints"]
    assert "usgaap/asc606/overlays/contract_modifications/decision" in meta["entrypoints"]
    assert lint_file(manifest_path) == []

    # Verify separate lightweight meta-router-bundle
    meta_wasm = meta_dir / "policy.wasm"
    meta_data = meta_dir / "data.json"
    meta_bundle_meta_path = meta_dir / "bundle_meta.json"
    assert meta_wasm.exists() and meta_wasm.stat().st_size > 1_000
    assert meta_wasm.read_bytes()[:4] == b"\x00asm"
    assert meta_wasm.stat().st_size < wasm_path.stat().st_size
    meta_info = json.loads(meta_bundle_meta_path.read_text(encoding="utf-8"))
    assert meta_info["bundle_scope"] == "usgaap.meta.precedence"
    assert meta_info["entrypoints"] == ["usgaap/meta/precedence/decision"]
    assert meta_info["wasm_sha256"] == _sha256(meta_wasm)
    assert meta_info["data_sha256"] == _sha256(meta_data)
    assert json.loads(meta_data.read_text(encoding="utf-8")) == {}
