"""Tests for Declarative Gate Logic, Live OPA Rego Parity, and Pointer-Blind Node Descriptions."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.paths import (
    active_topic_ids,
    get_engine_paths,
    get_topic,
    load_topics,
)
from open_gaap_rules.verifiers.gate_logic_parity import (
    verify_conformance_parity,
    verify_gate_logic_integrity,
)
from open_gaap_rules.verifiers.ip_linter import lint_paths

PATHS = get_engine_paths()
SCRIPTS_DIR = PATHS.engine_root / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from draft_node_descriptions import (  # noqa: E402
    CITATION_LEAK_RE,
    extract_pointer_blind_gate_packets,
    validate_topic_descriptions,
)
from export_tree_manifest import build_tree_manifest  # noqa: E402


@pytest.mark.parametrize("topic", list(active_topic_ids()))
def test_gate_logic_referential_integrity_and_predicate_labels(topic: str) -> None:
    errors = verify_gate_logic_integrity(topic, check_descriptions=True)
    assert errors == [], f"{topic} gate_logic integrity errors: {errors}"


@pytest.mark.parametrize("topic", list(active_topic_ids()))
def test_active_topic_self_scaling_invariants(topic: str) -> None:
    cfg = get_topic(topic)
    idx_schema = json.loads(PATHS.node_index_schema.read_text(encoding="utf-8"))
    Draft202012Validator(idx_schema).validate(
        json.loads(cfg.node_index_file.read_text(encoding="utf-8"))
    )
    assert validate_topic_descriptions(topic) == []
    assert lint_paths([cfg.node_index_file, cfg.gate_logic_file, cfg.descriptions_file]) == []


@pytest.mark.parametrize(
    ("topic", "min_checks"),
    [
        ("asc606", 70),
        ("asc842", 30),
        ("asc718", 100),
        ("asc805", 120),
        ("asc350", 50),
    ],
)
def test_gate_logic_live_rego_parity_across_all_conformance_examples(
    topic: str,
    min_checks: int,
) -> None:
    results = verify_conformance_parity(topic)
    assert len(results) >= min_checks
    mismatches = [r for r in results if not r.matched]
    assert mismatches == [], (
        f"{topic} live Rego parity mismatches: "
        + "; ".join(
            f"{m.example_id}/{m.gate_id} opa={m.opa_verdict} gl={m.gate_logic_verdict}"
            for m in mismatches
        )
    )


@pytest.mark.parametrize(
    ("topic", "expected_active_nodes", "expected_gates"),
    [
        ("asc606", 298, 29),
        ("asc842", 180, 9),
        ("asc718", 81, 10),
        ("asc805", 84, 10),
        ("asc350", 83, 10),
    ],
)
def test_pointer_blind_descriptions_active_node_parity_and_zero_ip_violations(
    topic: str,
    expected_active_nodes: int,
    expected_gates: int,
) -> None:
    packets = extract_pointer_blind_gate_packets(topic)
    assert len(packets) == expected_gates
    for gid, pkt in packets.items():
        assert not CITATION_LEAK_RE.search(pkt["stripped_rego_excerpt"]), (
            f"Citation leaked into pointer-blind packet for {gid}"
        )

    errors = validate_topic_descriptions(topic)
    assert errors == [], f"{topic} description validation errors: {errors}"

    desc_path = get_topic(topic).descriptions_file
    desc_doc = json.loads(desc_path.read_text(encoding="utf-8"))
    manifest_schema = json.loads(
        (PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8")
    )
    allowed_provenance = set(
        manifest_schema["$defs"]["node_description"]["properties"]["provenance"]["enum"]
    )
    assert len(desc_doc["nodes"]) == expected_active_nodes
    assert all(
        entry["provenance"] in allowed_provenance
        for entry in desc_doc["nodes"].values()
    )
    assert all(
        isinstance(entry.get("source_rego_sha256"), str) and len(entry["source_rego_sha256"]) == 64
        for entry in desc_doc["nodes"].values()
    )

    assert lint_paths([PATHS.metadata_dir]) == []


@pytest.mark.parametrize(
    ("topic", "expected_nodes", "expected_gates"),
    [
        ("asc606", 298, 29),
        ("asc842", 180, 9),
        ("asc718", 81, 10),
        ("asc805", 84, 10),
        ("asc350", 83, 10),
    ],
)
def test_tree_manifest_embeds_descriptions_and_gate_decision_logic(
    topic: str,
    expected_nodes: int,
    expected_gates: int,
) -> None:
    manifest = build_tree_manifest(topic=topic)
    schema = json.loads((PATHS.schemas_dir / "tree_manifest.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(manifest)
    allowed_provenance = set(
        schema["$defs"]["node_description"]["properties"]["provenance"]["enum"]
    )

    assert len(manifest["nodes"]) == expected_nodes
    gate_count = 0
    for node in manifest["nodes"]:
        assert isinstance(node["display_label"], str) and len(node["display_label"]) >= 2
        assert "predicate_label" in node
        desc = node["description"]
        assert desc["provenance"] in allowed_provenance
        assert len(desc["what_it_is"]) >= 10
        assert len(desc["why_it_matters"]) >= 10
        assert len(desc["goal"]) >= 10
        if node["node_type"] == "GATE":
            gate_count += 1
            assert "decision_logic" in node
            assert node["decision_logic"]["gate_id"] == node["id"]
        else:
            assert "decision_logic" not in node
    assert gate_count == expected_gates


def test_strict_engine_isolation_zero_metadata_in_core_schemas_or_opa_data() -> None:
    schema_paths = [
        schema_path
        for cfg in load_topics(status="active")
        for schema_path in cfg.schema_files
    ]
    assert len(schema_paths) >= 4
    for schema_path in schema_paths:
        raw = schema_path.read_text(encoding="utf-8")
        assert '"decision_logic"' not in raw
        assert '"what_it_is"' not in raw
        assert '"predicate_label"' not in raw

    for data_file in PATHS.data_dir.glob("*.json"):
        doc = json.loads(data_file.read_text(encoding="utf-8"))
        for forbidden in ("gate_logic", "descriptions", "decision_logic"):
            assert forbidden not in doc


def _is_leaf_required_in_schema(schema_doc: dict, json_path: str) -> bool:
    """Return True iff every ancestor object along ``json_path`` AND the leaf itself are required."""
    defs = schema_doc.get("$defs", {})
    segments = [s for s in json_path.strip("/").split("/") if s]
    node = schema_doc
    for seg in segments[:-1]:
        is_arr = seg.endswith("[]")
        key = seg[:-2] if is_arr else seg
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
        if key not in node.get("required", []):
            return False
        node = node.get("properties", {}).get(key, {})
        if is_arr:
            node = node.get("items", {})
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
    leaf_key = segments[-1].replace("[]", "")
    return leaf_key in node.get("required", [])


@pytest.mark.parametrize("topic", list(active_topic_ids()))
def test_zero_not_eq_yes_and_no_is_null_on_required_leaves(topic: str) -> None:
    topic_cfg = get_topic(topic)
    idx_path = topic_cfg.node_index_file
    gl_path = topic_cfg.gate_logic_file
    idx = json.loads(idx_path.read_text(encoding="utf-8"))
    gl = json.loads(gl_path.read_text(encoding="utf-8"))

    schema_cache: dict[str, dict] = {}
    required_leaf_ids: set[str] = set()
    for leaf in idx["leaves"]:
        if leaf["status"] != "ACTIVE":
            continue
        sf = leaf["schema_file"]
        if sf not in schema_cache:
            schema_cache[sf] = json.loads((PATHS.schemas_dir / sf).read_text(encoding="utf-8"))
        if _is_leaf_required_in_schema(schema_cache[sf], leaf["json_path"]):
            required_leaf_ids.add(leaf["node_id"])

    def _walk(expr: dict, gate_id: str, branch_id: str, under_not: bool = False) -> None:
        op = expr.get("op")
        if op == "NOT":
            _walk(expr["operand"], gate_id, branch_id, under_not=True)
        elif op in {"ALL_OF", "ANY_OF"}:
            for sub in expr.get("operands", []):
                _walk(sub, gate_id, branch_id, under_not=under_not)
        elif op == "LEAF":
            lid = expr["leaf_id"]
            comp = expr["comparator"]
            if under_not and comp == "EQ" and expr.get("value") == "YES":
                raise AssertionError(
                    f"{topic} {gate_id}/{branch_id}: forbidden NOT({lid} == 'YES') form; use explicit 'NO'."
                )
            if comp == "IS_NULL" and lid in required_leaf_ids:
                raise AssertionError(
                    f"{topic} {gate_id}/{branch_id}: forbidden IS_NULL on required leaf {lid}."
                )

    for gid, gspec in gl["gates"].items():
        if "precondition" in gspec:
            _walk(gspec["precondition"], gid, "precondition")
        for br in gspec["branches"]:
            _walk(br["when"], gid, br["branch_id"])

    if topic == "asc842":
        # Verify schema itself refuses null or missing purchase_option_exists / purchase_option_reasonably_certain
        core_schema = schema_cache["asc842_lease_core.schema.json"]
        tr_props = core_schema["properties"]["facts"]["properties"]["term_and_rate"]
        assert "purchase_option_exists" in tr_props["required"]
        assert "purchase_option_reasonably_certain" in tr_props["required"]
        assert tr_props["properties"]["purchase_option_exists"]["$ref"] == "#/$defs/triStateOrLegacyBool"
        assert tr_props["properties"]["purchase_option_reasonably_certain"]["$ref"] == "#/$defs/triStateOrLegacyBool"
