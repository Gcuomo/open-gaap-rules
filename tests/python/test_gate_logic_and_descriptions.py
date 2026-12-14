"""Tests for Declarative Gate Logic, Live OPA Rego Parity, and Pointer-Blind Node Descriptions."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths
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


@pytest.mark.parametrize("topic", ["asc606", "asc842"])
def test_gate_logic_referential_integrity_and_predicate_labels(topic: str) -> None:
    errors = verify_gate_logic_integrity(topic, check_descriptions=True)
    assert errors == [], f"{topic} gate_logic integrity errors: {errors}"


@pytest.mark.parametrize(
    ("topic", "min_checks"),
    [
        ("asc606", 70),
        ("asc842", 30),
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

    desc_path = (
        PATHS.asc842_descriptions_path if topic == "asc842" else PATHS.asc606_descriptions_path
    )
    desc_doc = json.loads(desc_path.read_text(encoding="utf-8"))
    assert len(desc_doc["nodes"]) == expected_active_nodes
    assert all(
        entry["provenance"] == "REGO_DERIVED_AI_DRAFT"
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

    assert len(manifest["nodes"]) == expected_nodes
    gate_count = 0
    for node in manifest["nodes"]:
        assert isinstance(node["display_label"], str) and len(node["display_label"]) >= 2
        assert "predicate_label" in node
        desc = node["description"]
        assert desc["provenance"] == "REGO_DERIVED_AI_DRAFT"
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
    for schema_path in (
        PATHS.contract_core_schema,
        PATHS.mod_primitives_schema,
        PATHS.asc842_lease_core_schema,
        PATHS.asc842_mod_primitives_schema,
    ):
        raw = schema_path.read_text(encoding="utf-8")
        assert '"decision_logic"' not in raw
        assert '"what_it_is"' not in raw
        assert '"predicate_label"' not in raw

    for data_file in PATHS.data_dir.glob("*.json"):
        doc = json.loads(data_file.read_text(encoding="utf-8"))
        for forbidden in ("gate_logic", "descriptions", "decision_logic"):
            assert forbidden not in doc
