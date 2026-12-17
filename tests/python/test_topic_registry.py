"""Tests for the centralized data-driven topic registry (governance/topics.json)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.paths import (
    active_topic_ids,
    get_engine_paths,
    get_topic,
    load_topics,
)
from open_gaap_rules.topics import load_topics_document
from open_gaap_rules.verifiers.governance import (
    check_tier_a_submitter,
    load_contributors_allowlist,
)
from open_gaap_rules.verifiers.proposal_validator import validate_proposal_bundle

PATHS = get_engine_paths()
REPO_ROOT = PATHS.engine_root


def test_topics_json_conforms_to_schema_with_unique_ids_and_order() -> None:
    schema = json.loads(PATHS.topics_schema.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)

    doc = load_topics_document(REPO_ROOT)
    Draft202012Validator(schema).validate(doc)

    assert doc["schema_version"] == "1.0.0"
    topics = doc["topics"]
    assert len(topics) >= 2

    ids = [t["id"] for t in topics]
    orders = [t["order"] for t in topics]
    assert len(ids) == len(set(ids)), f"Duplicate topic IDs found: {ids}"
    assert len(orders) == len(set(orders)), f"Duplicate topic orders found: {orders}"

    # load_topics returns entries sorted by display order
    active = load_topics(status="active", repo_root=REPO_ROOT)
    assert [t.order for t in active] == sorted(t.order for t in active)
    assert [t.id for t in active][:2] == ["asc606", "asc842"]
    assert active_topic_ids(repo_root=REPO_ROOT) == tuple(t.id for t in active)

    # All-status loader returns at least all active topics
    all_topics = load_topics(status=None, repo_root=REPO_ROOT)
    assert len(all_topics) == len(topics)

    # Every topic exposes valid FASB category and maturity metadata
    allowed_categories = set(schema["properties"]["topics"]["items"]["properties"]["category"]["enum"])
    allowed_maturities = set(schema["properties"]["topics"]["items"]["properties"]["maturity"]["enum"])
    by_id = {t.id: t for t in all_topics}
    for t in all_topics:
        assert t.category in allowed_categories
        assert t.maturity in allowed_maturities
    assert (by_id["asc606"].category, by_id["asc606"].maturity) == ("Revenue", "v0.1_draft")
    assert (by_id["asc842"].category, by_id["asc842"].maturity) == ("Broad Transactions", "v0.1_draft")
    assert (by_id["asc718"].category, by_id["asc718"].maturity) == ("Expenses", "v0.1_draft")
    assert (by_id["asc805"].category, by_id["asc805"].maturity) == ("Broad Transactions", "v0.1_draft")
    assert (by_id["asc810"].category, by_id["asc810"].maturity) == ("Broad Transactions", "v0.1_draft")

    # Invalid category or maturity is rejected by schema
    for field, bad_val in (("category", "Invalid Area"), ("maturity", "beta")):
        bad_doc = copy.deepcopy(doc)
        bad_doc["topics"][0][field] = bad_val
        with pytest.raises(ValidationError):
            Draft202012Validator(schema).validate(bad_doc)


def test_every_active_topic_paths_exist_on_disk() -> None:
    active = load_topics(status="active", repo_root=REPO_ROOT)
    assert active, "Expected at least one active topic in governance/topics.json"

    for cfg in active:
        assert cfg.policy_dir_path.is_dir(), f"{cfg.id} missing policy_dir: {cfg.policy_dir_path}"
        assert cfg.descriptions_file.is_file(), f"{cfg.id} missing descriptions_path: {cfg.descriptions_file}"
        assert cfg.node_index_file.is_file(), f"{cfg.id} missing node_index_path: {cfg.node_index_file}"
        assert cfg.gate_logic_file.is_file(), f"{cfg.id} missing gate_logic_path: {cfg.gate_logic_file}"
        assert cfg.bundle_dir_path.is_dir(), f"{cfg.id} missing bundle_dir: {cfg.bundle_dir_path}"
        assert (cfg.bundle_dir_path / "tree_manifest.json").is_file(), (
            f"{cfg.id} missing tree_manifest.json in {cfg.bundle_dir_path}"
        )
        assert cfg.conformance_dir_path.is_dir(), (
            f"{cfg.id} missing conformance_dir: {cfg.conformance_dir_path}"
        )
        assert cfg.core_schema_file.is_file(), f"{cfg.id} missing core_schema_path: {cfg.core_schema_file}"
        assert cfg.schema_files, f"{cfg.id} must declare at least one schema_paths entry"
        for sf in cfg.schema_files:
            assert sf.is_file(), f"{cfg.id} missing schema file: {sf}"
        for rel_src in cfg.opa_source_paths:
            src = REPO_ROOT / rel_src
            assert src.exists(), f"{cfg.id} missing opa_source_path: {src}"

        # Root node ID matches node index ROOT entry
        idx = json.loads(cfg.node_index_file.read_text(encoding="utf-8"))
        root_ids = [n["node_id"] for n in idx["nodes"] if n["node_type"] == "ROOT"]
        assert cfg.root_node_id in root_ids


def test_get_topic_case_insensitive_and_unknown_raises() -> None:
    t606 = get_topic("ASC606")
    t842 = get_topic("asc842")
    assert t606.id == "asc606"
    assert t606.namespace == "ASC606"
    assert t842.id == "asc842"
    assert t842.namespace == "ASC842"

    # Backward-compatible EnginePaths attributes resolve identically to registry
    assert PATHS.node_index_path == t606.node_index_file
    assert PATHS.asc842_node_index_path == t842.node_index_file
    assert PATHS.asc606_gate_logic_path == t606.gate_logic_file
    assert PATHS.asc842_gate_logic_path == t842.gate_logic_file
    assert PATHS.asc606_descriptions_path == t606.descriptions_file
    assert PATHS.asc842_descriptions_path == t842.descriptions_file

    with pytest.raises(ValueError, match="Unknown topic"):
        get_topic("asc999")


def test_every_contributor_topic_exists_in_topics_registry() -> None:
    registered_ids = {t.id for t in load_topics(status=None, repo_root=REPO_ROOT)}
    allowlist = load_contributors_allowlist(REPO_ROOT)

    for entry in allowlist["contributors"]:
        for topic_id in entry["topics"]:
            assert topic_id in registered_ids, (
                f"Contributor '{entry['github_handle']}' references unregistered topic '{topic_id}'"
            )


def test_inactive_or_unknown_topic_rejected_by_governance_and_proposal_validator() -> None:
    # Contributor explicitly granted asc326 in allowlist, yet asc326 is NOT active in governance/topics.json
    allowlist: dict[str, Any] = {
        "schema_version": "1.0.0",
        "contributors": [
            {
                "github_handle": "Gcuomo",
                "roles": ["tier_a_submitter", "tier_a_moderator"],
                "topics": ["asc606", "asc842", "asc326"],
                "active": True,
                "added_at": "2026-12-15",
            }
        ],
    }
    gov_res = check_tier_a_submitter(
        allowlist,
        issue_author="Gcuomo",
        topic="asc326",
        claimed_handle="Gcuomo",
        active_topics=active_topic_ids(repo_root=REPO_ROOT),
    )
    assert gov_res.allowed is False
    assert gov_res.code == "INACTIVE_OR_UNKNOWN_TOPIC"
    assert gov_res.is_unauthorized_submitter is False

    # Proposal bundle with slug-valid but inactive/unregistered topic asc326 fails Stage 2 validation
    bundle: dict[str, Any] = {
        "schema_version": "1.0.0",
        "proposal_id": "prop-topic001",
        "tier": "TIER_A_TEXT_PATCH",
        "topic": "asc326",
        "base_engine_git_sha": "deadbeef",
        "base_manifest_sha256": "0" * 64,
        "submitted_by": {"github_handle": "Gcuomo"},
        "clean_room_attestation": {
            "original_work_confirmed": True,
            "no_copyrighted_prose_confirmed": True,
        },
        "summary": "Attempt edit on inactive topic.",
        "rationale": "Should be rejected until topic is active in governance/topics.json.",
        "authority_pointers": ["ASC 326-20-30-1"],
        "tier_a_patches": [
            {
                "patch_type": "EDIT_DESCRIPTION_FIELD",
                "node_id": "ASC326-R001",
                "field": "goal",
                "new_value": "Evaluate credit loss measurement scope.",
            }
        ],
    }
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert report.valid is False
    assert any(e.code == "INACTIVE_OR_UNKNOWN_TOPIC" for e in report.errors)


def test_notify_web_deploy_workflow_watches_topics_registry() -> None:
    wf_text = (REPO_ROOT / ".github" / "workflows" / "notify-web-deploy.yml").read_text(
        encoding="utf-8"
    )
    assert "governance/topics.json" in wf_text
    assert "governance/contributors.json" in wf_text
