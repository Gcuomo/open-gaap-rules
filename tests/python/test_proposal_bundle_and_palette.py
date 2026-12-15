"""Tests for Manifest Palette Enrichment, ProposalBundle v1.0.0 Validator, Compiler, and Tier A Applier."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths, get_topic
from open_gaap_rules.verifiers.ip_linter import lint_document
from open_gaap_rules.verifiers.proposal_validator import (
    LLM_FSM_MAX_BYTES,
    apply_tier_a_proposal,
    validate_proposal_bundle,
)

REPO_ROOT = get_engine_paths().engine_root


def _current_head_sha() -> str:
    return (
        subprocess.check_output(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], text=True)
        .strip()
    )


def _current_manifest_sha(topic: str) -> str:
    manifest_path = get_topic(topic).bundle_dir_path / "tree_manifest.json"
    return hashlib.sha256(manifest_path.read_bytes()).hexdigest()


def _base_bundle(tier: str, topic: str = "asc842") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "proposal_id": "prop-test00001",
        "tier": tier,
        "topic": topic,
        "base_engine_git_sha": _current_head_sha(),
        "base_manifest_sha256": _current_manifest_sha(topic),
        "submitted_by": {
            "github_handle": "cpa-reviewer",
            "display_credit": "CPA Reviewer",
        },
        "clean_room_attestation": {
            "original_work_confirmed": True,
            "no_copyrighted_prose_confirmed": True,
        },
        "summary": "Clarify lease construction control documentation.",
        "rationale": "Improves practitioner clarity without duplicating external authoritative prose.",
        "authority_pointers": ["ASC 842-40-55-5"],
    }


def _make_temp_repo_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "open-gaap-rules"
    for folder in ("schemas", "metadata", "data", "knowledge", "governance"):
        shutil.copytree(REPO_ROOT / folder, dst / folder)
    dist_src = REPO_ROOT / "dist"
    if dist_src.exists():
        shutil.copytree(dist_src, dst / "dist")
    return dst


# =============================================================================
# Manifest Palette & Node Enrichment Tests
# =============================================================================


@pytest.mark.parametrize("topic,prefix,other_prefix", [
    ("asc606", "ASC606-", "ASC842-"),
    ("asc842", "ASC842-", "ASC606-"),
])
def test_manifest_palette_value_schema_and_rego_module(
    topic: str, prefix: str, other_prefix: str
) -> None:
    manifest_path = REPO_ROOT / "dist" / f"{topic}-bundle" / "tree_manifest.json"
    manifest_schema = json.loads(
        (REPO_ROOT / "schemas" / "tree_manifest.schema.json").read_text(encoding="utf-8")
    )
    raw = manifest_path.read_text(encoding="utf-8")
    assert other_prefix not in raw, f"Cross-topic node-ID bleed detected in {topic} manifest!"

    manifest = json.loads(raw)
    Draft202012Validator(manifest_schema).validate(manifest)
    assert lint_document(manifest, source=str(manifest_path)) == []

    # 100% of active leaves carry valid value_schema (incl. required bool); 100% of active gates carry rego_module
    leaf_count = 0
    gate_count = 0
    leaves_by_id: dict[str, dict[str, Any]] = {}
    for node in manifest["nodes"]:
        nid = str(node["id"])
        assert nid.startswith(prefix)
        if node["status"] != "ACTIVE":
            continue
        if node["node_type"] == "LEAF":
            leaf_count += 1
            leaves_by_id[nid] = node
            vs = node.get("value_schema")
            assert isinstance(vs, dict), f"Leaf {nid} missing value_schema"
            assert vs["kind"] in {
                "TRI_STATE",
                "ENUM",
                "BOOLEAN",
                "INTEGER",
                "DECIMAL_USD",
                "DECIMAL_PCT",
                "STRING",
                "DATE",
            }
            assert isinstance(vs["nullable"], bool)
            assert isinstance(vs["required"], bool), f"Leaf {nid} missing value_schema.required bool"
            if vs["kind"] == "ENUM":
                assert len(vs.get("enum_values", [])) >= 1
        elif node["node_type"] == "GATE":
            gate_count += 1
            rmod = node.get("rego_module")
            assert isinstance(rmod, str) and rmod.startswith(f"rego/usgaap/{topic}/") and rmod.endswith(".rego")

    assert leaf_count > 0
    assert gate_count > 0
    if topic == "asc842":
        assert leaves_by_id["ASC842-L0064"]["value_schema"]["required"] is True
        assert leaves_by_id["ASC842-L0065"]["value_schema"]["required"] is True
        assert leaves_by_id["ASC842-L0091"]["value_schema"]["required"] is False
        assert leaves_by_id["ASC842-L0106"]["value_schema"]["required"] is False

    # Top-level palette_catalog populated and topic-scoped
    pal = manifest["palette_catalog"]
    assert len(pal["policy_keys"]) > 0
    assert len(pal["shared_context_paths"]) > 0
    assert len(pal["computed_metrics"]) > 0
    assert len(pal["handoff_ports"]) > 0

    if topic == "asc842":
        assert all(p["key"].startswith("asc842.") for p in pal["policy_keys"])
    else:
        assert all(
            p["key"].startswith(("asc606.", "asc340_40.")) for p in pal["policy_keys"]
        )

    for metric in pal["computed_metrics"]:
        assert all(lid.startswith(prefix) for lid in metric["input_leaf_ids"])


# =============================================================================
# Stage 2 ProposalBundle Validation Scenarios (10+ Required Scenarios)
# =============================================================================


def test_scenario_1_valid_tier_a_edit_description_and_apply(tmp_path: Path) -> None:
    bundle = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    bundle["tier_a_patches"] = [
        {
            "patch_type": "EDIT_DESCRIPTION_FIELD",
            "node_id": "ASC842-G007",
            "field": "goal",
            "new_value": "Determine whether the lessee controls the asset during construction before commencement.",
        }
    ]

    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert report.valid, report.errors
    assert report.checks["schema_validation"] == "PASS"
    assert report.checks["ip_linter"] == "PASS"
    assert report.checks["topic_isolation"] == "PASS"

    # Dry-run apply touches nothing on real repo
    dry_paths = apply_tier_a_proposal(bundle, REPO_ROOT, dry_run=True)
    assert dry_paths == ["metadata/asc842_descriptions.json"]

    # Live apply on isolated temp repo updates description + upgrades provenance
    temp_repo = _make_temp_repo_copy(tmp_path)
    touched = apply_tier_a_proposal(bundle, temp_repo, dry_run=False)
    assert touched == ["metadata/asc842_descriptions.json"]
    updated_desc = json.loads(
        (temp_repo / "metadata" / "asc842_descriptions.json").read_text(encoding="utf-8")
    )
    entry = updated_desc["nodes"]["ASC842-G007"]
    assert entry["goal"] == bundle["tier_a_patches"][0]["new_value"]
    assert entry["provenance"] == "CPA_REVIEWED"


def test_scenario_2_valid_tier_a_add_knowledge_card(tmp_path: Path) -> None:
    bundle = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    bundle["tier_a_patches"] = [
        {
            "patch_type": "ADD_KNOWLEDGE_CARD",
            "node_id": "ASC842-G005",
            "card": {
                "industry_scope": ["GENERAL"],
                "entry_type": "PRACTICE_TRAP",
                "title": "Initial Direct Costs Exclude General Internal Overhead",
                "human_discovery_playbook": [
                    "Inspect the closing statement and legal invoices to isolate incremental costs that would not have been incurred had the lease not been executed."
                ],
                "agent_prompt_hint": "Verify whether capitalized initial direct costs include internal salaries or external fees incurred prior to execution.",
                "common_traps": [
                    "Capitalizing fixed internal leasing department payroll or unsuccessful deal fees into initial direct costs."
                ],
                "ip_provenance": "ORIGINAL_CPA_AUTHORED",
            },
        }
    ]

    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert report.valid, report.errors

    temp_repo = _make_temp_repo_copy(tmp_path)
    touched = apply_tier_a_proposal(bundle, temp_repo, dry_run=False)
    assert len(touched) == 1
    assert touched[0].startswith("knowledge/general/KB-ASC842-G005-GENERAL-")
    created = json.loads((temp_repo / touched[0]).read_text(encoding="utf-8"))
    assert created["status"] == "ACTIVE"
    assert created["node_id"] == "ASC842-G005"
    assert lint_document(created, source=touched[0]) == []


def test_scenario_3_invalid_tier_a_stray_root_action_and_malformed_field() -> None:
    # 3a: Stray root "action" key rejected by additionalProperties: false
    b_stray = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    b_stray["action"] = "PATCH_NOW"
    b_stray["tier_a_patches"] = [
        {
            "patch_type": "EDIT_DESCRIPTION_FIELD",
            "node_id": "ASC842-G007",
            "field": "goal",
            "new_value": "Evaluate construction control rights prior to commencement.",
        }
    ]
    r_stray = validate_proposal_bundle(b_stray, REPO_ROOT)
    assert not r_stray.valid
    assert any(e.code == "SCHEMA_VALIDATION_ERROR" for e in r_stray.errors)

    # 3b: Malformed /description/ wrapper segment rejected explicitly
    b_bad_field = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    b_bad_field["tier_a_patches"] = [
        {
            "patch_type": "EDIT_DESCRIPTION_FIELD",
            "node_id": "ASC842-G007",
            "field": "/description/goal",
            "new_value": "Evaluate construction control rights prior to commencement.",
        }
    ]
    r_bad_field = validate_proposal_bundle(b_bad_field, REPO_ROOT)
    assert not r_bad_field.valid
    assert any(e.code == "MALFORMED_DESCRIPTION_FIELD" for e in r_bad_field.errors)


def test_scenario_4_invalid_tier_a_ip_linter_fasb_prose_violation() -> None:
    # 4a: Verbatim statutory FASB phrasing rejected
    b_fasb = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    b_fasb["tier_a_patches"] = [
        {
            "patch_type": "EDIT_DESCRIPTION_FIELD",
            "node_id": "ASC842-G007",
            "field": "what_it_is",
            "new_value": "Per FASB Accounting Standards Codification, a lessee shall recognize a right-of-use asset.",
        }
    ]
    r_fasb = validate_proposal_bundle(b_fasb, REPO_ROOT)
    assert not r_fasb.valid
    assert r_fasb.checks["ip_linter"] == "FAIL"
    assert any(e.code.startswith("IP_LINT_") for e in r_fasb.errors)

    # 4b: Pointer-blind citation embedded in description rejected
    b_cite = _base_bundle("TIER_A_TEXT_PATCH", topic="asc842")
    b_cite["tier_a_patches"] = [
        {
            "patch_type": "EDIT_DESCRIPTION_FIELD",
            "node_id": "ASC842-G007",
            "field": "what_it_is",
            "new_value": "Applies the construction control test described in ASC 842-40-55-5.",
        }
    ]
    r_cite = validate_proposal_bundle(b_cite, REPO_ROOT)
    assert not r_cite.valid
    assert any(e.code == "IP_LINT_POINTER_BLIND_VIOLATION" for e in r_cite.errors)


def _valid_tier_b_bundle() -> dict[str, Any]:
    bundle = _base_bundle("TIER_B_STRUCTURAL", topic="asc842")
    bundle["summary"] = "Add construction escrow override indicator to build-to-suit gate."
    bundle["tier_b_changes"] = {
        "draft_nodes": [
            {
                "draft_id": "DRAFT-L1",
                "kind": "LEAF",
                "parent_id": "ASC842-G007",
                "display_label": "Construction Escrow Control",
                "predicate_label": "lessee holds unilateral construction escrow release authority",
                "what_it_is": "Indicates whether the lessee can unilaterally direct disbursement of construction escrow funds.",
                "why_it_matters": "Unilateral escrow release authority can demonstrate construction-period asset control.",
                "goal": "Capture unilateral escrow release authority for construction control evaluation.",
                "schema_key": "lessee_has_unilateral_construction_escrow_release",
                "parent_json_path": "/facts/build_to_suit",
                "value_schema": {
                    "kind": "TRI_STATE",
                    "nullable": False,
                    "enum_values": ["YES", "NO", "UNCLEAR"],
                },
                "epistemic_tier": "TIER_1_OBJECTIVE",
                "discovery_source": "CONTRACT_TEXT",
            }
        ],
        "gate_logic_edits": [
            {
                "gate_id": "ASC842-G007",
                "evaluation_mode": "FIRST_MATCH_PRECEDENCE",
                "outcomes": [
                    {
                        "outcome_id": "bts_escrow_control",
                        "label": "Lessee controls asset via escrow authority",
                        "verdict_code": "LESSEE_CONTROLS_UNDER_CONSTRUCTION",
                        "when": {
                            "op": "ALL_OF",
                            "operands": [
                                {
                                    "op": "LEAF",
                                    "leaf_id": "DRAFT-L1",
                                    "comparator": "EQ",
                                    "value": "YES",
                                },
                                {
                                    "op": "LEAF",
                                    "leaf_id": "ASC842-L0091",
                                    "comparator": "EQ",
                                    "value": "NO",
                                },
                            ],
                        },
                    },
                    {
                        "outcome_id": "bts_unclear",
                        "label": "Construction control unclear",
                        "verdict_code": "AMBIGUOUS_NEEDS_JUDGMENT",
                        "emitted_handoff_id": "ASC842-H023",
                        "when": {
                            "op": "LEAF",
                            "leaf_id": "DRAFT-L1",
                            "comparator": "EQ",
                            "value": "UNCLEAR",
                        },
                    },
                    {
                        "outcome_id": "bts_no_control",
                        "label": "Lessee does not control asset during construction",
                        "verdict_code": "NO_CONSTRUCTION_CONTROL",
                        "when": {"op": "ELSE"},
                    },
                ],
            }
        ],
        "scenario_tests": [
            {
                "scenario_id": "sc_escrow_controls",
                "description": "Unilateral escrow release with non-flash title triggers construction control.",
                "gate_id": "ASC842-G007",
                "leaf_values": {
                    "DRAFT-L1": "YES",
                    "ASC842-L0091": "NO",
                },
                "expected_outcome_id": "bts_escrow_control",
                "expected_verdict_code": "LESSEE_CONTROLS_UNDER_CONSTRUCTION",
            },
            {
                "scenario_id": "sc_escrow_unclear",
                "description": "Unclear escrow release routes to judgment handoff.",
                "gate_id": "ASC842-G007",
                "leaf_values": {
                    "DRAFT-L1": "UNCLEAR",
                    "ASC842-L0091": "NO",
                },
                "expected_outcome_id": "bts_unclear",
                "expected_verdict_code": "AMBIGUOUS_NEEDS_JUDGMENT",
            },
            {
                "scenario_id": "sc_escrow_none",
                "description": "No escrow authority falls through to no construction control.",
                "gate_id": "ASC842-G007",
                "leaf_values": {
                    "DRAFT-L1": "NO",
                    "ASC842-L0091": "NO",
                },
                "expected_outcome_id": "bts_no_control",
                "expected_verdict_code": "NO_CONSTRUCTION_CONTROL",
            },
        ],
    }
    return bundle


def test_scenario_5_valid_tier_b_draft_leaf_gate_edit_and_scenarios() -> None:
    bundle = _valid_tier_b_bundle()
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert report.valid, report.errors
    assert report.warnings == []
    assert report.checks["scenario_tests"] == "PASS"
    assert report.checks["llm_fsm_byte_guard"] == "PASS"
    assert len(report.scenario_results) == 3
    assert all(s.passed for s in report.scenario_results)

    # Dry-run sequential ID minting matches metadata/asc842_node_index.json next_sequence["L"]
    idx = json.loads((REPO_ROOT / "metadata" / "asc842_node_index.json").read_text(encoding="utf-8"))
    expected_next = f"ASC842-L{idx['next_sequence']['L']:04d}"
    assert report.dry_run_minted_ids == {"DRAFT-L1": expected_next}

    # Transpiled Rego v1 candidate snippet is non-empty and references the draft schema key
    assert "import rego.v1" in report.rego_preview
    assert "input.facts.build_to_suit.lessee_has_unilateral_construction_escrow_release" in report.rego_preview
    assert 'raw_status := "LESSEE_CONTROLS_UNDER_CONSTRUCTION"' in report.rego_preview

    # FSM projection reports exact delta under 30,000 B
    assert report.fsm_projection is not None
    assert report.fsm_projection["within_ceiling"] is True
    assert report.fsm_projection["delta_bytes"] > 0
    assert report.fsm_projection["projected_bytes"] <= LLM_FSM_MAX_BYTES


def test_scenario_6_invalid_tier_b_missing_scenario_tests() -> None:
    bundle = _valid_tier_b_bundle()
    del bundle["tier_b_changes"]["scenario_tests"]
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert not report.valid
    assert report.checks["schema_validation"] == "FAIL"
    assert any("scenario_tests" in e.message for e in report.errors)


def test_scenario_7_invalid_tier_b_cross_topic_reference() -> None:
    bundle = _valid_tier_b_bundle()
    # Inject a direct ASC606-* leaf reference inside an asc842 proposal
    bundle["tier_b_changes"]["gate_logic_edits"][0]["outcomes"][0]["when"]["operands"][1][
        "leaf_id"
    ] = "ASC606-L0001"
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert not report.valid
    assert report.checks["topic_isolation"] == "FAIL"
    assert any(
        e.code == "CROSS_TOPIC_REFERENCE" and "NEW_HANDOFF_PORT" in e.message
        for e in report.errors
    )


def test_scenario_8_invalid_tier_b_unreachable_after_else_and_failing_scenario() -> None:
    # 8a: Unreachable outcome placed after ELSE
    b_unreach = _valid_tier_b_bundle()
    b_unreach["tier_b_changes"]["gate_logic_edits"][0]["outcomes"].append(
        {
            "outcome_id": "dead_branch",
            "label": "Unreachable outcome after ELSE",
            "verdict_code": "DEAD_VERDICT",
            "when": {
                "op": "LEAF",
                "leaf_id": "ASC842-L0089",
                "comparator": "EQ",
                "value": "YES",
            },
        }
    )
    r_unreach = validate_proposal_bundle(b_unreach, REPO_ROOT)
    assert not r_unreach.valid
    assert r_unreach.checks["precedence_and_reachability"] == "FAIL"
    assert any(e.code == "UNREACHABLE_OUTCOME_AFTER_ELSE" for e in r_unreach.errors)

    # 8b: Failing scenario verdict assertion
    b_fail_sc = _valid_tier_b_bundle()
    b_fail_sc["tier_b_changes"]["scenario_tests"][0]["expected_verdict_code"] = "WRONG_VERDICT"
    r_fail_sc = validate_proposal_bundle(b_fail_sc, REPO_ROOT)
    assert not r_fail_sc.valid
    assert r_fail_sc.checks["scenario_tests"] == "FAIL"
    assert any(e.code == "SCENARIO_TEST_FAILED" for e in r_fail_sc.errors)


def test_scenario_9_tier_b_unsafe_not_over_tri_state_is_blocking_error(tmp_path: Path) -> None:
    # 9a: Direct NOT(tri_state == "NO") is blocked as a hard error
    bundle = _valid_tier_b_bundle()
    bundle["tier_b_changes"]["gate_logic_edits"][0]["outcomes"][0]["when"] = {
        "op": "NOT",
        "operand": {
            "op": "LEAF",
            "leaf_id": "DRAFT-L1",
            "comparator": "EQ",
            "value": "NO",
        },
    }
    bundle["tier_b_changes"]["scenario_tests"][1]["expected_outcome_id"] = "bts_escrow_control"
    bundle["tier_b_changes"]["scenario_tests"][1]["expected_verdict_code"] = (
        "LESSEE_CONTROLS_UNDER_CONSTRUCTION"
    )
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert not report.valid
    assert report.checks["tri_state_unclear_guard"] == "FAIL"
    assert any(e.code == "UNSAFE_NOT_ON_TRI_STATE" for e in report.errors)

    # 9b: Nested NOT(ALL_OF([L0064 == "YES", L0065 == "YES"])) also blocked, and CLI exits non-zero
    b_nested = _valid_tier_b_bundle()
    b_nested["tier_b_changes"]["gate_logic_edits"][0]["outcomes"][0]["when"] = {
        "op": "NOT",
        "operand": {
            "op": "ALL_OF",
            "operands": [
                {"op": "LEAF", "leaf_id": "DRAFT-L1", "comparator": "EQ", "value": "YES"},
                {"op": "LEAF", "leaf_id": "ASC842-L0091", "comparator": "EQ", "value": "YES"},
            ],
        },
    }
    r_nested = validate_proposal_bundle(b_nested, REPO_ROOT)
    assert not r_nested.valid
    assert any(e.code == "UNSAFE_NOT_ON_TRI_STATE" for e in r_nested.errors)

    b_path = tmp_path / "unsafe_not.json"
    b_path.write_text(json.dumps(bundle), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "validate_proposal_bundle.py"), "--bundle", str(b_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0


def test_scenario_11_tier_b_rejects_is_null_on_required_leaf() -> None:
    # 11a: Active globally required leaf ASC842-L0065 rejects IS_NULL
    bundle = _base_bundle("TIER_B_STRUCTURAL", topic="asc842")
    bundle["tier_b_changes"] = {
        "gate_logic_edits": [
            {
                "gate_id": "ASC842-G003",
                "evaluation_mode": "FIRST_MATCH_PRECEDENCE",
                "outcomes": [
                    {
                        "outcome_id": "bad_req_null",
                        "label": "Invalid null check on required purchase option leaf",
                        "verdict_code": "SHORT_TERM_EXEMPT",
                        "when": {
                            "op": "ANY_OF",
                            "operands": [
                                {"op": "LEAF", "leaf_id": "ASC842-L0065", "comparator": "EQ", "value": "NO"},
                                {"op": "LEAF", "leaf_id": "ASC842-L0065", "comparator": "IS_NULL"},
                            ],
                        },
                    },
                    {
                        "outcome_id": "fallback",
                        "label": "Fallback",
                        "verdict_code": "TERM_AND_RATE_DETERMINED",
                        "when": {"op": "ELSE"},
                    },
                ],
            }
        ],
        "scenario_tests": [
            {
                "scenario_id": "sc_null_req",
                "description": "Omitted required leaf should not be allowed via IS_NULL.",
                "gate_id": "ASC842-G003",
                "leaf_values": {},
                "expected_outcome_id": "bad_req_null",
                "expected_verdict_code": "SHORT_TERM_EXEMPT",
            }
        ],
    }
    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert not report.valid
    assert report.checks["type_and_comparator_safety"] == "FAIL"
    assert any(e.code == "IS_NULL_ON_REQUIRED_LEAF" for e in report.errors)

    # 11b: Draft leaf explicitly marked value_schema.required = True also rejects IS_NULL
    b_draft = _valid_tier_b_bundle()
    b_draft["tier_b_changes"]["draft_nodes"][0]["value_schema"]["required"] = True
    b_draft["tier_b_changes"]["gate_logic_edits"][0]["outcomes"][0]["when"] = {
        "op": "LEAF",
        "leaf_id": "DRAFT-L1",
        "comparator": "IS_NULL",
    }
    r_draft = validate_proposal_bundle(b_draft, REPO_ROOT)
    assert not r_draft.valid
    assert any(e.code == "IS_NULL_ON_REQUIRED_LEAF" for e in r_draft.errors)


def test_scenario_12_tier_b_permits_no_or_is_null_on_optional_leaf_and_transpiles() -> None:
    bundle = _valid_tier_b_bundle()
    # ASC842-L0091 (is_momentary_flash_title_only) is optional (required: false)
    bundle["tier_b_changes"]["gate_logic_edits"][0]["outcomes"][0]["when"] = {
        "op": "ALL_OF",
        "operands": [
            {"op": "LEAF", "leaf_id": "DRAFT-L1", "comparator": "EQ", "value": "YES"},
            {
                "op": "ANY_OF",
                "operands": [
                    {"op": "LEAF", "leaf_id": "ASC842-L0091", "comparator": "EQ", "value": "NO"},
                    {"op": "LEAF", "leaf_id": "ASC842-L0091", "comparator": "IS_NULL"},
                ],
            },
        ],
    }
    # Add scenario omitting optional ASC842-L0091 completely -> IS_NULL evaluates True!
    bundle["tier_b_changes"]["scenario_tests"].append(
        {
            "scenario_id": "sc_optional_omitted",
            "description": "Omitted optional flash-title flag evaluates as equivalent to NO via IS_NULL.",
            "gate_id": "ASC842-G007",
            "leaf_values": {
                "DRAFT-L1": "YES",
            },
            "expected_outcome_id": "bts_escrow_control",
            "expected_verdict_code": "LESSEE_CONTROLS_UNDER_CONSTRUCTION",
        }
    )

    report = validate_proposal_bundle(bundle, REPO_ROOT)
    assert report.valid, report.errors
    assert len(report.scenario_results) == 4
    assert all(s.passed for s in report.scenario_results)
    assert (
        'object.get(input.facts.build_to_suit, "is_momentary_flash_title_only", null) == null'
        in report.rego_preview
    )


def test_scenario_10_tier_b_llm_fsm_byte_ceiling_enforced() -> None:
    # ASC 606 core projected baseline is ~27,487 bytes; adding many verbose enum leaves into core exceeds 30,000 B
    bundle = _base_bundle("TIER_B_STRUCTURAL", topic="asc606")
    draft_leaves = []
    for i in range(1, 35):
        draft_leaves.append(
            {
                "draft_id": f"DRAFT-L{i}",
                "kind": "LEAF",
                "parent_id": "ASC606-G001",
                "display_label": f"Extended Attribute {i}",
                "predicate_label": f"extended contract attribute {i} is present",
                "what_it_is": f"Captures extended contract attribute number {i} for screening.",
                "why_it_matters": "Determines whether additional contract screening conditions apply.",
                "goal": "Record extended attribute status for deterministic rule evaluation.",
                "schema_key": f"extended_contract_screening_attribute_value_{i:02d}",
                "parent_json_path": "/facts",
                "value_schema": {
                    "kind": "ENUM",
                    "nullable": False,
                    "enum_values": [
                        f"OPTION_ALPHA_{i:02d}",
                        f"OPTION_BETA_{i:02d}",
                        f"OPTION_GAMMA_{i:02d}",
                        f"OPTION_DELTA_{i:02d}",
                    ],
                },
                "epistemic_tier": "TIER_1_OBJECTIVE",
                "discovery_source": "CONTRACT_TEXT",
            }
        )
    bundle["tier_b_changes"] = {"draft_nodes": draft_leaves}

    report_fail = validate_proposal_bundle(bundle, REPO_ROOT)
    assert not report_fail.valid
    assert report_fail.checks["llm_fsm_byte_guard"] == "FAIL"
    assert report_fail.fsm_projection is not None
    assert report_fail.fsm_projection["projected_bytes"] > LLM_FSM_MAX_BYTES
    assert any(e.code == "LLM_FSM_BYTE_CEILING_EXCEEDED" for e in report_fail.errors)

    # Routing the same leaves to a companion primitives schema keeps core unchanged and passes
    bundle_companion = copy.deepcopy(bundle)
    for dl in bundle_companion["tier_b_changes"]["draft_nodes"]:
        dl["target_schema_file"] = "asc606_mod_primitives.schema.json"
    report_pass = validate_proposal_bundle(bundle_companion, REPO_ROOT)
    assert report_pass.valid, report_pass.errors
    assert report_pass.fsm_projection is not None
    assert report_pass.fsm_projection["delta_bytes"] == 0
    assert report_pass.fsm_projection["within_ceiling"] is True


def test_cli_from_markdown_and_rejects_apply_on_tier_b(tmp_path: Path) -> None:
    bundle = _valid_tier_b_bundle()
    md_path = tmp_path / "issue.md"
    md_path.write_text(
        "### Community Proposal\n\n```json\n" + json.dumps(bundle, indent=2) + "\n```\n",
        encoding="utf-8",
    )
    out_md = tmp_path / "report.md"
    out_json = tmp_path / "report.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "validate_proposal_bundle.py"),
            "--from-markdown",
            str(md_path),
            "--markdown-out",
            str(out_md),
            "--json-out",
            str(out_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "Proposal Moderation Report — `PASS`" in out_md.read_text(encoding="utf-8")
    assert json.loads(out_json.read_text(encoding="utf-8"))["valid"] is True

    # Attempting --apply-tier-a on a Tier B proposal must fail with non-zero exit code
    proc_apply = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "validate_proposal_bundle.py"),
            "--from-markdown",
            str(md_path),
            "--apply-tier-a",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_apply.returncode != 0
