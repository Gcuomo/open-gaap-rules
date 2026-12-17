"""Tests for immutable ASC606-* node index registry, minting idempotency, and KnowledgeBaseLoader."""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from open_gaap_rules.knowledge.loader import KnowledgeBaseLoader
from open_gaap_rules.paths import get_engine_paths, get_knowledge_dir, get_metadata_dir, load_topics
from open_gaap_rules.verifiers.evidence_checklist import (
    build_grouped_checklist,
    extract_schema_leaf_annotations,
    render_checklist_markdown,
)
from open_gaap_rules.verifiers.ip_linter import lint_paths

PATHS = get_engine_paths()
SCRIPTS_DIR = PATHS.engine_root / "scripts"
LEAF_ID_RE = re.compile(r"^ASC606-L\d{4}$")
ALL_ID_RE = re.compile(r"^(ASC\d{3}|IFRS\d{2})-(R|B|G|L|H)\d{3,4}$")


def test_100_percent_of_256_leaves_carry_unique_valid_x_node_id_and_sync_registry() -> None:
    assert get_metadata_dir() == PATHS.metadata_dir
    assert get_knowledge_dir() == PATHS.knowledge_dir
    assert PATHS.node_index_path.exists()

    registry = json.loads(PATHS.node_index_path.read_text(encoding="utf-8"))
    index_schema = json.loads(PATHS.node_index_schema.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(registry)

    schema_leaves = [
        *extract_schema_leaf_annotations(PATHS.contract_core_schema),
        *extract_schema_leaf_annotations(PATHS.mod_primitives_schema),
    ]
    assert len(schema_leaves) == 259

    schema_ids = [leaf.node_id for leaf in schema_leaves]
    assert all(isinstance(nid, str) and LEAF_ID_RE.match(nid) for nid in schema_ids)
    # 237 canonical active leaves (22 mirrored mod_primitives paths alias canonical core IDs)
    assert len(set(schema_ids)) == 237

    # Bidirectional sync with metadata/asc606_node_index.json (primary + alias_paths)
    active_reg_nodes = [n for n in registry["nodes"] if n["status"] == "ACTIVE"]
    active_reg_leaves = [l for l in registry["leaves"] if l["status"] == "ACTIVE"]
    deprecated_reg_leaves = [l for l in registry["leaves"] if l["status"] == "DEPRECATED"]
    assert len(active_reg_nodes) == 61  # 1 R + 7 B + 29 G + 24 H
    assert len(active_reg_leaves) == 237
    assert len(deprecated_reg_leaves) == 22
    assert len(active_reg_nodes) + len(active_reg_leaves) == 298

    non_leaf_ids = {n["node_id"] for n in active_reg_nodes}
    gate_ids = {n["node_id"] for n in active_reg_nodes if n["node_type"] == "GATE"}
    assert all(ALL_ID_RE.match(nid) for nid in non_leaf_ids)
    for n in active_reg_nodes:
        if n["node_type"] == "ROOT":
            assert n["parent_id"] is None
        else:
            assert n["parent_id"] in non_leaf_ids

    reg_leaf_by_key: dict[tuple[str, str], dict] = {}
    for l in active_reg_leaves:
        reg_leaf_by_key[(l["schema_file"], l["json_path"])] = l
        for alias in l.get("alias_paths", []):
            reg_leaf_by_key[(alias["schema_file"], alias["json_path"])] = l
    for leaf in schema_leaves:
        reg_entry = reg_leaf_by_key[(leaf.schema_name, leaf.json_path)]
        assert reg_entry["node_id"] == leaf.node_id
        assert reg_entry["parent_gate_id"] in gate_ids
        assert leaf.display_order == reg_entry["display_order"]

    # Monotonic next_sequence counters strictly exceed max minted IDs
    seq = registry["next_sequence"]
    assert seq["R"] == 2
    assert seq["B"] == 8
    assert seq["G"] == 30
    assert seq["L"] == 260
    assert seq["H"] == 25

    # Evidence checklist surfaces Node ID and Order in Markdown and JSON
    checklist = build_grouped_checklist()
    assert checklist["total_leaves"] == 259
    md = render_checklist_markdown(checklist)
    assert "| Node ID | Order |" in md
    assert "`ASC606-L0001`" in md


def test_mint_node_ids_is_idempotent_on_rerun() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "mint_node_ids.py"), "--dry-run"],
        cwd=str(PATHS.engine_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    summary = json.loads(proc.stdout)
    assert summary["total_active_nodes"] == 298
    assert summary["active_leaves"] == 237
    assert summary["minted_new_leaves"] == 0


def test_canonical_concept_per_leaf_zero_duplicates_across_both_topics() -> None:
    allowed_generic = {"description", "item_id"}
    active_topics = load_topics(status="active")
    assert {cfg.id for cfg in active_topics} >= {"asc606", "asc842"}
    for cfg in active_topics:
        topic = cfg.id
        idx_path = cfg.node_index_file
        desc_path = cfg.descriptions_file
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
        desc = json.loads(desc_path.read_text(encoding="utf-8"))["nodes"]
        seen_props: dict[str, str] = {}
        seen_labels: dict[str, str] = {}
        for leaf in idx["leaves"]:
            if leaf["status"] != "ACTIVE":
                continue
            nid = leaf["node_id"]
            prop = leaf["json_path"].split("/")[-1]
            if prop not in allowed_generic:
                assert prop not in seen_props, (
                    f"Duplicate active leaf property '{prop}' in {topic}: {seen_props[prop]} vs {nid}"
                )
                seen_props[prop] = nid
            lbl = desc[nid]["display_label"]
            assert lbl not in seen_labels, (
                f"Duplicate active leaf display_label '{lbl}' in {topic}: {seen_labels[lbl]} vs {nid}"
            )
            seen_labels[lbl] = nid


def test_contagion_spec_referential_integrity_across_leaves_policy_and_shared_context() -> None:
    registry = json.loads(PATHS.node_index_path.read_text(encoding="utf-8"))
    policy = json.loads(PATHS.company_policy.read_text(encoding="utf-8"))["company_policy"]
    shared_ctx_schema = json.loads(PATHS.shared_context_schema.read_text(encoding="utf-8"))
    cohort_props = shared_ctx_schema["properties"]["cohorts"]["properties"]

    active_leaf_ids = {
        str(l["node_id"]) for l in registry["leaves"] if l["status"] == "ACTIVE"
    }
    contagion_nodes = [n for n in registry["nodes"] if "contagion_specs" in n]
    assert {n["node_id"] for n in contagion_nodes} == {
        "ASC606-G012",
        "ASC606-G014",
        "ASC606-G021",
    }

    for node in contagion_nodes:
        specs = node["contagion_specs"]
        assert isinstance(specs, list) and len(specs) == 1
        for spec in specs:
            assert spec["authority_pointer"].startswith("ASC 606-")
            # 1. Every referenced leaf ID must be ACTIVE in metadata/asc606_node_index.json
            assert spec["action_delta_leaf_id"] in active_leaf_ids
            if spec["trailing_numerator_leaf_id"] is not None:
                assert spec["trailing_numerator_leaf_id"] in active_leaf_ids
            if spec["trailing_denominator_leaf_id"] is not None:
                assert spec["trailing_denominator_leaf_id"] in active_leaf_ids
            for eh_id in spec["escape_hatch_leaf_ids"]:
                assert eh_id in active_leaf_ids

            # 2. policy_threshold_key must resolve cleanly to a numeric threshold in company_policy.json
            cur = policy
            for seg in spec["policy_threshold_key"].split("."):
                assert isinstance(cur, dict) and seg in cur, (
                    f"Missing policy_threshold_key segment '{seg}' in {spec['policy_threshold_key']}"
                )
                cur = cur[seg]
            assert isinstance(cur, (int, float)) and not isinstance(cur, bool)

            # 3. cohort_key_path must resolve cleanly in schemas/shared_context.schema.json
            prefix = "shared_context.cohorts."
            assert spec["cohort_key_path"].startswith(prefix)
            cohort_field = spec["cohort_key_path"][len(prefix) :]
            assert cohort_field in cohort_props, f"Unknown cohort key '{cohort_field}'"


def test_starter_knowledge_cards_validate_link_and_pass_ip_linter() -> None:
    active_ids: set[str] = set()
    for cfg in load_topics(status="active"):
        reg = json.loads(cfg.node_index_file.read_text(encoding="utf-8"))
        active_ids.update(n["node_id"] for n in reg["nodes"] if n["status"] == "ACTIVE")
        active_ids.update(l["node_id"] for l in reg["leaves"] if l["status"] == "ACTIVE")

    disk_active_cards = [
        p
        for p in sorted((PATHS.knowledge_dir / "general").glob("*.json"))
        if json.loads(p.read_text(encoding="utf-8")).get("status") == "ACTIVE"
    ]

    loader = KnowledgeBaseLoader()
    cards = loader.get_all_active_cards()
    assert len(cards) == len(disk_active_cards)
    assert len(loader.get_all_active_cards(namespace="ASC606")) == 5
    assert len(loader.get_all_active_cards(namespace="ASC842")) == 6
    assert len(loader.get_all_active_cards(namespace="ASC718")) == 5
    assert len(loader.get_all_active_cards(namespace="ASC805")) == 5

    card_schema = json.loads(PATHS.knowledge_card_schema.read_text(encoding="utf-8"))
    allowed_provenance = set(card_schema["properties"]["ip_provenance"]["enum"])
    validator = Draft202012Validator(card_schema)
    for card in cards:
        validator.validate(card)
        assert card["node_id"] in active_ids
        assert card["ip_provenance"] in allowed_provenance

    # IP linter passes cleanly across metadata/ and knowledge/
    assert lint_paths([PATHS.metadata_dir, PATHS.knowledge_dir]) == []

    # format_agent_hints produces compact prompt block keyed by node_id
    hint_block = loader.format_agent_hints(
        ["ASC606-L0125", "ASC606-L0179"], industries=["ENTERPRISE_SAAS"]
    )
    assert "[ASC606-L0125 |" in hint_block
    assert "[ASC606-L0179 |" in hint_block


def test_knowledge_loader_overlay_precedence_and_deprecated_node_forwarding(
    tmp_path: Path,
) -> None:
    # Build temporary node index with a DEPRECATED node superseded by ASC606-L0125
    base_index = json.loads(PATHS.node_index_path.read_text(encoding="utf-8"))
    temp_index = copy.deepcopy(base_index)
    temp_index["leaves"].append(
        {
            "node_id": "ASC606-L0999",
            "parent_gate_id": "ASC606-G017",
            "schema_file": "asc606_contract_core.schema.json",
            "json_path": "/facts/legacy_removed_field",
            "canonical_path": "asc606.step5.ip_functionality.legacy_removed_field",
            "x_epistemic_tier": "TIER_2_QUASI_SUBJECTIVE",
            "x_discovery_source": "ENGINEERING_OR_OPS_INQUIRY",
            "display_order": 999,
            "status": "DEPRECATED",
            "superseded_by": ["ASC606-L0125"],
        }
    )
    temp_index_path = tmp_path / "asc606_node_index.json"
    temp_index_path.write_text(json.dumps(temp_index, indent=2), encoding="utf-8")

    # Add an external/private firm overlay directory with a PHARMA_LIFE_SCIENCES overlay card
    private_overlay = tmp_path / "private_kb"
    private_overlay.mkdir()
    overlay_card = {
        "kb_id": "KB-ASC606-L0125-PHARMA_LIFE_SCIENCES-01",
        "node_id": "ASC606-L0125",
        "industry_scope": ["PHARMA_LIFE_SCIENCES"],
        "entry_type": "JUDGMENT_HEURISTIC",
        "title": "Private Overlay: Clinical Formula Compounding Continuity",
        "human_discovery_playbook": [
            "Review R&D regulatory transfer files to confirm whether the licensee can manufacture the compound without ongoing licensor lab support."
        ],
        "agent_prompt_hint": "When a licensed biotech formula retains full manufacturing utility after technology transfer without continuous licensor lab intervention, classify operates_if_vendor_ceases_activity as YES_FULL_UTILITY.",
        "common_traps": [
            "Conflating optional post-transfer clinical consulting with continuous utility-driving IP activities."
        ],
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "status": "ACTIVE",
    }
    (private_overlay / "KB-ASC606-L0125-PHARMA_LIFE_SCIENCES-01.json").write_text(
        json.dumps(overlay_card, indent=2), encoding="utf-8"
    )

    loader = KnowledgeBaseLoader(
        node_index_path=temp_index_path,
        extra_dirs=[private_overlay],
    )

    # Querying the DEPRECATED node ID automatically forwards to ASC606-L0125
    # AND ranks the private overlay card ahead of the public general baseline!
    cards = loader.get_cards_for_node(
        "ASC606-L0999", industries=["PHARMA_LIFE_SCIENCES"], include_general=True
    )
    assert len(cards) == 2
    assert cards[0]["kb_id"] == "KB-ASC606-L0125-PHARMA_LIFE_SCIENCES-01"
    assert cards[1]["kb_id"] == "KB-ASC606-L0125-GENERAL-01"

    # Excluding general returns only the industry-matched private overlay card
    pharma_only = loader.get_cards_for_node(
        "ASC606-L0999", industries=["PHARMA_LIFE_SCIENCES"], include_general=False
    )
    assert [c["kb_id"] for c in pharma_only] == ["KB-ASC606-L0125-PHARMA_LIFE_SCIENCES-01"]
