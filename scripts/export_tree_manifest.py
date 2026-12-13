"""Canonical Multi-Topic Decision Tree Manifest Exporter for open-gaap-rules.

Introspects ``metadata/<topic>_node_index.json``, ``schemas/*.json``,
``rego/usgaap/<topic>/**/*.rego``, ``examples/conformance/``, and ``knowledge/``
to emit strictly isolated topic manifests:
- ``dist/asc606-bundle/tree_manifest.json`` (immutable ``ASC606-*`` IDs only)
- ``dist/asc842-bundle/tree_manifest.json`` (immutable ``ASC842-*`` IDs only)

Validated against ``schemas/tree_manifest.schema.json``.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.knowledge.loader import KnowledgeBaseLoader
from open_gaap_rules.paths import get_engine_paths, get_engine_version
from open_gaap_rules.topology import (
    ASC842_GATE_ALLOWED_VERDICTS,
    ASC842_REGO_MODULE_TO_GATE,
    REGO_MODULE_TO_GATE,
    human_label,
    sanitize_segment,
    scan_rego_metadata,
)
from open_gaap_rules.verifiers.evidence_checklist import (
    LEAF_REF_DEFS,
    extract_schema_leaf_annotations,
)
from open_gaap_rules.verifiers.irac_verifier import GATE_ALLOWED_VERDICTS

MANIFEST_SCHEMA_VERSION = "2.1.0"
SUPPORTED_TOPICS: tuple[str, ...] = ("asc606", "asc842")


def _extract_schema_type_and_enum(
    schema_doc: Mapping[str, Any],
    json_path: str,
) -> tuple[str | None, list[Any] | None]:
    """Resolve JSON Schema type and enum values for a leaf JSON path."""
    defs = schema_doc.get("$defs", {})
    segments = [seg for seg in json_path.strip("/").split("/") if seg]
    node: Mapping[str, Any] = schema_doc

    for seg in segments:
        is_array = seg.endswith("[]")
        key = seg[:-2] if is_array else seg
        if "$ref" in node:
            ref_name = str(node["$ref"]).split("/")[-1]
            node = defs.get(ref_name, {})
        props = node.get("properties", {})
        if key not in props:
            return None, None
        node = props[key]
        if is_array:
            node = node.get("items", {})
        if "$ref" in node:
            ref_name = str(node["$ref"]).split("/")[-1]
            if ref_name in LEAF_REF_DEFS:
                if ref_name == "triStateOrLegacyBool":
                    return "tri_state", ["YES", "NO", "UNCLEAR"]
                return "tri_state|null", ["YES", "NO", "UNCLEAR", None]
            node = defs.get(ref_name, {})

    raw_type = node.get("type")
    if isinstance(raw_type, list):
        vtype = "|".join(str(t) for t in raw_type)
    elif raw_type is not None:
        vtype = str(raw_type)
    else:
        vtype = None

    enum_vals = node.get("enum")
    return vtype, (list(enum_vals) if isinstance(enum_vals, list) else None)


def _load_conformance_examples(examples_dir: Path) -> list[dict[str, Any]]:
    examples: list[dict[str, Any]] = []
    if not examples_dir.is_dir():
        return examples
    for ex_file in sorted(examples_dir.glob("*.json")):
        examples.append(json.loads(ex_file.read_text(encoding="utf-8")))
    return examples


def _resolve_topic_config(topic: str) -> dict[str, Any]:
    topic_norm = topic.strip().lower()
    if topic_norm not in SUPPORTED_TOPICS:
        raise ValueError(
            f"Unsupported topic '{topic}'. Expected one of: {', '.join(SUPPORTED_TOPICS)}."
        )
    paths = get_engine_paths()
    if topic_norm == "asc842":
        return {
            "topic": "asc842",
            "namespace": "ASC842",
            "node_index_path": paths.asc842_node_index_path,
            "gate_logic_path": paths.asc842_gate_logic_path,
            "descriptions_path": paths.asc842_descriptions_path,
            "rego_scan_dir": paths.rego_dir / "usgaap" / "asc842",
            "module_to_gate": ASC842_REGO_MODULE_TO_GATE,
            "examples_dir": paths.engine_root / "examples" / "conformance" / "asc842",
            "schema_paths": (
                paths.asc842_lease_core_schema,
                paths.asc842_mod_primitives_schema,
            ),
            "handoff_verdicts": ASC842_GATE_ALLOWED_VERDICTS,
            "handoff_schema_file": paths.asc842_lease_core_schema.name,
            "bundle_dir_name": "asc842-bundle",
        }
    return {
        "topic": "asc606",
        "namespace": "ASC606",
        "node_index_path": paths.node_index_path,
        "gate_logic_path": paths.asc606_gate_logic_path,
        "descriptions_path": paths.asc606_descriptions_path,
        "rego_scan_dir": paths.rego_dir / "usgaap" / "asc606",
        "module_to_gate": REGO_MODULE_TO_GATE,
        "examples_dir": paths.engine_root / "examples" / "conformance",
        "schema_paths": (
            paths.contract_core_schema,
            paths.mod_primitives_schema,
        ),
        "handoff_verdicts": GATE_ALLOWED_VERDICTS,
        "handoff_schema_file": paths.contract_core_schema.name,
        "bundle_dir_name": "asc606-bundle",
    }


def build_tree_manifest(*, topic: str = "asc606") -> dict[str, Any]:
    """Build and schema-validate an isolated immutable-ID decision tree manifest."""
    paths = get_engine_paths()
    cfg = _resolve_topic_config(topic)
    namespace: str = cfg["namespace"]
    ns_prefix = f"{namespace}-"
    node_index_path: Path = cfg["node_index_path"]

    if not node_index_path.exists():
        raise FileNotFoundError(
            f"Missing authoritative node index at {node_index_path}. "
            f"Run scripts/mint_node_ids.py --topic {cfg['topic']} first."
        )

    node_index = json.loads(node_index_path.read_text(encoding="utf-8"))
    index_schema = json.loads(paths.node_index_schema.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(node_index)

    gate_logic_path: Path = cfg["gate_logic_path"]
    if not gate_logic_path.exists():
        raise FileNotFoundError(f"Missing gate_logic registry at {gate_logic_path}.")
    gate_logic_doc = json.loads(gate_logic_path.read_text(encoding="utf-8"))
    gate_logic_schema = json.loads(paths.gate_logic_schema.read_text(encoding="utf-8"))
    Draft202012Validator(gate_logic_schema).validate(gate_logic_doc)
    gate_logic_by_id: dict[str, dict[str, Any]] = dict(gate_logic_doc["gates"])

    descriptions_path: Path = cfg["descriptions_path"]
    if not descriptions_path.exists():
        raise FileNotFoundError(f"Missing node descriptions registry at {descriptions_path}.")
    descriptions_doc = json.loads(descriptions_path.read_text(encoding="utf-8"))
    descriptions_schema = json.loads(paths.node_descriptions_schema.read_text(encoding="utf-8"))
    Draft202012Validator(descriptions_schema).validate(descriptions_doc)
    descriptions_by_id: dict[str, dict[str, Any]] = dict(descriptions_doc["nodes"])

    def _desc_fields(nid: str) -> tuple[str, str | None, dict[str, Any]]:
        if nid not in descriptions_by_id:
            raise ValueError(
                f"Missing description entry for active node '{nid}' in {descriptions_path}."
            )
        entry = descriptions_by_id[nid]
        desc_obj: dict[str, Any] = {
            "what_it_is": str(entry["what_it_is"]),
            "why_it_matters": str(entry["why_it_matters"]),
            "goal": str(entry["goal"]),
            "provenance": str(entry["provenance"]),
        }
        if "source_rego_sha256" in entry:
            desc_obj["source_rego_sha256"] = entry["source_rego_sha256"]
        return str(entry["display_label"]), entry["predicate_label"], desc_obj

    rego_meta = scan_rego_metadata(cfg["rego_scan_dir"])
    stem_by_gate_path = {
        gate_path: stem for stem, (_, gate_path, _) in cfg["module_to_gate"].items()
    }
    examples = _load_conformance_examples(cfg["examples_dir"])
    all_example_ids = sorted(ex["example_id"] for ex in examples)

    # Build deprecated_redirects lookup map for web clients
    deprecated_redirects: dict[str, list[str]] = {}
    for collection in (node_index.get("nodes", []), node_index.get("leaves", [])):
        for rec in collection:
            if rec.get("status") == "DEPRECATED":
                targets = [str(t) for t in rec.get("superseded_by", []) if t]
                if targets:
                    deprecated_redirects[str(rec["node_id"])] = targets

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    node_by_id: dict[str, dict[str, Any]] = {}

    def _add_node(node: dict[str, Any]) -> None:
        nid = str(node["id"])
        if not nid.startswith(ns_prefix):
            raise ValueError(
                f"Cross-topic node id '{nid}' does not match expected namespace '{namespace}'."
            )
        if nid in used_ids:
            raise ValueError(f"Duplicate manifest node id: {nid}")
        used_ids.add(nid)
        nodes.append(node)
        node_by_id[nid] = node

    # Map handoff canonical slug -> handoff_gate key for verdict enum lookup
    handoff_verdicts_by_slug = {
        sanitize_segment(gate_key): (gate_key, list(verdicts))
        for gate_key, verdicts in cfg["handoff_verdicts"].items()
    }

    # 1. Emit all ACTIVE non-leaf nodes (ROOT, BRANCH, GATE, HANDOFF)
    active_non_leaf = [
        rec for rec in node_index.get("nodes", []) if rec.get("status") == "ACTIVE"
    ]
    for rec in active_non_leaf:
        nid = str(rec["node_id"])
        ntype = str(rec["node_type"])
        cpath = str(rec["canonical_path"])
        parent_id = rec.get("parent_id")

        policy_keys: list[str] = []
        linked_ex: list[str] = []
        json_schema_path: str | None = None
        value_type: str | None = None
        enum_values: list[Any] | None = None

        if ntype == "ROOT":
            linked_ex = all_example_ids
        elif ntype == "GATE":
            stem = stem_by_gate_path.get(cpath)
            rm = rego_meta.get(stem, {}) if stem else {}
            policy_keys = list(rm.get("policy_threshold_keys", []))
            pointer_set = set(rec.get("bare_asc_pointers", []))
            linked_ex = sorted(
                ex["example_id"]
                for ex in examples
                if pointer_set.intersection(ex.get("linked_asc_pointers", []))
                or (
                    stem in {"contract_modifications", "modifications"}
                    and ex.get("target_entrypoint")
                    in {"contract_modifications", "modifications"}
                )
            )
        elif ntype == "HANDOFF":
            parent_node = node_by_id.get(str(parent_id), {})
            policy_keys = list(parent_node.get("policy_threshold_keys", []))
            linked_ex = list(parent_node.get("linked_example_ids", []))
            slug = cpath.split(".handoff.")[-1]
            gate_key, verdicts = handoff_verdicts_by_slug.get(slug, (slug, []))
            json_schema_path = f"{cfg['handoff_schema_file']}#/resolved_judgments/{gate_key}"
            value_type = "verdict_enum"
            enum_values = verdicts

        display_label, predicate_label, desc_obj = _desc_fields(nid)
        node_payload: dict[str, Any] = {
            "id": nid,
            "canonical_path": cpath,
            "node_type": ntype,
            "label": str(rec["label"]),
            "display_label": display_label,
            "predicate_label": predicate_label,
            "description": desc_obj,
            "display_order": int(rec["display_order"]),
            "status": str(rec["status"]),
            "superseded_by": list(rec.get("superseded_by", [])),
            "rego_package": rec.get("rego_package"),
            "bare_asc_pointers": list(rec.get("bare_asc_pointers", [])),
            "x_epistemic_tier": None,
            "x_discovery_source": None,
            "json_schema_path": json_schema_path,
            "value_type": value_type,
            "enum_values": enum_values,
            "policy_threshold_keys": policy_keys,
            "linked_example_ids": linked_ex,
        }
        if "contagion_specs" in rec:
            node_payload["contagion_specs"] = rec["contagion_specs"]
        if ntype == "GATE":
            if nid not in gate_logic_by_id:
                raise ValueError(
                    f"Missing gate_logic entry for active GATE '{nid}' in {gate_logic_path}."
                )
            node_payload["decision_logic"] = gate_logic_by_id[nid]
        _add_node(node_payload)

        if parent_id is not None:
            relation = {
                "BRANCH": "CONTAINS_BRANCH",
                "GATE": "EVALUATES_GATE",
                "HANDOFF": "EMITS_HANDOFF",
            }[ntype]
            edges.append({"source": str(parent_id), "target": nid, "relation": relation})

    # 2. Emit all ACTIVE leaves keyed by permanent topic-prefixed Lxxxx IDs & cross-check schema x-node-id
    schema_docs: dict[str, dict[str, Any]] = {}
    schema_leaves = []
    for sp in cfg["schema_paths"]:
        schema_docs[sp.name] = json.loads(sp.read_text(encoding="utf-8"))
        schema_leaves.extend(extract_schema_leaf_annotations(sp))

    schema_leaf_by_key = {
        (leaf.schema_name, leaf.json_path): leaf for leaf in schema_leaves
    }

    active_leaves = [
        rec for rec in node_index.get("leaves", []) if rec.get("status") == "ACTIVE"
    ]
    if len(active_leaves) != len(schema_leaves):
        raise ValueError(
            f"Node index leaf count ({len(active_leaves)}) does not match schema leaf count "
            f"({len(schema_leaves)}) for topic '{cfg['topic']}'. "
            f"Re-run scripts/mint_node_ids.py --topic {cfg['topic']}."
        )

    by_source: dict[str, int] = {}
    by_tier: dict[str, int] = {}

    for rec in active_leaves:
        nid = str(rec["node_id"])
        parent_gate_id = str(rec["parent_gate_id"])
        schema_file = str(rec["schema_file"])
        json_path = str(rec["json_path"])
        schema_leaf = schema_leaf_by_key.get((schema_file, json_path))
        if schema_leaf is None:
            raise ValueError(
                f"Active registry leaf {nid} ({schema_file}#{json_path}) not found in schema."
            )
        if schema_leaf.node_id != nid:
            raise ValueError(
                f"Mismatched x-node-id on {schema_file}#{json_path}: "
                f"schema has {schema_leaf.node_id!r}, registry has {nid!r}."
            )

        gate_node = node_by_id[parent_gate_id]
        vtype, enum_vals = _extract_schema_type_and_enum(
            schema_docs[schema_file], json_path
        )
        display_label, predicate_label, desc_obj = _desc_fields(nid)
        _add_node(
            {
                "id": nid,
                "canonical_path": str(rec["canonical_path"]),
                "node_type": "LEAF",
                "label": human_label(schema_leaf.property_name),
                "display_label": display_label,
                "predicate_label": predicate_label,
                "description": desc_obj,
                "display_order": int(rec["display_order"]),
                "status": str(rec["status"]),
                "superseded_by": list(rec.get("superseded_by", [])),
                "rego_package": gate_node["rego_package"],
                "bare_asc_pointers": list(gate_node["bare_asc_pointers"]),
                "x_epistemic_tier": str(rec["x_epistemic_tier"]),
                "x_discovery_source": str(rec["x_discovery_source"]),
                "json_schema_path": f"{schema_file}#{json_path}",
                "value_type": vtype or schema_leaf.value_kind,
                "enum_values": enum_vals,
                "policy_threshold_keys": list(gate_node["policy_threshold_keys"]),
                "linked_example_ids": list(gate_node["linked_example_ids"]),
            }
        )
        edges.append(
            {
                "source": parent_gate_id,
                "target": nid,
                "relation": "READS_LEAF",
            }
        )
        src = str(rec["x_discovery_source"])
        tier = str(rec["x_epistemic_tier"])
        by_source[src] = by_source.get(src, 0) + 1
        by_tier[tier] = by_tier.get(tier, 0) + 1

    # 3. Verify strict tree invariants: |edges| == |nodes| - 1, 0 orphans
    if len(edges) != len(nodes) - 1:
        raise ValueError(
            f"Tree invariant violation for {namespace}: "
            f"expected {len(nodes) - 1} edges, got {len(edges)}."
        )
    edge_targets = {e["target"] for e in edges}
    for e in edges:
        if e["source"] not in used_ids or e["target"] not in used_ids:
            raise ValueError(f"Orphaned edge in {namespace}: {e}")
    roots = [n["id"] for n in nodes if n["node_type"] == "ROOT"]
    if len(roots) != 1 or len(used_ids - edge_targets - set(roots)) != 0:
        raise ValueError(f"Unreachable or duplicate root nodes detected in {namespace}.")

    # 4. Load and verify topic-scoped active public clean-room knowledge cards
    kb_loader = KnowledgeBaseLoader(node_index_path=node_index_path)
    knowledge_cards = kb_loader.get_all_active_cards(namespace=namespace)
    knowledge_by_node: dict[str, list[str]] = {}
    for card in knowledge_cards:
        target_nid = str(card["node_id"])
        if target_nid not in used_ids:
            raise ValueError(
                f"Knowledge card {card['kb_id']} references unknown/inactive node_id '{target_nid}'."
            )
        knowledge_by_node.setdefault(target_nid, []).append(str(card["kb_id"]))

    by_node_type: dict[str, int] = {}
    for n in nodes:
        nt = str(n["node_type"])
        by_node_type[nt] = by_node_type.get(nt, 0) + 1

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "engine_version": get_engine_version(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "total_leaves": len(active_leaves),
            "total_knowledge_cards": len(knowledge_cards),
            "by_node_type": by_node_type,
            "by_discovery_source": by_source,
            "by_epistemic_tier": by_tier,
        },
        "deprecated_redirects": deprecated_redirects,
        "nodes": nodes,
        "edges": edges,
        "knowledge_cards": knowledge_cards,
        "knowledge_by_node": knowledge_by_node,
    }

    schema_path = paths.schemas_dir / "tree_manifest.schema.json"
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema_doc).validate(manifest)
    return manifest


def export_tree_manifest(
    output_path: Path | str | None = None,
    *,
    topic: str = "asc606",
) -> Path:
    """Export and validate ``tree_manifest.json`` into ``dist/<topic>-bundle/``."""
    paths = get_engine_paths()
    cfg = _resolve_topic_config(topic)
    out = (
        Path(output_path)
        if output_path is not None
        else paths.engine_root / "dist" / cfg["bundle_dir_name"] / "tree_manifest.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    manifest = build_tree_manifest(topic=cfg["topic"])
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export immutable-ID decision tree manifests for isolated topic WASM bundles."
    )
    parser.add_argument(
        "--topic",
        choices=SUPPORTED_TOPICS,
        default="asc606",
        help="Topic manifest to export (default: asc606).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Export isolated manifests for all supported topics (asc606 and asc842).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output path (single-topic mode only; defaults to dist/<topic>-bundle/tree_manifest.json).",
    )
    args = parser.parse_args(argv)
    if args.all and args.output is not None:
        parser.error("--output cannot be combined with --all.")

    topics = SUPPORTED_TOPICS if args.all else (args.topic,)
    for topic in topics:
        out = export_tree_manifest(args.output if not args.all else None, topic=topic)
        manifest = json.loads(out.read_text(encoding="utf-8"))
        print(
            f"Exported {topic.upper()} tree manifest to {out} "
            f"({manifest['summary']['total_nodes']} nodes, "
            f"{manifest['summary']['total_edges']} edges, "
            f"{manifest['summary']['total_leaves']} leaves, "
            f"{manifest['summary']['total_knowledge_cards']} knowledge cards)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
