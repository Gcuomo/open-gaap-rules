"""Idempotent Immutable Node Index Minter for open-gaap-rules.

Mints permanent, never-reused ``ASC606-{R|B|G|H|L}xxx`` identifiers across all
non-leaf nodes (Root, Branches, Rego Gates, Pass-2 Handoffs) and all schema
leaves in ``schemas/asc606_contract_core.schema.json`` and
``schemas/asc606_mod_primitives.schema.json``.

Guarantees:
- Existing ``x-node-id`` annotations and registry entries are NEVER mutated or reused.
- Newly discovered unindexed leaves receive sequential ``ASC606-Lxxxx`` IDs and
  increment monotonic ``next_sequence``.
- Derived ``canonical_path`` and metadata fields stay synced in
  ``metadata/asc606_node_index.json`` and are validated against
  ``schemas/node_index.schema.json``.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.topics import active_topic_ids, get_topic
from open_gaap_rules.topology import (
    ASC350_BRANCH_SPECS,
    ASC350_GATE_SPECS,
    ASC350_HANDOFF_ORDER,
    ASC350_HANDOFF_TO_GATE,
    ASC350_ROOT_ASC_POINTERS,
    ASC350_ROOT_CANONICAL_PATH,
    ASC350_ROOT_LABEL,
    ASC350_ROOT_PACKAGE,
    ASC718_BRANCH_SPECS,
    ASC718_GATE_SPECS,
    ASC718_HANDOFF_ORDER,
    ASC718_HANDOFF_TO_GATE,
    ASC718_ROOT_ASC_POINTERS,
    ASC718_ROOT_CANONICAL_PATH,
    ASC718_ROOT_LABEL,
    ASC718_ROOT_PACKAGE,
    ASC805_BRANCH_SPECS,
    ASC805_GATE_SPECS,
    ASC805_HANDOFF_ORDER,
    ASC805_HANDOFF_TO_GATE,
    ASC805_ROOT_ASC_POINTERS,
    ASC805_ROOT_CANONICAL_PATH,
    ASC805_ROOT_LABEL,
    ASC805_ROOT_PACKAGE,
    ASC842_BRANCH_SPECS,
    ASC842_HANDOFF_ORDER,
    ASC842_HANDOFF_TO_GATE,
    ASC842_PINNED_HANDOFF_IDS,
    ASC842_REGO_MODULE_TO_GATE,
    ASC842_ROOT_ASC_POINTERS,
    ASC842_ROOT_CANONICAL_PATH,
    ASC842_ROOT_LABEL,
    ASC842_ROOT_PACKAGE,
    BRANCH_SPECS,
    HANDOFF_TO_GATE,
    REGO_MODULE_TO_GATE,
    ROOT_ASC_POINTERS,
    ROOT_CANONICAL_PATH,
    ROOT_LABEL,
    ROOT_PACKAGE,
    derive_unique_leaf_canonical_path,
    human_label,
    route_asc350_leaf_to_gate_path,
    route_asc718_leaf_to_gate_path,
    route_asc805_leaf_to_gate_path,
    route_asc842_leaf_to_gate_path,
    route_leaf_to_gate_path,
    sanitize_segment,
    scan_rego_metadata,
)
from open_gaap_rules.verifiers.evidence_checklist import LEAF_REF_DEFS
from open_gaap_rules.verifiers.irac_verifier import GATE_ALLOWED_VERDICTS

NODE_INDEX_SCHEMA_VERSION = "1.0.0"
NAMESPACE = "ASC606"

# Generic array-item structural keys legitimately reused in distinct object collections
ALLOWED_SHARED_GENERIC_KEYS: frozenset[str] = frozenset({"description", "item_id"})


def _format_id(kind: str, seq: int, namespace: str = NAMESPACE) -> str:
    width = 4 if kind == "L" else 3
    return f"{namespace}-{kind}{seq:0{width}d}"


def _walk_schema_leaf_dicts(
    node: dict[str, Any],
    defs: dict[str, Any],
    *,
    prefix: str,
    out: list[tuple[str, str, dict[str, Any]]],
) -> None:
    """Walk schema properties deterministically, returning (json_path, prop_name, prop_dict)."""
    if "$ref" in node:
        ref = str(node["$ref"])
        if ref.startswith("#/$defs/"):
            target_name = ref.split("/")[-1]
            if target_name in LEAF_REF_DEFS:
                return
            _walk_schema_leaf_dicts(defs[target_name], defs, prefix=prefix, out=out)
        return

    props = node.get("properties")
    if not isinstance(props, dict):
        return

    for prop_name in sorted(props.keys()):
        prop_schema = props[prop_name]
        if not isinstance(prop_schema, dict):
            continue
        path = f"{prefix}/{prop_name}"
        ref = prop_schema.get("$ref")
        is_leaf_ref = isinstance(ref, str) and ref.split("/")[-1] in LEAF_REF_DEFS

        if isinstance(ref, str) and not is_leaf_ref:
            _walk_schema_leaf_dicts(prop_schema, defs, prefix=path, out=out)
        elif prop_schema.get("type") == "object" and "properties" in prop_schema:
            _walk_schema_leaf_dicts(prop_schema, defs, prefix=path, out=out)
        elif (
            prop_schema.get("type") == "array"
            and isinstance(prop_schema.get("items"), dict)
            and (
                "$ref" in prop_schema["items"]
                or prop_schema["items"].get("type") == "object"
            )
        ):
            _walk_schema_leaf_dicts(prop_schema["items"], defs, prefix=f"{path}[]", out=out)
        else:
            out.append((path, prop_name, prop_schema))


def _load_existing_index(index_path: Path, namespace: str = NAMESPACE) -> dict[str, Any]:
    if not index_path.exists():
        return {
            "schema_version": NODE_INDEX_SCHEMA_VERSION,
            "ip_provenance": "ORIGINAL_CPA_AUTHORED",
            "namespace": namespace,
            "next_sequence": {"R": 1, "B": 1, "G": 1, "L": 1, "H": 1},
            "nodes": [],
            "leaves": [],
        }
    return json.loads(index_path.read_text(encoding="utf-8"))


def _allocate_id(
    kind: str,
    next_seq: dict[str, int],
    used_ids: set[str],
    namespace: str = NAMESPACE,
) -> str:
    seq = int(next_seq[kind])
    while True:
        candidate = _format_id(kind, seq, namespace=namespace)
        seq += 1
        if candidate not in used_ids:
            next_seq[kind] = seq
            used_ids.add(candidate)
            return candidate


def mint_node_ids(*, dry_run: bool = False, topic: str = "asc606") -> dict[str, Any]:
    """Mint or sync permanent topic-prefixed IDs across schemas and metadata/<topic>_node_index.json."""
    tcfg = get_topic(topic)
    topic_norm = tcfg.id
    paths = get_engine_paths()
    namespace = tcfg.namespace
    index_path = tcfg.node_index_file
    schema_paths = list(tcfg.schema_files)

    if topic_norm == "asc842":
        rego_scan_dir = tcfg.policy_dir_path
        root_canonical_path = ASC842_ROOT_CANONICAL_PATH
        root_label = ASC842_ROOT_LABEL
        root_package = ASC842_ROOT_PACKAGE
        root_asc_pointers = ASC842_ROOT_ASC_POINTERS
        branch_specs = ASC842_BRANCH_SPECS
        gate_specs: list[tuple[str, str, str, str]] = [
            (stem, bp, gp, gl) for stem, (bp, gp, gl) in ASC842_REGO_MODULE_TO_GATE.items()
        ]
        handoff_gates = list(ASC842_HANDOFF_ORDER)
        handoff_to_gate = ASC842_HANDOFF_TO_GATE
        pinned_handoff_ids = ASC842_PINNED_HANDOFF_IDS
        default_handoff_gate_path = "asc842.step0.scope_and_id"
    elif topic_norm == "asc718":
        rego_scan_dir = tcfg.policy_dir_path
        root_canonical_path = ASC718_ROOT_CANONICAL_PATH
        root_label = ASC718_ROOT_LABEL
        root_package = ASC718_ROOT_PACKAGE
        root_asc_pointers = ASC718_ROOT_ASC_POINTERS
        branch_specs = ASC718_BRANCH_SPECS
        gate_specs = list(ASC718_GATE_SPECS)
        handoff_gates = list(ASC718_HANDOFF_ORDER)
        handoff_to_gate = ASC718_HANDOFF_TO_GATE
        pinned_handoff_ids = {}
        default_handoff_gate_path = "asc718.scope.profits_interest_and_scope"
    elif topic_norm == "asc805":
        rego_scan_dir = tcfg.policy_dir_path
        root_canonical_path = ASC805_ROOT_CANONICAL_PATH
        root_label = ASC805_ROOT_LABEL
        root_package = ASC805_ROOT_PACKAGE
        root_asc_pointers = ASC805_ROOT_ASC_POINTERS
        branch_specs = ASC805_BRANCH_SPECS
        gate_specs = list(ASC805_GATE_SPECS)
        handoff_gates = list(ASC805_HANDOFF_ORDER)
        handoff_to_gate = ASC805_HANDOFF_TO_GATE
        pinned_handoff_ids = {}
        default_handoff_gate_path = "asc805.scope_business.scope_and_carveouts"
    elif topic_norm == "asc350":
        rego_scan_dir = tcfg.policy_dir_path
        root_canonical_path = ASC350_ROOT_CANONICAL_PATH
        root_label = ASC350_ROOT_LABEL
        root_package = ASC350_ROOT_PACKAGE
        root_asc_pointers = ASC350_ROOT_ASC_POINTERS
        branch_specs = ASC350_BRANCH_SPECS
        gate_specs = list(ASC350_GATE_SPECS)
        handoff_gates = list(ASC350_HANDOFF_ORDER)
        handoff_to_gate = ASC350_HANDOFF_TO_GATE
        pinned_handoff_ids = {}
        default_handoff_gate_path = "asc350.scope.subtopic_routing_and_carveouts"
    else:
        rego_scan_dir = paths.rego_dir
        root_canonical_path = ROOT_CANONICAL_PATH
        root_label = ROOT_LABEL
        root_package = ROOT_PACKAGE
        root_asc_pointers = ROOT_ASC_POINTERS
        branch_specs = BRANCH_SPECS
        gate_specs = [
            (stem, bp, gp, gl) for stem, (bp, gp, gl) in REGO_MODULE_TO_GATE.items()
        ]
        handoff_gates = sorted(GATE_ALLOWED_VERDICTS.keys())
        handoff_to_gate = HANDOFF_TO_GATE
        pinned_handoff_ids = {}
        default_handoff_gate_path = "asc606.overlays.contract_modifications"

    existing = _load_existing_index(index_path, namespace=namespace)
    next_seq: dict[str, int] = dict(existing["next_sequence"])
    rego_meta = scan_rego_metadata(rego_scan_dir)

    # Index existing non-leaf records by canonical_path and node_id (never reuse IDs!)
    existing_nodes_by_path: dict[str, dict[str, Any]] = {}
    existing_nodes_by_id: dict[str, dict[str, Any]] = {}
    used_ids: set[str] = set()
    for rec in existing.get("nodes", []):
        nid = str(rec["node_id"])
        used_ids.add(nid)
        existing_nodes_by_id[nid] = rec
        if rec.get("status") == "ACTIVE":
            existing_nodes_by_path[str(rec["canonical_path"])] = rec

    existing_leaves_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    existing_leaves_by_id: dict[str, dict[str, Any]] = {}
    for rec in existing.get("leaves", []):
        nid = str(rec["node_id"])
        used_ids.add(nid)
        existing_leaves_by_id[nid] = rec
        if rec.get("status") == "ACTIVE":
            existing_leaves_by_key[(str(rec["schema_file"]), str(rec["json_path"]))] = rec

    # ------------------------------------------------------------------
    # 1. Mint / Sync Non-Leaf Nodes: ROOT -> BRANCH -> GATE -> HANDOFF
    # ------------------------------------------------------------------
    new_nodes: list[dict[str, Any]] = []
    id_by_canonical_path: dict[str, str] = {}
    active_non_leaf_ids: set[str] = set()
    display_counter = 1

    def _upsert_node(
        *,
        kind: str,
        node_type: str,
        canonical_path: str,
        label: str,
        parent_id: str | None,
        rego_package: str | None,
        bare_asc_pointers: list[str],
        pinned_id: str | None = None,
    ) -> str:
        nonlocal display_counter
        prev = existing_nodes_by_path.get(canonical_path)
        if prev is not None:
            nid = str(prev["node_id"])
            superseded_by = list(prev.get("superseded_by", []))
        elif pinned_id is not None:
            nid = pinned_id
            used_ids.add(nid)
            num = int(nid.split(f"-{kind}")[1])
            if num >= next_seq[kind]:
                next_seq[kind] = num + 1
            superseded_by = []
        else:
            nid = _allocate_id(kind, next_seq, used_ids, namespace=namespace)
            superseded_by = []

        rec = {
            "node_id": nid,
            "node_type": node_type,
            "label": label,
            "parent_id": parent_id,
            "canonical_path": canonical_path,
            "rego_package": rego_package,
            "bare_asc_pointers": bare_asc_pointers,
            "display_order": display_counter,
            "status": "ACTIVE",
            "superseded_by": superseded_by,
        }
        if prev is not None and "contagion_specs" in prev:
            rec["contagion_specs"] = prev["contagion_specs"]
        display_counter += 1
        new_nodes.append(rec)
        id_by_canonical_path[canonical_path] = nid
        active_non_leaf_ids.add(nid)
        return nid

    # Root (1)
    root_id = _upsert_node(
        kind="R",
        node_type="ROOT",
        canonical_path=root_canonical_path,
        label=root_label,
        parent_id=None,
        rego_package=root_package,
        bare_asc_pointers=list(root_asc_pointers),
    )

    # Branches
    for branch_path, branch_label, branch_pkg in branch_specs:
        _upsert_node(
            kind="B",
            node_type="BRANCH",
            canonical_path=branch_path,
            label=branch_label,
            parent_id=root_id,
            rego_package=branch_pkg,
            bare_asc_pointers=[],
        )

    # Gates
    for stem, branch_path, gate_path, gate_label in gate_specs:
        rm = rego_meta.get(stem, {})
        _upsert_node(
            kind="G",
            node_type="GATE",
            canonical_path=gate_path,
            label=gate_label,
            parent_id=id_by_canonical_path[branch_path],
            rego_package=rm.get("rego_package"),
            bare_asc_pointers=list(rm.get("bare_asc_pointers", [])),
        )

    # Handoffs
    for handoff_gate in handoff_gates:
        parent_gate_path = handoff_to_gate.get(
            handoff_gate, default_handoff_gate_path
        )
        parent_gate_id = id_by_canonical_path[parent_gate_path]
        parent_rec = next(n for n in new_nodes if n["node_id"] == parent_gate_id)
        handoff_path = f"{parent_gate_path}.handoff.{sanitize_segment(handoff_gate)}"
        _upsert_node(
            kind="H",
            node_type="HANDOFF",
            canonical_path=handoff_path,
            label=f"Pass-2 Handoff: {human_label(handoff_gate)}",
            parent_id=parent_gate_id,
            rego_package=parent_rec["rego_package"],
            bare_asc_pointers=list(parent_rec["bare_asc_pointers"]),
            pinned_id=pinned_handoff_ids.get(handoff_gate),
        )

    # Preserve any previously deprecated non-leaf nodes untouched
    for prev_id, prev_rec in existing_nodes_by_id.items():
        if prev_id not in active_non_leaf_ids:
            preserved = dict(prev_rec)
            preserved["status"] = "DEPRECATED"
            new_nodes.append(preserved)

    # ------------------------------------------------------------------
    # 2. Mint / Sync All Schema Leaves & Write x-node-id Into Schemas
    # ------------------------------------------------------------------
    schema_docs: dict[Path, dict[str, Any]] = {}
    new_leaves: list[dict[str, Any]] = []
    active_leaves_by_id: dict[str, dict[str, Any]] = {}
    active_leaf_ids: set[str] = set()
    used_leaf_paths: set[str] = set(id_by_canonical_path.keys())
    leaf_display_counter = 1
    minted_new_leaves = 0

    for sp in schema_paths:
        doc = json.loads(sp.read_text(encoding="utf-8"))
        schema_docs[sp] = doc
        defs = doc.get("$defs", {})
        top_props = doc.get("properties", {})
        leaf_tuples: list[tuple[str, str, dict[str, Any]]] = []
        for section in ("facts", "computed"):
            if section in top_props:
                _walk_schema_leaf_dicts(
                    top_props[section], defs, prefix=f"/{section}", out=leaf_tuples
                )

        # Deterministic sorted order by json_path
        leaf_tuples.sort(key=lambda item: item[0])

        for json_path, prop_name, prop_dict in leaf_tuples:
            tier = prop_dict.get("x-epistemic-tier")
            source = prop_dict.get("x-discovery-source")
            if not tier or not source:
                raise ValueError(
                    f"Leaf {sp.name}#{json_path} is missing x-epistemic-tier or x-discovery-source."
                )

            existing_schema_id = prop_dict.get("x-node-id")
            if isinstance(existing_schema_id, str) and existing_schema_id.strip():
                candidate_id = existing_schema_id.strip()
                if candidate_id in active_leaves_by_id:
                    # Secondary overlay alias bound to an existing canonical leaf ID
                    canonical_rec = active_leaves_by_id[candidate_id]
                    if (
                        canonical_rec["x_epistemic_tier"] != tier
                        or canonical_rec["x_discovery_source"] != source
                    ):
                        raise ValueError(
                            f"Alias leaf {sp.name}#{json_path} for {candidate_id} has mismatched "
                            f"epistemic tier/discovery source ({tier}/{source} vs "
                            f"{canonical_rec['x_epistemic_tier']}/{canonical_rec['x_discovery_source']})."
                        )
                    canonical_rec.setdefault("alias_paths", []).append(
                        {"schema_file": sp.name, "json_path": json_path}
                    )
                    continue

            if topic_norm == "asc842":
                gate_path = route_asc842_leaf_to_gate_path(json_path, schema_name=sp.name)
            elif topic_norm == "asc718":
                gate_path = route_asc718_leaf_to_gate_path(json_path, schema_name=sp.name)
            elif topic_norm == "asc805":
                gate_path = route_asc805_leaf_to_gate_path(json_path, schema_name=sp.name)
            elif topic_norm == "asc350":
                gate_path = route_asc350_leaf_to_gate_path(json_path, schema_name=sp.name)
            else:
                gate_path = route_leaf_to_gate_path(sp.name, json_path)
            parent_gate_id = id_by_canonical_path[gate_path]
            canonical_path = derive_unique_leaf_canonical_path(
                gate_path=gate_path,
                schema_name=sp.name,
                json_path=json_path,
                property_name=prop_name,
                used_paths=used_leaf_paths,
            )
            used_leaf_paths.add(canonical_path)

            existing_reg_rec = existing_leaves_by_key.get((sp.name, json_path))

            if isinstance(existing_schema_id, str) and existing_schema_id.strip():
                leaf_id = existing_schema_id.strip()
                used_ids.add(leaf_id)
                # Ensure monotonic counter never lags behind pre-existing schema IDs
                num = int(leaf_id.split("-L")[1])
                if num >= next_seq["L"]:
                    next_seq["L"] = num + 1
                superseded_by = list(
                    prop_dict.get("x-superseded-by")
                    or (existing_reg_rec or {}).get("superseded_by", [])
                )
            elif existing_reg_rec is not None:
                leaf_id = str(existing_reg_rec["node_id"])
                superseded_by = list(existing_reg_rec.get("superseded_by", []))
                prop_dict["x-node-id"] = leaf_id
            else:
                leaf_id = _allocate_id("L", next_seq, used_ids, namespace=namespace)
                superseded_by = list(prop_dict.get("x-superseded-by", []))
                prop_dict["x-node-id"] = leaf_id
                minted_new_leaves += 1

            rec = {
                "node_id": leaf_id,
                "parent_gate_id": parent_gate_id,
                "schema_file": sp.name,
                "json_path": json_path,
                "canonical_path": canonical_path,
                "x_epistemic_tier": tier,
                "x_discovery_source": source,
                "display_order": leaf_display_counter,
                "status": "ACTIVE",
                "superseded_by": superseded_by,
            }
            new_leaves.append(rec)
            active_leaves_by_id[leaf_id] = rec
            leaf_display_counter += 1
            active_leaf_ids.add(leaf_id)

    # Anti-duplication guard: enforce one canonical ACTIVE leaf per semantic fact
    seen_prop_names: dict[str, dict[str, Any]] = {}
    for rec in new_leaves:
        prop_name = str(rec["json_path"]).split("/")[-1]
        if prop_name in ALLOWED_SHARED_GENERIC_KEYS:
            continue
        if prop_name in seen_prop_names:
            other = seen_prop_names[prop_name]
            raise ValueError(
                f"Duplicate active leaf property '{prop_name}' in {namespace}: "
                f"{other['node_id']} ({other['schema_file']}#{other['json_path']}) and "
                f"{rec['node_id']} ({rec['schema_file']}#{rec['json_path']}). "
                "Reuse the canonical x-node-id via alias_paths or remove the duplicate schema field."
            )
        seen_prop_names[prop_name] = rec

    # Preserve any previously deprecated leaf records untouched
    for prev_id, prev_rec in existing_leaves_by_id.items():
        if prev_id not in active_leaf_ids:
            preserved = dict(prev_rec)
            preserved["status"] = "DEPRECATED"
            preserved.pop("alias_paths", None)
            new_leaves.append(preserved)

    registry = {
        "schema_version": NODE_INDEX_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "namespace": namespace,
        "next_sequence": next_seq,
        "nodes": new_nodes,
        "leaves": new_leaves,
    }

    # Validate registry against schemas/node_index.schema.json before writing anything
    index_schema = json.loads(paths.node_index_schema.read_text(encoding="utf-8"))
    Draft202012Validator(index_schema).validate(registry)

    if not dry_run:
        paths.metadata_dir.mkdir(parents=True, exist_ok=True)
        index_path.write_text(
            json.dumps(registry, indent=2) + "\n", encoding="utf-8"
        )
        for sp, doc in schema_docs.items():
            # Validate modified schema itself stays valid Draft 2020-12
            Draft202012Validator.check_schema(doc)
            sp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    return {
        "topic": topic_norm,
        "namespace": namespace,
        "active_non_leaf_nodes": len(active_non_leaf_ids),
        "active_leaves": len(active_leaf_ids),
        "total_active_nodes": len(active_non_leaf_ids) + len(active_leaf_ids),
        "minted_new_leaves": minted_new_leaves,
        "next_sequence": next_seq,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently mint and sync permanent ASC606-* or ASC842-* node IDs."
    )
    parser.add_argument(
        "--topic",
        choices=active_topic_ids(),
        default="asc606",
        help="Accounting topic namespace to mint/sync (default: asc606).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and report counts without modifying schema or registry files.",
    )
    args = parser.parse_args(argv)
    summary = mint_node_ids(dry_run=args.dry_run, topic=args.topic)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
